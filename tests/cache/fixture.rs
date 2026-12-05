use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore, KeyInit, consts::U24},
};
use crypto_secretbox::XSalsa20Poly1305;
use ed25519_dalek::{Signature, SigningKey};
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const ID: &str = "test-key";
pub const SIGNING: [u8; 32] = [0x10; 32];
pub const API_KEY: [u8; 32] = [0x20; 32];
pub const TOKEN: &str = "mock-api-session-token";
pub const LOGIN: &str = "POST /server/api-key/login/";
pub const STORES: &str = "GET /server/datastore/";
pub const TREE: &str = "GET /server/datastore/store/";
pub const SHARE: &str = "GET /server/share/team/";
pub const ALPHA: &str = "GET /server/secret/alpha/";
pub const BETA: &str = "GET /server/secret/beta/";
pub const PASSKEY: &str = "GET /server/secret/passkey/";
pub const ENVIRONMENT: &str = "GET /server/secret/env/";
pub const INDEX: [&str; 4] = [LOGIN, STORES, TREE, SHARE];
pub const OLD: &str = "2000-01-01T00:00:00Z";

const SESSION: [u8; 32] = [0x30; 32];
const USER: [u8; 32] = [0x40; 32];
const DATASTORE: [u8; 32] = [0x50; 32];
const SHARE_KEY: [u8; 32] = [0x60; 32];
const ENTRY: [u8; 32] = [0x70; 32];

pub struct State {
    pub root: Value,
    pub share: Value,
    pub secrets: BTreeMap<String, Value>,
    pub delay: Duration,
    requests: Vec<String>,
}

impl State {
    fn new() -> Self {
        Self {
            root: json!({
                "items": [item("Alpha", "alpha", "website_password")],
                "folders": [
                    {"name": "Team", "share_id": "team", "share_secret_key": hex::encode(SHARE_KEY)},
                    {"name": "Test", "folders": [{"name": "Local"}]}
                ]
            }),
            share: json!({
                "name": "Shared",
                "items": [item("Beta", "beta", "website_password")],
                "folders": [{"name":"Applications","items":[
                    item("Passkey", "passkey", "passkey"),
                    item("Environment", "env", "environment_variables")
                ]}]
            }),
            secrets: BTreeMap::from([
                (
                    "alpha".into(),
                    json!({
                        "website_password_password": "example-alpha",
                        "website_password_username":"example-user",
                        "website_password_totp_code":"JBSWY3DPEHPK3PXP"
                    }),
                ),
                (
                    "beta".into(),
                    json!({"website_password_password": "example-beta"}),
                ),
                (
                    "passkey".into(),
                    json!({
                        "passkey_rp_id": "example.org",
                        "passkey_private_key": "must-not-be-returned"
                    }),
                ),
                (
                    "env".into(),
                    json!({
                        "environment_variables_variables":[{"key":"MOCK_MODE","value":"example-mode"}]
                    }),
                ),
            ]),
            delay: Duration::ZERO,
            requests: Vec::new(),
        }
    }

    fn reply(&mut self, route: &str, authorized: bool, body: &Value) -> (u16, Value) {
        self.requests.push(route.to_owned());
        assert!(authorized == (route != LOGIN));
        let response = match route {
            LOGIN => {
                thread::sleep(self.delay);
                login(body)
            }
            STORES => json!({"datastores":[{"id":"store","type":"password","is_default":true}]}),
            TREE => {
                let mut payload = stored(&DATASTORE, &self.root);
                let (key, nonce) = seal(&cipher(&USER), hex::encode(DATASTORE).as_bytes());
                payload["secret_key"] = json!(key);
                payload["secret_key_nonce"] = json!(nonce);
                payload
            }
            SHARE => stored(&SHARE_KEY, &self.share),
            "POST /server/datastore/" => {
                let body = open_json(&SESSION, body, "text", "nonce");
                assert_eq!(body["datastore_id"], "store");
                self.root = open_json(&DATASTORE, &body, "data", "data_nonce");
                return (204, Value::Null);
            }
            "GET /server/share/" => json!({"shares":[]}),
            "GET /server/api-key/" => json!({"api_keys":[]}),
            route if route.starts_with("GET /server/secret/") => {
                let id = route
                    .trim_start_matches("GET /server/secret/")
                    .trim_end_matches('/');
                match self.secrets.get(id) {
                    Some(data) => stored(&ENTRY, data),
                    None => return (404, Value::Null),
                }
            }
            _ => return (404, Value::Null),
        };
        (200, response)
    }
}

pub fn item(name: &str, id: &str, kind: &str) -> Value {
    json!({
        "name":name,"secret_id":id,"type":kind,"secret_key":hex::encode(ENTRY),
        "urlfilter":"example.org"
    })
}

pub struct Mock {
    pub url: String,
    root: tempfile::TempDir,
    state: Arc<Mutex<State>>,
    stopping: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Mock {
    pub fn start() -> Self {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}/server", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(State::new()));
        let stopping = Arc::new(AtomicBool::new(false));
        let worker = {
            let state = state.clone();
            let stopping = stopping.clone();
            thread::spawn(move || {
                while !stopping.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => respond(stream, &state),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => panic!("cache mock could not accept"),
                    }
                }
            })
        };
        Self {
            url,
            root,
            state,
            stopping,
            worker: Some(worker),
        }
    }

    pub fn change(&self, update: impl FnOnce(&mut State)) {
        update(&mut self.state.lock().unwrap());
    }

    pub fn expect(&self, requests: &[&str]) {
        self.change(|state| assert_eq!(std::mem::take(&mut state.requests), requests));
    }

    pub fn dir(&self) -> PathBuf {
        self.root.path().join("cache")
    }

    pub fn path(&self, id: &str) -> PathBuf {
        let scope = format!("psono-cli/cache-id/v1\0{}\0{id}", self.url);
        let digest = Sha256::digest(scope.as_bytes());
        self.dir()
            .join(format!("{}.cache", hex::encode(&digest[..16])))
    }

    pub fn command(&self, id: Option<&str>) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_psono-cli"));
        for (name, _) in
            std::env::vars_os().filter(|(name, _)| name.as_encoded_bytes().starts_with(b"PSONO_"))
        {
            command.env_remove(name);
        }
        command
            .arg("--no-proxy")
            .env("PSONO_CACHE_DIR", self.dir())
            .env("PSONO_CONFIG_DIR", self.root.path().join("config"));
        if let Some(id) = id {
            command
                .env("PSONO_SERVER_URL", format!("{}///", self.url))
                .env("PSONO_API_KEY_ID", id)
                .env("PSONO_API_KEY_PRIVATE_KEY", hex::encode(SIGNING))
                .env("PSONO_API_KEY_SECRET_KEY", hex::encode(API_KEY));
        }
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(Some(ID)).args(args).output().unwrap()
    }

    pub fn json(&self, args: &[&str]) -> Value {
        json_output(self.run(args))
    }

    pub fn snapshot(&self) -> Value {
        let raw = fs::read(self.path(ID)).unwrap();
        let outer: Value = serde_json::from_slice(&raw).unwrap();
        open_json(&self.cache_key(), &outer, "text", "nonce")
    }

    pub fn update_snapshot(&self, update: impl FnOnce(&mut Value)) {
        let mut snapshot = self.snapshot();
        update(&mut snapshot);
        let (text, nonce) = seal(&cipher(&self.cache_key()), snapshot.to_string().as_bytes());
        fs::write(
            self.path(ID),
            json!({"version":1,"text":text,"nonce":nonce}).to_string(),
        )
        .unwrap();
    }

    fn cache_key(&self) -> [u8; 32] {
        let message = format!("psono-cli/cache-key/v1\0{}\0{ID}\0", self.url);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&API_KEY).unwrap();
        mac.update(message.as_bytes());
        mac.update(&SIGNING);
        mac.finalize().into_bytes().into()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        let stopped = self.worker.take().unwrap().join();
        if !thread::panicking() {
            stopped.unwrap();
        }
    }
}

pub fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "CLI exited unsuccessfully ({:?})",
        output.status.code()
    );
    output.stdout
}

pub fn json_output(output: Output) -> Value {
    serde_json::from_slice(&success(output)).unwrap()
}

pub fn failure(output: Output, reason: &str) {
    assert!(!output.status.success(), "CLI unexpectedly succeeded");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(reason),
        "missing expected diagnostic: {reason}"
    );
}

fn respond(mut stream: TcpStream, state: &Mutex<State>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (route, authorized, body) = {
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let route = line
            .trim_end()
            .strip_suffix(" HTTP/1.1")
            .unwrap()
            .to_owned();
        let mut length = 0;
        let mut authorized = false;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
            if name.eq_ignore_ascii_case("authorization") {
                assert!(value.trim().strip_prefix("Token ") == Some(TOKEN));
                authorized = true;
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        (
            route,
            authorized,
            if length == 0 {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            },
        )
    };
    let (status, body) = state.lock().unwrap().reply(&route, authorized, &body);
    let body = if status == 204 {
        String::new()
    } else {
        body.to_string()
    };
    write!(
        stream,
        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ).unwrap();
}

fn login(body: &Value) -> Value {
    let info = body["info"].as_str().unwrap();
    let signature = Signature::from_slice(&decode(&body["signature"])).unwrap();
    let verify = SigningKey::from_bytes(&SIGNING).verifying_key();
    assert!(verify.verify_strict(info.as_bytes(), &signature).is_ok());
    let info: Value = serde_json::from_str(info).unwrap();
    assert!(info["api_key_id"] == ID || info["api_key_id"] == "second-key");
    let client =
        PublicKey::from(<[u8; 32]>::try_from(decode(&info["session_public_key"])).unwrap());
    let ephemeral = SecretKey::generate(&mut OsRng);
    let (secret_key, secret_key_nonce) = seal(&cipher(&API_KEY), hex::encode(USER).as_bytes());
    let login = json!({
        "token": TOKEN,
        "session_secret_key": hex::encode(SESSION),
        "user": { "secret_key": secret_key, "secret_key_nonce": secret_key_nonce }
    });
    let (login_info, login_info_nonce) = seal(
        &SalsaBox::new(&client, &ephemeral),
        login.to_string().as_bytes(),
    );
    json!({
        "login_info":login_info,
        "login_info_nonce":login_info_nonce,
        "server_session_public_key":hex::encode(ephemeral.public_key().as_bytes())
    })
}

fn cipher(key: &[u8; 32]) -> XSalsa20Poly1305 {
    XSalsa20Poly1305::new(key.into())
}

fn stored(key: &[u8; 32], payload: &Value) -> Value {
    let (data, nonce) = seal(&cipher(key), payload.to_string().as_bytes());
    json!({"data":data,"data_nonce":nonce})
}

fn seal(cipher: &impl Aead<NonceSize = U24>, data: &[u8]) -> (String, String) {
    let nonce = XSalsa20Poly1305::generate_nonce(&mut OsRng);
    (
        hex::encode(cipher.encrypt(&nonce, data).unwrap()),
        hex::encode(nonce),
    )
}

fn decode(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn open_json(key: &[u8; 32], envelope: &Value, text: &str, nonce: &str) -> Value {
    let nonce: [u8; 24] = decode(&envelope[nonce]).try_into().unwrap();
    let bytes = cipher(key)
        .decrypt(&nonce.into(), decode(&envelope[text]).as_slice())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
