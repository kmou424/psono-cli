use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore, KeyInit, consts::U24},
};
use crypto_secretbox::XSalsa20Poly1305;
use rand_core::OsRng;
use serde_json::{Value, json};

#[path = "user_auth/lifecycle.rs"]
mod lifecycle;

const USER: &str = "user@example.com";
const PASSWORD: &[u8] = b"example passphrase\n";
const AUTHKEY: &str = "4ca6ede8c999ac55148eec1107c8656eaf62000594738796e564e64ab9a48af4c3c0b6cc71603f3d13764d8a8aa4dd35117a71894c4727e074d4d133fcbcb62e";
const PW_KEY: &str = "0967c5d8ea22a0364df79027b44803b8489c3db111cdca620c04b7c545423461";
const TOKEN: &str = "example-session-token";
const EXPIRY: &str = "2099-01-01T00:00:00+00:00";

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_psono-cli"));
    for name in [
        "PSONO_CREDENTIALS_JSON",
        "PSONO_API_KEY_ID",
        "PSONO_API_KEY_PRIVATE_KEY",
        "PSONO_API_KEY_SECRET_KEY",
        "PSONO_SERVER_URL",
        "PSONO_PROFILE",
        "PSONO_NO_CACHE",
        "PSONO_CACHE_TTL",
    ] {
        command.env_remove(name);
    }
    command
        .env("PSONO_CONFIG_DIR", dir)
        .env("PSONO_CACHE_DIR", dir.join("cache"))
        .arg("--no-proxy");
    command
}

fn run(mut command: Command, args: &[&str], input: Option<&[u8]>) -> Output {
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn success(output: Output) -> Vec<u8> {
    assert!(output.status.success(), "CLI exited unsuccessfully");
    output.stdout
}

fn json_output(output: Output) -> Value {
    serde_json::from_slice(&success(output)).unwrap()
}

fn mock_server(
    requests: usize,
    mut handler: impl FnMut(&str, &HashMap<String, String>, Value) -> (u16, Value) + Send + 'static,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}/server", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let worker = thread::spawn(move || {
        for _ in 0..requests {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "mock server timed out");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("mock accept failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (line, headers, body) = request(&mut stream);
            let (status, reply) = handler(&line, &headers, body);
            let reply = reply.to_string();
            write!(
                stream,
                "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len(),
            )
            .unwrap();
        }
    });
    (url, worker)
}

fn request(stream: &mut TcpStream) -> (String, HashMap<String, String>, Value) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut headers = HashMap::new();
    loop {
        let mut header = String::new();
        assert_ne!(reader.read_line(&mut header).unwrap(), 0);
        if header == "\r\n" {
            break;
        }
        let (name, value) = header.split_once(':').unwrap();
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let length = headers
        .get("content-length")
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (line.trim_end().to_owned(), headers, body)
}

#[test]
fn server_diagnostics_need_no_credentials() {
    let (url, worker) = mock_server(3, |line, headers, _| {
        assert!(!headers.contains_key("authorization"));
        match line {
            "GET /server/info/ HTTP/1.1" => (
                200,
                json!({"info": "{\"version\":\"1.2.3\",\"public_key\":\"example\"}","signature":"example"}),
            ),
            "GET /server/healthcheck/ HTTP/1.1" => (200, json!({"db_read": {"healthy": true}})),
            "GET /server/unhealthy/healthcheck/ HTTP/1.1" => {
                (400, json!({"db_read": {"healthy": false}}))
            }
            _ => panic!("unexpected request route"),
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let info = json_output(run(
        cli(dir.path()),
        &["server", "info", "--server-url", &url, "--json"],
        None,
    ));
    assert_eq!(info["version"], "1.2.3");
    assert!(info.get("info").is_none());
    let health = json_output(run(
        cli(dir.path()),
        &["server", "healthcheck", "--server-url", &url, "--json"],
        None,
    ));
    assert_eq!(health["db_read"]["healthy"], true);
    let unhealthy = run(
        cli(dir.path()),
        &[
            "server",
            "healthcheck",
            "--server-url",
            &format!("{url}/unhealthy"),
            "--json",
        ],
        None,
    );
    assert!(!unhealthy.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&unhealthy.stdout).unwrap()["db_read"]["healthy"],
        false
    );
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    worker.join().unwrap();
}

#[test]
fn server_diagnostics_ignore_api_key_inputs_and_print_non_200_json_bodies() {
    let (url, worker) = mock_server(4, |line, headers, _| {
        assert!(!headers.contains_key("authorization"));
        match line {
            "GET /server/profile/info/ HTTP/1.1" => (200, json!({"version": "profile"})),
            "GET /server/profile/healthcheck/ HTTP/1.1" => (503, json!({"healthy": false})),
            "GET /server/env/healthcheck/ HTTP/1.1" => (201, json!({"source": "env"})),
            "GET /server/flag/info/ HTTP/1.1" => (200, json!({"version": "flag"})),
            _ => panic!("unexpected diagnostics route"),
        }
    });
    let dir = tempfile::tempdir().unwrap();
    success(run(
        cli(dir.path()),
        &["config", "set", "server_url", &format!("{url}/profile")],
        None,
    ));
    let diagnostic = || {
        let mut process = cli(dir.path());
        process.env("PSONO_API_KEY_ID", "unrelated-key");
        process
    };
    let info = json_output(run(diagnostic(), &["server", "info", "--json"], None));
    assert_eq!(info["version"], "profile");
    let health = run(diagnostic(), &["server", "healthcheck"], None);
    assert!(!health.status.success());
    assert_eq!(health.stdout, b"healthy: false\n");
    assert!(String::from_utf8_lossy(&health.stderr).contains("503"));

    let env_diagnostic = || {
        let mut process = diagnostic();
        process.env("PSONO_SERVER_URL", format!("{url}/env"));
        process
    };
    let health = run(env_diagnostic(), &["server", "healthcheck", "--json"], None);
    assert!(!health.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&health.stdout).unwrap(),
        json!({"source": "env"})
    );
    assert!(String::from_utf8_lossy(&health.stderr).contains("201"));
    let info = json_output(run(
        env_diagnostic(),
        &[
            "server",
            "info",
            "--server-url",
            &format!("{url}/flag"),
            "--json",
        ],
        None,
    ));
    assert_eq!(info["version"], "flag");
    worker.join().unwrap();
}

#[test]
fn explicit_api_key_inputs_never_load_or_write_local_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "not valid TOML").unwrap();
    let mut env_input = cli(dir.path());
    env_input.env(
        "PSONO_CREDENTIALS_JSON",
        r#"{
        "server_url": "https://example.com/server",
        "api_key_id": "example-id",
        "api_key_private_key": "example",
        "api_key_secret_key": "example"
    }"#,
    );
    let env_status = json_output(run(env_input, &["status", "--json"], None));
    assert_eq!(env_status["auth_mode"], "api_key");
    assert_eq!(env_status["server_url"], "https://example.com/server");
    assert!(env_status["expires_at"].is_null());
    let stdin_status = json_output(run(
        cli(dir.path()),
        &[
            "whoami",
            "--credentials-stdin",
            "--profile",
            "other",
            "--json",
        ],
        Some(
            br#"{
        "server_url": "https://example.org/server",
        "api_key_id": "example-id",
        "api_key_private_key": "example",
        "api_key_secret_key": "example"
    }"#,
        ),
    ));
    assert_eq!(stdin_status["profile"], "other");
    assert_eq!(stdin_status["auth_mode"], "api_key");
    let partial = run(
        cli(dir.path()),
        &["list", "--api-key-id", "example-id"],
        None,
    );
    assert!(!partial.status.success());
    assert!(String::from_utf8_lossy(&partial.stderr).contains("missing credential: server URL"));
    assert_eq!(std::fs::read_to_string(path).unwrap(), "not valid TOML");
    assert!(!dir.path().join("sessions").exists());
}

#[test]
fn cli_manages_default_and_explicit_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    for name in ["primary", "secondary"] {
        success(run(
            cli(dir),
            &[
                "config",
                "set",
                "server_url",
                "https://example.com/server",
                "--profile",
                name,
            ],
            None,
        ));
    }
    success(run(
        cli(dir),
        &["config", "profile", "use", "primary"],
        None,
    ));
    let mut selected = cli(dir);
    selected.env("PSONO_PROFILE", "secondary");
    let list = json_output(run(
        selected,
        &["config", "profile", "list", "--json"],
        None,
    ));
    assert_eq!(list[0]["name"], "primary");
    assert_eq!(list[0]["active"], false);
    assert_eq!(list[1]["name"], "secondary");
    assert_eq!(list[1]["active"], true);
    success(run(
        cli(dir),
        &["config", "profile", "remove", "primary"],
        None,
    ));
    let config = json_output(run(cli(dir), &["config", "show", "--json"], None));
    assert!(config["default_profile"].is_null());
    assert!(config["profiles"].get("primary").is_none());
}

#[test]
fn login_with_totp_saves_session_for_vault_and_logout() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (url, worker) = account_server(&["google_authenticator_2fa"], false, 12);
    success(run(
        cli(dir),
        &["--profile", "work", "config", "set", "server_url", &url],
        None,
    ));
    success(run(
        cli(dir),
        &["--profile", "work", "config", "set", "username", USER],
        None,
    ));
    success(run(cli(dir), &["config", "profile", "use", "work"], None));
    let login = run(
        cli(dir),
        &["login", "--password-stdin", "--totp", "042000"],
        Some(PASSWORD),
    );
    assert!(!String::from_utf8_lossy(&login.stderr).contains(TOKEN));
    assert!(!String::from_utf8_lossy(&login.stdout).contains(TOKEN));
    success(login);
    assert!(!dir.join("cache").exists());
    let unrelated_cache_path = dir.join("cache");
    std::fs::write(&unrelated_cache_path, b"not a cache directory").unwrap();
    let path = dir.join("sessions/work.session");
    let key = dir.join("sessions/work.key");
    for file in [&path, &key] {
        assert!(file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
    let stored = std::fs::read_to_string(&path).unwrap();
    assert!(!stored.contains(TOKEN));
    assert!(!stored.contains("example passphrase"));
    assert!(!stored.contains(USER));

    let mut stateless = cli(dir);
    stateless
        .env("PSONO_API_KEY_ID", "example")
        .env("PSONO_API_KEY_PRIVATE_KEY", "example")
        .env("PSONO_API_KEY_SECRET_KEY", "example")
        .env("PSONO_SERVER_URL", &url);
    let api_status = json_output(run(stateless, &["status", "--json"], None));
    assert_eq!(api_status["auth_mode"], "api_key");
    for args in [
        &["sync"][..],
        &["cache", "status"],
        &["cache", "clear"],
        &["--offline", "list"],
    ] {
        let output = run(cli(dir), args, None);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("require"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("API key credentials"));
    }

    for command in ["status", "whoami"] {
        let status = json_output(run(cli(dir), &[command, "--json"], None));
        assert_eq!(status["profile"], "work");
        assert_eq!(status["auth_mode"], "user_session");
        assert_eq!(status["server_url"], url);
        assert_eq!(status["username"], USER);
        assert_eq!(status["expires_at"], "2099-01-01T00:00:00Z");
        assert_eq!(status["active"], true);
    }
    let list = json_output(run(cli(dir), &["list", "--json"], None));
    assert_eq!(list[0]["name"], "Example Account");
    let pending = json_output(run(
        cli(dir),
        &["share", "list", "--pending", "--json"],
        None,
    ));
    assert!(pending[0]["title"] == "Example Share" && pending[0]["status"] == "pending");
    assert!(success(run(cli(dir), &["get", "Example Account"], None)) == b"example-field-value\n");
    success(run(cli(dir), &["logout"], None));
    assert!(!path.exists());
    assert!(!key.exists());
    let status = json_output(run(cli(dir), &["status", "--json"], None));
    assert_eq!(status["auth_mode"], "none");
    assert_eq!(status["active"], false);
    assert!(std::fs::read(&unrelated_cache_path).unwrap() == b"not a cache directory");
    worker.join().unwrap();
}

#[test]
fn login_with_yubikey_otp() {
    let dir = tempfile::tempdir().unwrap();
    let (url, worker) = account_server(&["google_authenticator_2fa", "yubikey_otp_2fa"], false, 5);
    success(run(
        cli(dir.path()),
        &[
            "login",
            "--server-url",
            &url,
            "--username",
            USER,
            "--password-stdin",
            "--yubikey-otp",
            "example-otp",
        ],
        Some(PASSWORD),
    ));
    assert!(dir.path().join("sessions/default.session").exists());
    worker.join().unwrap();
}

#[test]
fn login_verifies_both_factors_when_the_server_requires_all() {
    let dir = tempfile::tempdir().unwrap();
    let (url, worker) = account_server(&["google_authenticator_2fa", "yubikey_otp_2fa"], true, 6);
    success(run(
        cli(dir.path()),
        &[
            "login",
            "--server-url",
            &url,
            "--username",
            USER,
            "--password-stdin",
            "--totp",
            "042000",
            "--yubikey-otp",
            "example-otp",
        ],
        Some(PASSWORD),
    ));
    worker.join().unwrap();
}

#[test]
fn webauthn_only_account_gets_actionable_error_without_saved_session() {
    let dir = tempfile::tempdir().unwrap();
    let (url, worker) = account_server(&["webauthn_2fa"], false, 3);
    let output = run(
        cli(dir.path()),
        &[
            "login",
            "--server-url",
            &url,
            "--username",
            USER,
            "--password-stdin",
        ],
        Some(PASSWORD),
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("browser-only WebAuthn is unsupported")
    );
    assert!(!dir.path().join("sessions").exists());
    worker.join().unwrap();
}

fn account_server(
    factors: &'static [&str],
    require_all: bool,
    requests: usize,
) -> (String, thread::JoinHandle<()>) {
    let server = SecretKey::generate(&mut OsRng);
    let session = SecretKey::generate(&mut OsRng);
    let user = SecretKey::generate(&mut OsRng);
    let session_key = [0x20; 32];
    let user_key = [0x30; 32];
    let datastore_key = [0x40; 32];
    let entry_key = [0x50; 32];
    let pw_key: [u8; 32] = hex::decode(PW_KEY).unwrap().try_into().unwrap();
    let mut mfa_verified = 0;
    let mut active = false;
    let mut prelogin = false;
    let mut logged_in = false;
    mock_server(requests, move |line, headers, body| {
        if logged_in {
            assert!(
                headers
                    .get("authorization")
                    .is_some_and(|value| value == &format!("Token {TOKEN}"))
            );
        } else {
            assert!(!headers.contains_key("authorization"));
        }
        let response = match line {
            "GET /server/info/ HTTP/1.1" => {
                json!({"info": json!({"public_key": hex::encode(server.public_key().as_bytes()), "multifactor_enabled": require_all}).to_string()})
            }
            "POST /server/authentication/prelogin/ HTTP/1.1" => {
                prelogin = true;
                assert_eq!(body, json!({"username":USER}));
                json!({"hashing_algorithm":"scrypt","hashing_parameters":{"u":4,"r":1,"p":1,"l":64}})
            }
            "POST /server/authentication/login/ HTTP/1.1" => {
                assert!(prelogin);
                logged_in = true;
                let client =
                    PublicKey::from(<[u8; 32]>::try_from(decode(&body["public_key"])).unwrap());
                let cipher = SalsaBox::new(&client, &server);
                let login = open(&cipher, &body["login_info"], &body["login_info_nonce"]);
                let login: Value = serde_json::from_slice(&login).unwrap();
                assert_eq!(login["username"], USER);
                assert!(login["authkey"].as_str() == Some(AUTHKEY));
                assert_eq!(login["client_type"], "webclient");
                assert_eq!(login["device_description"], "psono-cli");
                assert!(login.get("password").is_none());
                let (session_secret_key, session_secret_key_nonce) = seal(
                    &SalsaBox::new(&client, &session),
                    hex::encode(session_key).as_bytes(),
                );
                let (user_validator, user_validator_nonce) = seal(
                    &SalsaBox::new(&user.public_key(), &session),
                    b"example-validator",
                );
                let (private_key, private_key_nonce) = seal(
                    &XSalsa20Poly1305::new((&pw_key).into()),
                    hex::encode(user.to_bytes()).as_bytes(),
                );
                let login = json!({
                    "token": TOKEN,
                    "session_public_key": hex::encode(session.public_key().as_bytes()),
                    "session_secret_key": session_secret_key,
                    "session_secret_key_nonce": session_secret_key_nonce,
                    "user_validator": user_validator,
                    "user_validator_nonce": user_validator_nonce,
                    "session_valid_till": EXPIRY,
                    "required_multifactors": factors,
                    "user": {
                        "username": USER, "user_sauce": "example sauce",
                        "public_key": hex::encode(user.public_key().as_bytes()),
                        "private_key": private_key, "private_key_nonce": private_key_nonce
                    }
                });
                let (login_info, login_info_nonce) = seal(&cipher, login.to_string().as_bytes());
                json!({"login_info":login_info, "login_info_nonce":login_info_nonce})
            }
            "POST /server/authentication/ga-verify/ HTTP/1.1" => {
                assert!(factors.contains(&"google_authenticator_2fa"));
                assert!(body["ga_token"] == "042000");
                mfa_verified += 1;
                json!({})
            }
            "POST /server/authentication/yubikey-otp-verify/ HTTP/1.1" => {
                assert!(factors.contains(&"yubikey_otp_2fa"));
                assert!(body["yubikey_otp"] == "example-otp");
                mfa_verified += 1;
                json!({})
            }
            "POST /server/authentication/activate-token/ HTTP/1.1" => {
                assert_eq!(mfa_verified, if require_all { factors.len() } else { 1 });
                active = true;
                let proof = open(
                    &XSalsa20Poly1305::new((&session_key).into()),
                    &body["verification"],
                    &body["verification_nonce"],
                );
                assert!(proof == b"example-validator");
                let (secret_key, secret_key_nonce) = seal(
                    &XSalsa20Poly1305::new((&pw_key).into()),
                    hex::encode(user_key).as_bytes(),
                );
                json!({"user":{"secret_key":secret_key, "secret_key_nonce":secret_key_nonce}})
            }
            "GET /server/datastore/ HTTP/1.1" => {
                assert!(active);
                let validator: Value =
                    serde_json::from_str(&headers["authorization-validator"]).unwrap();
                let validator = open(
                    &XSalsa20Poly1305::new((&session_key).into()),
                    &validator["text"],
                    &validator["nonce"],
                );
                let validator: Value = serde_json::from_slice(&validator).unwrap();
                assert!(validator["request_time"].is_string());
                json!({"datastores":[{"id":"example-store", "type":"password","is_default":true}]})
            }
            "GET /server/datastore/example-store/ HTTP/1.1" => {
                assert!(active);
                let (secret_key, secret_key_nonce) = seal(
                    &XSalsa20Poly1305::new((&user_key).into()),
                    hex::encode(datastore_key).as_bytes(),
                );
                let tree = json!({"items":[{"name":"Example Account","secret_id":"example-entry","secret_key":hex::encode(entry_key)}]});
                let (data, data_nonce) = seal(
                    &XSalsa20Poly1305::new((&datastore_key).into()),
                    tree.to_string().as_bytes(),
                );
                let datastore = json!({"secret_key":secret_key,"secret_key_nonce":secret_key_nonce,"data":data,"data_nonce":data_nonce});
                let (text, nonce) = seal(
                    &XSalsa20Poly1305::new((&session_key).into()),
                    datastore.to_string().as_bytes(),
                );
                json!({"text":text,"nonce":nonce})
            }
            "GET /server/secret/example-entry/ HTTP/1.1" => {
                assert!(active);
                let entry = json!({"website_password_password":"example-field-value"});
                let (data, data_nonce) = seal(
                    &XSalsa20Poly1305::new((&entry_key).into()),
                    entry.to_string().as_bytes(),
                );
                json!({"data":data,"data_nonce":data_nonce})
            }
            "GET /server/share/ HTTP/1.1" => {
                assert!(active);
                let sender = SecretKey::generate(&mut OsRng);
                let share = [0x60; 32];
                let (key, nonce) = seal(
                    &SalsaBox::new(&user.public_key(), &sender),
                    hex::encode(share).as_bytes(),
                );
                let (title, title_nonce) =
                    seal(&XSalsa20Poly1305::new((&share).into()), b"Example Share");
                json!({"shares":[{
                    "id":"example-share","share_right_id":"pending-right",
                    "share_right_read":true,"share_right_write":false,"share_right_grant":false,
                    "share_right_accepted":null,"share_right_key_type":"asymmetric",
                    "share_right_key":key,"share_right_key_nonce":nonce,
                    "share_right_title":title,"share_right_title_nonce":title_nonce,
                    "share_right_create_user_public_key":hex::encode(sender.public_key().as_bytes())
                }]})
            }
            "POST /server/authentication/logout/ HTTP/1.1" => {
                assert!(active);
                active = false;
                json!({"success":"Logged out"})
            }
            _ => panic!("unexpected request route"),
        };
        (200, response)
    })
}

fn decode(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn seal(cipher: &impl Aead<NonceSize = U24>, data: &[u8]) -> (String, String) {
    let nonce = XSalsa20Poly1305::generate_nonce(&mut OsRng);
    (
        hex::encode(cipher.encrypt(&nonce, data).unwrap()),
        hex::encode(nonce),
    )
}

fn open(cipher: &impl Aead<NonceSize = U24>, text: &Value, nonce: &Value) -> Vec<u8> {
    let nonce: [u8; 24] = decode(nonce).try_into().unwrap();
    cipher
        .decrypt(&nonce.into(), decode(text).as_slice())
        .unwrap()
}
