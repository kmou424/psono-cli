use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use super::*;

const SIGNING: [u8; 32] = [0x10; 32];
const TOKEN: &str = "session-token";
const STORE: &str = "password-store";
const SHARE: &str = "shared-folder";

struct Mock {
    store: Value,
    share: Value,
    secrets: HashMap<String, Value>,
    links: HashMap<String, String>,
    migrations: Vec<String>,
    reject_writes: Option<u16>,
    reject_store_save: bool,
    change_before_store_check: bool,
    store_reads: usize,
    session: Key,
    user: Key,
    datastore_key: Key,
    share_key: Key,
}

impl Mock {
    fn new(reject_writes: Option<u16>) -> Self {
        let share_key = Zeroizing::new([0x60; 32]);
        Self {
            store: json!({
                "revision_metadata": {"keep": true},
                "folders": [{"id": "mount", "name": "Shared", "share_id": SHARE,
                    "share_secret_key": hex::encode(*share_key), "folder_metadata": true}]
            }),
            share: json!({"share_metadata": true}),
            secrets: HashMap::new(),
            links: HashMap::new(),
            migrations: Vec::new(),
            reject_writes,
            reject_store_save: false,
            change_before_store_check: false,
            store_reads: 0,
            session: Zeroizing::new([0x30; 32]),
            user: Zeroizing::new([0x40; 32]),
            datastore_key: Zeroizing::new([0x50; 32]),
            share_key,
        }
    }

    fn reply(
        &mut self,
        request: &str,
        headers: HashMap<String, String>,
        bytes: &[u8],
    ) -> (u16, Value) {
        let mut parts = request.split_ascii_whitespace();
        let (method, path) = (parts.next().unwrap(), parts.next().unwrap());
        let path = path.strip_prefix("/server/").unwrap();
        if (method, path) == ("POST", "api-key/login/") {
            return (
                200,
                login_reply(
                    bytes,
                    SIGNING,
                    &Zeroizing::new([0x20; 32]),
                    &self.session,
                    &self.user,
                ),
            );
        }
        assert!(headers["authorization"] == format!("Token {TOKEN}"));
        let validator: Value = serde_json::from_str(&headers["authorization-validator"]).unwrap();
        let validator = unseal(&self.session, &validator, "text", "nonce");
        assert!(validator["request_device_fingerprint"] == "");
        let body = if method == "GET" {
            assert!(bytes.is_empty());
            Value::Null
        } else {
            let encrypted: Value = serde_json::from_slice(bytes).unwrap();
            assert!(encrypted.as_object().is_some_and(|body| body.len() == 2));
            let body = unseal(&self.session, &encrypted, "text", "nonce");
            if let Some(status) = self.reject_writes {
                return (status, json!({"detail": "mock-rejection-body"}));
            }
            body
        };
        let reply = match (method, path) {
            ("GET", "datastore/") => json!([{"id": STORE, "type": "password", "is_default": true}]),
            ("GET", "datastore/password-store/") => {
                self.store_reads += 1;
                if self.change_before_store_check && self.store_reads == 2 {
                    self.store["revision_metadata"]["changed"] = json!(true);
                }
                let mut payload = stored(&self.datastore_key, self.store.clone());
                let key = crypto::encrypt(&self.user, hex::encode(*self.datastore_key).as_bytes())
                    .unwrap();
                payload["secret_key"] = json!(key.text);
                payload["secret_key_nonce"] = json!(key.nonce);
                payload
            }
            ("GET", "share/shared-folder/") => stored(&self.share_key, self.share.clone()),
            ("PUT", "secret/") => {
                let link = string(&body, "link_id");
                let owner = parent(&body, "parent_datastore_id", "parent_share_id");
                assert!(
                    self.links
                        .insert(link.to_owned(), owner.to_owned())
                        .is_none()
                );
                let id = format!("item-{}", self.secrets.len() + 1);
                self.secrets.insert(id.clone(), body);
                json!({"secret_id": id})
            }
            ("POST", "secret/") => {
                let id = string(&body, "secret_id");
                assert!(self.secrets.contains_key(id));
                self.secrets.insert(id.to_owned(), body);
                json!({})
            }
            ("POST", "secret/link/") => {
                let owner = parent(&body, "new_parent_datastore_id", "new_parent_share_id");
                let old = self.links.get_mut(string(&body, "link_id")).unwrap();
                assert!(old != owner);
                self.migrations.push(owner.to_owned());
                *old = owner.to_owned();
                json!({})
            }
            ("DELETE", "secret/link/") => {
                assert!(self.links.remove(string(&body, "link_id")).is_some());
                return (204, Value::Null);
            }
            ("POST", "datastore/") => {
                if self.reject_store_save {
                    return (403, json!({"detail": "mock-rejection-body"}));
                }
                assert!(body["datastore_id"] == STORE);
                self.store = unseal(&self.datastore_key, &body, "data", "data_nonce");
                assert!(self.store["revision_metadata"]["keep"] == true);
                let mount = self.store["folders"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|folder| folder["id"] == "mount")
                    .unwrap();
                assert!(mount["folder_metadata"] == true);
                self.check_links(&self.store, STORE);
                json!({})
            }
            ("PUT", "share/") => {
                assert!(body["share_id"] == SHARE);
                self.share = unseal(&self.share_key, &body, "data", "data_nonce");
                assert!(self.share["share_metadata"] == true);
                self.check_links(&self.share, SHARE);
                json!({})
            }
            ("GET", path) if path.starts_with("secret/") => {
                let id = path.strip_prefix("secret/").unwrap().trim_end_matches('/');
                let saved = &self.secrets[id];
                json!({"data": saved["data"], "data_nonce": saved["data_nonce"]})
            }
            _ => panic!("unexpected vault request"),
        };
        (
            200,
            serde_json::to_value(seal(&self.session, reply)).unwrap(),
        )
    }

    fn check_links(&self, tree: &Value, owner: &str) {
        if let Some(items) = tree["items"].as_array() {
            for item in items {
                assert!(self.links[string(item, "id")] == owner);
                let key = crypto::key(string(item, "secret_key"), "mock entry key").unwrap();
                let entry = &self.secrets[string(item, "secret_id")];
                let data = unseal(&key, entry, "data", "data_nonce");
                assert!(data.is_object());
            }
        }
        if let Some(folders) = tree["folders"].as_array() {
            for folder in folders {
                self.check_links(folder, owner);
            }
        }
    }
}

fn stored(key: &Key, content: Value) -> Value {
    let data = seal(key, content);
    json!({"data": data.text, "data_nonce": data.nonce})
}

fn unseal(key: &Key, body: &Value, text: &str, nonce: &str) -> Value {
    let data = crypto::decrypt(key, string(body, text), string(body, nonce), "mock body").unwrap();
    crypto::json(&data, "mock content").unwrap()
}

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn parent<'a>(body: &'a Value, datastore: &str, share: &str) -> &'a str {
    match (body[datastore].as_str(), body[share].as_str()) {
        (Some(STORE), None) => STORE,
        (None, Some(SHARE)) => SHARE,
        _ => panic!("invalid parent"),
    }
}

struct Server {
    url: String,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Mock>>,
}

impl Server {
    fn start(mut mock: Mock) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}/server", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(3)))
                            .unwrap();
                        let (line, headers, body) = request(&mut stream);
                        let (status, body) = mock.reply(&line, headers, &body);
                        let body = if status == 204 {
                            String::new()
                        } else {
                            body.to_string()
                        };
                        write!(stream,
                            "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()).unwrap();
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(_) => panic!("could not accept mock connection"),
                }
            }
            mock
        });
        Self {
            url,
            done,
            worker: Some(worker),
        }
    }

    fn run(&self, args: &[&str]) -> anyhow::Result<Vec<u8>> {
        let mut output = Vec::new();
        let signing = hex::encode(SIGNING);
        let key = hex::encode([0x20; 32]);
        Cli::try_parse_from(
            [
                "psono-cli",
                "--server-url",
                &self.url,
                "--api-key-id",
                "example-key",
                "--api-key-private-key",
                &signing,
                "--api-key-secret-key",
                &key,
                "--no-proxy",
                "--no-cache",
            ]
            .into_iter()
            .chain(args.iter().copied()),
        )
        .map_err(|_| anyhow::anyhow!("mock command did not parse"))?
        .run(&mut output)?;
        Ok(output)
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_slice(&self.run(args).unwrap()).unwrap()
    }

    fn finish(mut self) -> Mock {
        self.done.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn vault_crud_and_folders_over_encrypted_http() {
    let server = Server::start(Mock::new(None));
    server.run(&["folder", "create", "Personal/Work"]).unwrap();
    server
        .run(&["folder", "rename", "Personal/Work", "Sites"])
        .unwrap();
    server.run(&["folder", "create", "Shared/Deploy"]).unwrap();
    let created = server.json(&[
        "create",
        "website_password",
        "--name",
        "Website",
        "--folder",
        "Personal/Sites",
        "--username",
        "fixture-user",
        "--generate",
        "--url",
        "https://example.com",
        "--urlfilter",
        "example.com",
        "--json",
    ]);
    let website = string(&created, "secret_id");
    let created = server.json(&[
        "create",
        "environment_variables",
        "--name",
        "Build",
        "--folder",
        "Shared/Deploy",
        "--env",
        "BUILD_MODE=fixture-env",
        "--json",
    ]);
    let env = string(&created, "secret_id");
    assert!(server.run(&["get", env, "-f", "env:BUILD_MODE"]).unwrap() == b"fixture-env\n");
    server
        .run(&["edit", env, "--env", "BUILD_MODE=fixture-edited"])
        .unwrap();
    server.run(&["move", env, "--to", "Shared"]).unwrap();
    server.run(&["delete", env]).unwrap();
    assert!(server.run(&["get", env, "-f", "env:BUILD_MODE"]).is_err());
    server.run(&["restore", env]).unwrap();
    assert!(server.run(&["get", env, "-f", "env:BUILD_MODE"]).unwrap() == b"fixture-edited\n");
    server.run(&["move", env, "--to", "Shared/Deploy"]).unwrap();
    let edit = server.json(&[
        "edit",
        website,
        "--name",
        "Renamed",
        "--notes",
        "fixture-note",
        "--urlfilter",
        "example.org",
        "--json",
    ]);
    assert!(edit["secret_id"] == website);
    assert!(server.run(&["get", "Renamed", "-f", "notes"]).unwrap() == b"fixture-note\n");
    let listing = server.json(&["list", "--json"]);
    assert!(
        listing
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["secret_id"] == website && item["urlfilter"] == "example.org")
    );
    server
        .run(&["move", website, "--to", "Shared/Deploy"])
        .unwrap();
    let tree = server.json(&["tree", "--folder", "Shared", "--depth", "0", "--json"]);
    assert_eq!(
        tree[0],
        json!({"name": "Shared", "path": "Shared", "share": true,
        "item_count": 2, "children": []})
    );
    server
        .run(&["move", website, "--to", "Personal/Sites"])
        .unwrap();
    server.run(&["delete", website]).unwrap();
    assert!(server.run(&["get", website]).is_err());
    server.run(&["restore", "Renamed"]).unwrap();
    assert!(server.run(&["get", website]).unwrap().len() == 25);
    server.run(&["delete", website]).unwrap();
    server.run(&["restore", website]).unwrap();
    server.run(&["delete", website, "--permanent"]).unwrap();
    assert!(server.run(&["get", website]).is_err());
    assert!(server.run(&["folder", "delete", "Shared/Deploy"]).is_err());
    assert!(
        server
            .run(&["folder", "move", "Personal/Sites", "--to", "Shared"])
            .is_err()
    );
    server
        .run(&["folder", "move", "Personal/Sites", "--to", "/"])
        .unwrap();
    server.run(&["folder", "delete", "Sites"]).unwrap();
    server
        .run(&["folder", "delete", "Shared/Deploy", "--recursive"])
        .unwrap();
    assert!(server.run(&["get", env, "-f", "env:BUILD_MODE"]).is_err());
    let mock = server.finish();
    assert_eq!(mock.migrations, [SHARE, STORE]);
    assert_eq!(mock.links.len(), 1);
}

#[test]
fn write_rejections_are_actionable_and_leave_tree_untouched() {
    for code in [400, 403] {
        let server = Server::start(Mock::new(Some(code)));
        let error = server
            .run(&[
                "create",
                "note",
                "--name",
                "Fixture",
                "--notes",
                "fixture-sensitive-input",
            ])
            .unwrap_err()
            .to_string();
        assert!(error.contains("write-enabled API key"));
        assert!(error.contains(&code.to_string()));
        assert!(!error.contains("mock-rejection-body"));
        assert!(!error.contains("fixture-sensitive-input"));
        let error = server
            .run(&["folder", "create", "Shared/Denied"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("write access to the datastore/share"));
        let mock = server.finish();
        assert!(mock.links.is_empty() && mock.secrets.is_empty());
        assert!(mock.share.get("folders").is_none());
    }
}

#[test]
fn other_editable_types_round_trip_and_passkey_reads_are_metadata_only() {
    let mut mock = Mock::new(None);
    let key = Zeroizing::new([0x70; 32]);
    mock.links.insert("passkey-link".into(), STORE.into());
    mock.store["items"] = json!([{"id":"passkey-link","type":"passkey","name":"Passkey",
        "secret_id":"passkey","secret_key":hex::encode(*key)}]);
    mock.secrets.insert(
        "passkey".into(),
        stored(
            &key,
            json!({
                "passkey_rp_id":"example.com","passkey_private_key":"fixture-private"
            }),
        ),
    );
    let server = Server::start(mock);

    let data = server.json(&["get", "Passkey", "-f", "json"]);
    assert!(data == json!({"passkey_rp_id":"example.com"}));
    let entries = server.json(&["list", "--json"]);
    assert!(entries[0]["metadata"] == data);
    assert!(server.run(&["edit", "Passkey", "--name", "Other"]).is_err());
    server.run(&["folder", "create", "Passkeys"]).unwrap();
    server
        .run(&["move", "Passkey", "--to", "Passkeys"])
        .unwrap();
    let moved = server.json(&["list", "--folder", "Passkeys", "--json"]);
    assert_eq!(moved.as_array().map(Vec::len), Some(1));
    assert_eq!(moved[0]["path"], "Passkeys");

    for (kind, fields, field, expected) in [
        (
            "application_password",
            r#"{"username":"fixture-user","password":"fixture-value"}"#,
            "password",
            "fixture-value",
        ),
        (
            "note",
            r#"{"notes":"fixture-note"}"#,
            "notes",
            "fixture-note",
        ),
        ("totp", r#"{"totp":"MZXQ"}"#, "totp", "MZXQ"),
        (
            "ssh_key",
            r#"{"public_key":"fixture-public","private_key":"fixture-private"}"#,
            "private_key",
            "fixture-private",
        ),
        (
            "credit_card",
            r#"{"number":"0000","name":"fixture","cvc":"000","valid_through":"12/30","pin":"0000"}"#,
            "json",
            "",
        ),
    ] {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(fields.as_bytes()).unwrap();
        let args = [
            "create",
            kind,
            "--name",
            kind,
            "--from-json",
            file.path().to_str().unwrap(),
            "--json",
        ];
        let created = server.json(&args);
        let id = string(&created, "secret_id");
        let output = server.run(&["get", id, "-f", field]).unwrap();
        if field == "json" {
            let output: Value = serde_json::from_slice(&output).unwrap();
            assert!(output["credit_card_valid_through"] == "12/30");
        } else {
            assert!(output.strip_suffix(b"\n") == Some(expected.as_bytes()));
        }
        server
            .run(&["edit", id, "--notes", "fixture-edited"])
            .unwrap();
        assert!(server.run(&["get", id, "-f", "notes"]).unwrap() == b"fixture-edited\n");
        server.run(&["move", id, "--to", "Shared"]).unwrap();
        server.run(&["delete", id]).unwrap();
        server.run(&["restore", id]).unwrap();
        server.run(&["delete", id, "--permanent"]).unwrap();
    }
    let mock = server.finish();
    assert_eq!(mock.migrations, [SHARE; 5]);
    assert_eq!(mock.links.len(), 1);
}

#[test]
fn vault_rejects_stale_tree_and_reports_partial_creation() {
    let mut mock = Mock::new(None);
    mock.change_before_store_check = true;
    let server = Server::start(mock);
    let error = server.run(&["folder", "create", "New"]).unwrap_err();
    assert!(error.to_string().contains("vault tree changed"));
    let mock = server.finish();
    assert!(mock.store["revision_metadata"]["changed"] == true);
    assert!(mock.store["folders"].as_array().unwrap().len() == 1);

    let mut mock = Mock::new(None);
    mock.reject_store_save = true;
    let server = Server::start(mock);
    let error = server
        .run(&["create", "note", "--name", "New"])
        .unwrap_err()
        .to_string();
    assert!(error.contains("secret \"item-1\" was created, but its tree could not be saved"));
    assert!(error.contains("write access"));
    let mock = server.finish();
    assert!(mock.secrets.len() == 1);
    assert!(mock.store.get("items").is_none());
}
