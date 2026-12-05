use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::*;

#[path = "lifecycle/ergonomics.rs"]
mod ergonomics;

const OWNER: Account = Account {
    id: "owner-key",
    token: "owner",
    sign: [1; 32],
    api: [2; 32],
    private: [3; 32],
    user: [4; 32],
    session: [5; 32],
    store: [6; 32],
};
const READER: Account = Account {
    id: "reader-key",
    token: "reader",
    sign: [11; 32],
    api: [12; 32],
    private: [13; 32],
    user: [14; 32],
    session: [15; 32],
    store: [16; 32],
};
const ENTRY_KEY: [u8; 32] = [21; 32];
const SHARE_KEY: [u8; 32] = [22; 32];
const LOGIN: &str = "POST /server/api-key/login/ HTTP/1.1";
const STORES: &str = "GET /server/datastore/ HTTP/1.1";
const STORE: &str = "GET /server/datastore/store/ HTTP/1.1";
const SAVE: &str = "POST /server/datastore/ HTTP/1.1";
const SHARES: &str = "GET /server/share/ HTTP/1.1";

#[derive(Clone, Copy)]
struct Account {
    id: &'static str,
    token: &'static str,
    sign: [u8; 32],
    api: [u8; 32],
    private: [u8; 32],
    user: [u8; 32],
    session: [u8; 32],
    store: [u8; 32],
}

impl Account {
    fn credentials(self, url: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(json!({
            "server_url": url, "api_key_id": self.id,
            "api_key_private_key": hex::encode(self.sign), "api_key_secret_key": hex::encode(self.api)
        }).to_string().into_bytes())
    }

    fn login(self, body: &Value) -> Value {
        let verify = SigningKey::from_bytes(&self.sign).verifying_key();
        let user = wrap(
            &self.api,
            hex::encode(self.user).as_bytes(),
            "secret_key",
            "secret_key_nonce",
        );
        let private = wrap(
            &self.api,
            hex::encode(self.private).as_bytes(),
            "private_key",
            "private_key_nonce",
        );
        login(
            body,
            self.id,
            &verify,
            self.token,
            &self.session,
            json!({
                "secret_key": user["secret_key"], "secret_key_nonce": user["secret_key_nonce"],
                "private_key": private["private_key"], "private_key_nonce": private["private_key_nonce"]
            }),
        )
    }

    fn store(self, tree: &Value) -> Value {
        let mut stored = wrap(
            &self.user,
            hex::encode(self.store).as_bytes(),
            "secret_key",
            "secret_key_nonce",
        );
        let data = wrap(
            &self.store,
            tree.to_string().as_bytes(),
            "data",
            "data_nonce",
        );
        stored["data"] = data["data"].clone();
        stored["data_nonce"] = data["data_nonce"].clone();
        stored
    }

    fn request(self, headers: &HashMap<String, String>, body: &Value) -> Value {
        assert!(headers["authorization"] == format!("Token {}", self.token));
        let validator: Value = serde_json::from_str(&headers["authorization-validator"]).unwrap();
        assert!(open_json(&self.session, &validator, "text", "nonce")["request_time"].is_string());
        if body.is_null() {
            Value::Null
        } else {
            open_json(&self.session, body, "text", "nonce")
        }
    }
}

fn login(
    body: &Value,
    id: &str,
    verify: &VerifyingKey,
    token: &str,
    session: &[u8; 32],
    user: Value,
) -> Value {
    let info = body["info"].as_str().unwrap();
    let signature = Signature::from_slice(&decode(&body["signature"])).unwrap();
    assert!(
        verify.verify_strict(info.as_bytes(), &signature).is_ok(),
        "signature did not validate for fixture {id}"
    );
    let info: Value = serde_json::from_str(info).unwrap();
    assert!(info["api_key_id"] == id);
    let peer = PublicKey::from(<[u8; 32]>::try_from(decode(&info["session_public_key"])).unwrap());
    let server = SecretKey::generate(&mut OsRng);
    let reply = json!({"token": token, "session_secret_key": hex::encode(session), "user": user});
    let (text, nonce) = seal(&SalsaBox::new(&peer, &server), reply.to_string().as_bytes());
    json!({"login_info":text,"login_info_nonce":nonce,"server_session_public_key":hex::encode(server.public_key().as_bytes())})
}

fn wrap(key: &[u8; 32], input: &[u8], field: &str, nonce_field: &str) -> Value {
    let (text, nonce) = seal(&XSalsa20Poly1305::new(key.into()), input);
    json!({field: text, nonce_field: nonce})
}

fn unbox(key: &[u8; 32], body: &Value, field: &str, nonce: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(open(
        &XSalsa20Poly1305::new(key.into()),
        &body[field],
        &body[nonce],
    ))
}

fn open_json(key: &[u8; 32], body: &Value, field: &str, nonce: &str) -> Value {
    serde_json::from_slice(&unbox(key, body, field, nonce)).unwrap()
}

fn read_key(key: &[u8; 32], body: &Value, field: &str, nonce: &str) -> [u8; 32] {
    let mut result = [0; 32];
    hex::decode_to_slice(&*unbox(key, body, field, nonce), &mut result).unwrap();
    result
}

fn response(account: Account, payload: Value) -> (u16, Value) {
    (
        200,
        wrap(
            &account.session,
            payload.to_string().as_bytes(),
            "text",
            "nonce",
        ),
    )
}

fn stores() -> Value {
    json!({"datastores": [{"id": "store", "type": "password", "is_default": true}]})
}

fn entry() -> Value {
    json!({"id":"first-link","name":"Sample","type":"note","secret_id":"sample","secret_key":hex::encode(ENTRY_KEY)})
}

fn command(dir: &Path, bundle: &[u8], args: &[&str]) -> Output {
    let mut process = cli(dir);
    process.arg("--credentials-stdin");
    run(process, args, Some(bundle))
}

fn team_folder() -> Value {
    json!({"id":"folder-link","name":"Team","items":[entry()],
        "folders":[{"name":"Nested","items":[{"id":"second-link","name":"Second","secret_id":"second","type":"note","secret_key":hex::encode(ENTRY_KEY)}]}]
    })
}

#[test]
fn share_create_migrates_nested_links_and_saves_only_the_pointer() {
    let folder = team_folder();
    assert_share_creation(folder.clone(), folder);
}

#[test]
fn share_create_excludes_deleted_items_and_folders_from_payload_and_migrations() {
    let folder = team_folder();
    let mut incoming = folder.clone();
    let deleted_item = json!({"id":"deleted-link","name":"Deleted","secret_id":"deleted",
        "type":"note","deleted":true});
    incoming["items"].as_array_mut().unwrap().push(deleted_item);
    let nested = &mut incoming["folders"][0];
    nested["items"].as_array_mut().unwrap().push(json!({
        "id":"nested-deleted-link","name":"Deleted nested","secret_id":"nested-deleted",
        "type":"note","deleted":true
    }));
    nested["folders"] = json!([{"name":"Deleted folder","deleted":true,"items":[
        {"id":"hidden-link","name":"Hidden","secret_id":"hidden","type":"note"}
    ]}]);
    assert_share_creation(incoming, folder);
}

#[test]
fn share_create_rebases_nested_share_paths_to_the_new_share_root() {
    let mut folder = team_folder();
    let key = hex::encode(SHARE_KEY);
    folder["folders"][0]["id"] = json!("nested-folder");
    folder["folders"][0]["folders"] = json!([
        {"id":"nested-mount","name":"Nested share","share_id":"nested","share_secret_key":key}
    ]);
    let mut expected = folder.clone();
    expected["share_index"] = json!({
        "nested":{"secret_key":key,"paths":[["nested-folder","nested-mount"]]}
    });
    assert_share_creation(folder, expected);
}

fn assert_share_creation(folder: Value, mut expected_payload: Value) {
    let dir = tempfile::tempdir().unwrap();
    let initial = json!({"folders":[folder],"keep":true});
    expected_payload.as_object_mut().unwrap().remove("name");
    let mut share_key = None;
    let mut migrations = Vec::new();
    let (url, worker) = mock_server(9, move |line, headers, body| {
        if line == LOGIN {
            return (200, OWNER.login(&body));
        }
        let body = OWNER.request(headers, &body);
        let reply = match line {
            STORES => stores(),
            STORE => OWNER.store(&initial),
            "POST /server/share/ HTTP/1.1" => {
                assert!(share_key.is_none());
                assert!(
                    body["link_id"] == "folder-link"
                        && body["parent_datastore_id"] == "store"
                        && body["key_type"] == "symmetric"
                );
                let key = read_key(&OWNER.user, &body, "key", "key_nonce");
                let data = open_json(&key, &body, "data", "data_nonce");
                assert!(data == expected_payload);
                share_key = Some(key);
                json!({"share_id":"new-share"})
            }
            "POST /server/secret/link/ HTTP/1.1" => {
                assert!(share_key.is_some() && body["new_parent_share_id"] == "new-share");
                migrations.push(body["link_id"].as_str().unwrap().to_owned());
                json!({})
            }
            SAVE => {
                assert!(
                    migrations == ["first-link", "second-link"] && body["datastore_id"] == "store"
                );
                let store = open_json(&OWNER.store, &body, "data", "data_nonce");
                let key = hex::encode(share_key.unwrap());
                assert!(
                    store
                        == json!({
                            "folders":[{"id":"folder-link","name":"Team","share_id":"new-share","share_secret_key":key}],
                            "share_index":{"new-share":{"secret_key":key,"paths":[["folder-link"]]}},
                            "keep":true
                        })
                );
                json!({})
            }
            _ => panic!("unexpected share creation route"),
        };
        response(OWNER, reply)
    });
    let output = success(command(
        dir.path(),
        &OWNER.credentials(&url),
        &["share", "create", "Team"],
    ));
    assert_eq!(output, b"Created share new-share\n");
    worker.join().unwrap();
}

#[test]
fn share_accept_retries_mount_after_server_acceptance_without_duplicating_it() {
    let dir = tempfile::tempdir().unwrap();
    let title = wrap(
        &SHARE_KEY,
        b"Shared Notes",
        "share_right_title",
        "share_right_title_nonce",
    );
    let sender = SecretKey::from(OWNER.private);
    let cipher = SalsaBox::new(&SecretKey::from(READER.private).public_key(), &sender);
    let (key, nonce) = seal(&cipher, hex::encode(SHARE_KEY).as_bytes());
    let mut right = json!({
        "id":"shared","share_right_id":"reader-right","share_right_accepted":null,
        "share_right_read":true,"share_right_write":false,"share_right_grant":false,
        "share_right_key_type":"asymmetric","share_right_key":key,"share_right_key_nonce":nonce,
        "share_right_title":title["share_right_title"],"share_right_title_nonce":title["share_right_title_nonce"],
        "share_right_create_user_public_key":hex::encode(sender.public_key().as_bytes())
    });
    let mut store = json!({});
    let mut saves = 0;
    let (url, worker) = mock_server(8 + 7 + 4, move |line, headers, body| {
        if line == LOGIN {
            return (200, READER.login(&body));
        }
        let body = READER.request(headers, &body);
        let reply = match line {
            SHARES => json!({"shares":[right]}),
            STORES => stores(),
            STORE => READER.store(&store),
            "POST /server/share/right/accept/ HTTP/1.1" => {
                assert!(right["share_right_accepted"].is_null());
                assert!(body["share_right_id"] == "reader-right");
                assert!(body["key_type"] == "symmetric");
                assert!(read_key(&READER.user, &body, "key", "key_nonce") == SHARE_KEY);
                right["share_right_accepted"] = json!(true);
                right["share_right_key_type"] = body["key_type"].clone();
                right["share_right_key"] = body["key"].clone();
                right["share_right_key_nonce"] = body["key_nonce"].clone();
                json!({})
            }
            SAVE => {
                saves += 1;
                if saves == 1 {
                    return (503, json!({}));
                }
                assert!(saves == 2 && body["datastore_id"] == "store");
                store = open_json(&READER.store, &body, "data", "data_nonce");
                assert!(store["folders"].as_array().unwrap().len() == 1);
                let mount = &store["folders"][0];
                assert!(mount["name"] == "Shared Notes" && mount["share_id"] == "shared");
                assert!(mount["share_secret_key"] == hex::encode(SHARE_KEY));
                json!({})
            }
            _ => panic!("unexpected share recovery route"),
        };
        response(READER, reply)
    });
    let bundle = READER.credentials(&url);
    let args = ["share", "accept", "reader-right"];
    let initial = command(dir.path(), &bundle, &args);
    assert!(!initial.status.success());
    assert!(
        String::from_utf8_lossy(&initial.stderr).contains("datastore pointer could not be saved")
    );
    success(command(dir.path(), &bundle, &args));
    success(command(
        dir.path(),
        &bundle,
        &["share", "accept", "reader-right", "--mount", "Other Name"],
    ));
    worker.join().unwrap();
}

#[test]
fn saving_a_share_tree_removes_index_paths_for_deleted_subtrees() {
    let dir = tempfile::tempdir().unwrap();
    let key = hex::encode(SHARE_KEY);
    let store = json!({"folders":[{
        "id":"outer-mount","name":"Shared","share_id":"shared","share_secret_key":key
    }]});
    let mut share = json!({
        "folders":[{
            "id":"parent","name":"Parent","folders":[{
                "id":"nested-mount","name":"Nested","share_id":"nested","share_secret_key":key
            }]
        }],
        "share_index":{"stale":{}}
    });
    let mut saves = 0;
    let (url, worker) = mock_server(14, move |line, headers, body| {
        if line == LOGIN {
            return (200, OWNER.login(&body));
        }
        let body = OWNER.request(headers, &body);
        let reply = match line {
            STORES => stores(),
            STORE => OWNER.store(&store),
            "GET /server/share/shared/ HTTP/1.1" => wrap(
                &SHARE_KEY,
                &serde_json::to_vec(&share).unwrap(),
                "data",
                "data_nonce",
            ),
            "GET /server/share/nested/ HTTP/1.1" => wrap(&SHARE_KEY, b"{}", "data", "data_nonce"),
            "PUT /server/share/ HTTP/1.1" => {
                assert!(body["share_id"] == "shared");
                share = open_json(&SHARE_KEY, &body, "data", "data_nonce");
                saves += 1;
                if saves == 1 {
                    assert!(share["folders"][0]["name"] == "Renamed");
                    assert!(
                        share["share_index"]
                            == json!({
                                "nested":{"secret_key":key,"paths":[["parent","nested-mount"]]}
                            })
                    );
                } else {
                    assert!(saves == 2 && share["folders"][0]["deleted"] == true);
                    assert!(share.get("share_index").is_none());
                }
                json!({})
            }
            _ => panic!("unexpected share tree route"),
        };
        response(OWNER, reply)
    });
    let credentials = OWNER.credentials(&url);
    success(command(
        dir.path(),
        &credentials,
        &["folder", "rename", "Shared/Parent", "Renamed"],
    ));
    success(command(
        dir.path(),
        &credentials,
        &["folder", "delete", "Shared/Renamed", "--recursive"],
    ));
    worker.join().unwrap();
}

#[test]
fn permanent_delete_refuses_to_write_without_a_link_id() {
    let dir = tempfile::tempdir().unwrap();
    let (url, worker) = mock_server(3, move |line, headers, body| {
        if line == LOGIN {
            return (200, OWNER.login(&body));
        }
        OWNER.request(headers, &body);
        match line {
            STORES => response(OWNER, stores()),
            STORE => response(
                OWNER,
                OWNER.store(&json!({"items":[{
                    "name":"Sample","type":"note","secret_id":"sample","deleted":true,
                    "link_id":"","id":null
                }]})),
            ),
            _ => panic!("unexpected permanent deletion route"),
        }
    });
    let output = command(
        dir.path(),
        &OWNER.credentials(&url),
        &["delete", "sample", "--permanent"],
    );
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("link ID is required"));
    worker.join().unwrap();
}

#[test]
fn share_create_reports_partial_migration_without_saving_or_recreating() {
    let dir = tempfile::tempdir().unwrap();
    let (url, worker) = mock_server(6, move |line, headers, body| {
        if line == LOGIN {
            return (200, OWNER.login(&body));
        }
        let body = OWNER.request(headers, &body);
        let reply = match line {
            STORES => stores(),
            STORE => OWNER.store(&json!({"items":[entry()]})),
            "POST /server/share/ HTTP/1.1" => {
                assert!(body["link_id"] == "first-link");
                let key = read_key(&OWNER.user, &body, "key", "key_nonce");
                let share = open_json(&key, &body, "data", "data_nonce");
                assert!(share == json!({"items":[entry()],"type":"note"}));
                json!({"share_id":"partial-share"})
            }
            "POST /server/secret/link/ HTTP/1.1" => {
                assert!(
                    body == json!({"link_id":"first-link","new_parent_share_id":"partial-share"})
                );
                return (403, json!({"detail":"discard this body"}));
            }
            _ => panic!("unexpected partial creation route"),
        };
        response(OWNER, reply)
    });
    let output = command(
        dir.path(),
        &OWNER.credentials(&url),
        &["share", "create", "Sample"],
    );
    assert!(!output.status.success() && output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("partial-share")
            && error.contains("first-link")
            && !error.contains("discard this body")
    );
    worker.join().unwrap();
}

#[test]
fn two_users_grant_accept_list_and_revoke_read_only_share() {
    let dir = tempfile::tempdir().unwrap();
    let title = wrap(
        &SHARE_KEY,
        b"Shared Notes",
        "share_right_title",
        "share_right_title_nonce",
    );
    let kind = wrap(
        &SHARE_KEY,
        b"folder",
        "share_right_type",
        "share_right_type_nonce",
    );
    let key = wrap(
        &OWNER.user,
        hex::encode(SHARE_KEY).as_bytes(),
        "share_right_key",
        "share_right_key_nonce",
    );
    let mut reader_store = json!({});
    let mut right = None::<Value>;
    let mut grants = 0;
    let (url, worker) = mock_server(37, move |line, headers, body| {
        if line == LOGIN {
            let info: Value = serde_json::from_str(body["info"].as_str().unwrap()).unwrap();
            let account = if info["api_key_id"] == OWNER.id {
                OWNER
            } else {
                READER
            };
            return (200, account.login(&body));
        }
        let account = if headers["authorization"] == "Token owner" {
            OWNER
        } else {
            READER
        };
        let body = account.request(headers, &body);
        let reply = match line {
            SHARES if account.id == OWNER.id && grants == 0 => json!({"shares":[{
                "id":"shared","share_right_id":"owner-right","share_right_accepted":true,
                "share_right_read":true,"share_right_write":true,"share_right_grant":true,
                "share_right_key_type":"symmetric","share_right_key":key["share_right_key"],"share_right_key_nonce":key["share_right_key_nonce"],
                "share_right_title":title["share_right_title"],"share_right_title_nonce":title["share_right_title_nonce"],
                "share_right_type":kind["share_right_type"],"share_right_type_nonce":kind["share_right_type_nonce"]
            }]}),
            SHARES if account.id == OWNER.id => json!({"shares":[{
                "id":"shared","share_right_id":"owner-right","share_right_accepted":true,
                "share_right_read":true,"share_right_write":true,"share_right_grant":true
            }]}),
            SHARES => json!({"shares":right.iter().collect::<Vec<_>>()}),
            "POST /server/user/search/ HTTP/1.1" => {
                assert!(
                    account.id == OWNER.id && body == json!({"user_username":"reader@example.com"})
                );
                let recipient = json!({"id":"reader-id","public_key":hex::encode(SecretKey::from(READER.private).public_key().as_bytes())});
                if grants == 0 { json!([recipient]) } else { recipient }
            }
            "PUT /server/share/right/ HTTP/1.1" => {
                assert!(
                    account.id == OWNER.id
                        && body["share_id"] == "shared"
                        && body["user_id"] == "reader-id"
                );
                assert!(body["read"] == (grants == 0) && body["write"] == (grants != 0) && body["grant"] == false);
                if grants == 0 {
                    assert!(body["expiration_date"] == "2099-01-01T00:00:00Z");
                } else {
                    assert!(body.get("expiration_date").is_none());
                }
                grants += 1;
                let sender = SecretKey::from(OWNER.private).public_key();
                let cipher = SalsaBox::new(&sender, &SecretKey::from(READER.private));
                assert!(
                    open(&cipher, &body["key"], &body["key_nonce"])
                        == hex::encode(SHARE_KEY).as_bytes()
                );
                assert!(&*unbox(&SHARE_KEY, &body, "title", "title_nonce") == b"Shared Notes");
                assert!(&*unbox(&SHARE_KEY, &body, "type", "type_nonce") == b"folder");
                right = Some(json!({
                    "id":"shared","share_right_id":"reader-right","share_right_accepted":null,
                    "share_right_read":body["read"],"share_right_write":body["write"],"share_right_grant":body["grant"],
                    "share_right_key_type":"asymmetric","share_right_key":body["key"],"share_right_key_nonce":body["key_nonce"],
                    "share_right_title":body["title"],"share_right_title_nonce":body["title_nonce"],
                    "share_right_type":body["type"],"share_right_type_nonce":body["type_nonce"],
                    "share_right_create_user_public_key":hex::encode(sender.as_bytes())
                }));
                json!({})
            }
            "POST /server/share/right/accept/ HTTP/1.1" => {
                assert!(
                    account.id == READER.id
                        && body["share_right_id"] == "reader-right"
                        && body["key_type"] == "symmetric"
                );
                assert!(read_key(&READER.user, &body, "key", "key_nonce") == SHARE_KEY);
                let right = right.as_mut().unwrap();
                right["share_right_accepted"] = json!(true);
                right["share_right_key_type"] = body["key_type"].clone();
                right["share_right_key"] = body["key"].clone();
                right["share_right_key_nonce"] = body["key_nonce"].clone();
                json!({})
            }
            STORES => stores(),
            STORE if account.id == OWNER.id => OWNER.store(&json!({"folders":[{
                "id":"owner-mount","name":"Shared Notes","share_id":"shared","share_secret_key":hex::encode(SHARE_KEY)
            }]})),
            STORE => READER.store(&reader_store),
            SAVE => {
                assert!(
                    account.id == READER.id
                        && right.as_ref().unwrap()["share_right_accepted"] == true
                );
                reader_store = open_json(&READER.store, &body, "data", "data_nonce");
                let mount = &reader_store["folders"][0];
                assert!(
                    mount["id"].is_string()
                        && mount["name"] == "Mounted"
                        && mount["share_id"] == "shared"
                );
                assert!(mount["share_secret_key"] == hex::encode(SHARE_KEY));
                assert!(
                    reader_store["share_index"] == json!({
                        "shared":{"secret_key":hex::encode(SHARE_KEY),"paths":[[mount["id"]]]}
                    })
                );
                json!({})
            }
            "GET /server/share/shared/ HTTP/1.1" => {
                assert!(
                    account.id == OWNER.id || right.as_ref().unwrap()["share_right_read"] == true
                );
                wrap(&SHARE_KEY, b"{}", "data", "data_nonce")
            }
            "PUT /server/secret/ HTTP/1.1" => {
                assert!(
                    account.id == READER.id
                        && body["parent_share_id"] == "shared"
                        && right.as_ref().unwrap()["share_right_write"] == false
                );
                return (403, json!({}));
            }
            "DELETE /server/share/right/ HTTP/1.1" => {
                assert!(
                    account.id == OWNER.id && body == json!({"user_share_right_id":"reader-right"})
                );
                assert!(right.take().is_some());
                json!({})
            }
            "POST /server/share/right/decline/ HTTP/1.1" => {
                assert!(account.id == READER.id && body == json!({"share_right_id":"reader-right"}));
                right.as_mut().unwrap()["share_right_accepted"] = json!(false);
                json!({})
            }
            _ => panic!("unexpected share invitation route"),
        };
        response(account, reply)
    });
    let owner = OWNER.credentials(&url);
    let reader = READER.credentials(&url);
    success(command(
        dir.path(),
        &owner,
        &[
            "share",
            "grant",
            "shared",
            "--user",
            "reader@example.com",
            "--expires",
            "2099-01-01T00:00:00Z",
        ],
    ));
    let pending = json_output(command(
        dir.path(),
        &reader,
        &["share", "list", "--pending", "--json"],
    ));
    assert!(
        pending
            == json!([{"id":"shared","share_right_id":"reader-right","title":"Shared Notes","status":"pending","read":true,"write":false,"grant":false}])
    );
    success(command(
        dir.path(),
        &reader,
        &["share", "accept", "reader-right", "--mount", "Mounted"],
    ));
    let accepted = json_output(command(dir.path(), &reader, &["share", "list", "--json"]));
    assert!(accepted[0]["status"] == "accepted" && accepted[0]["title"] == "Shared Notes");
    let write = command(
        dir.path(),
        &reader,
        &["create", "note", "--name", "Sample", "--folder", "Mounted"],
    );
    assert!(!write.status.success() && String::from_utf8_lossy(&write.stderr).contains("403"));
    success(command(
        dir.path(),
        &owner,
        &["share", "revoke", "reader-right"],
    ));
    assert_eq!(
        json_output(command(dir.path(), &reader, &["share", "list", "--json"])),
        json!([])
    );
    success(command(
        dir.path(),
        &owner,
        &[
            "share",
            "grant",
            "shared",
            "--user",
            "reader@example.com",
            "--read=false",
            "--write",
        ],
    ));
    success(command(
        dir.path(),
        &reader,
        &["share", "decline", "reader-right"],
    ));
    let declined = json_output(command(dir.path(), &reader, &["share", "list", "--json"]));
    assert!(
        declined[0]["status"] == "declined"
            && declined[0]["read"] == false
            && declined[0]["write"] == true
    );
    worker.join().unwrap();
}

#[test]
fn api_key_bundle_works_on_stdin_and_supports_binding_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut created = None::<Value>;
    let mut binding = None::<Value>;
    let new_account = Account {
        id: "created-key",
        token: "created-token",
        session: [31; 32],
        ..OWNER
    };
    let (url, worker) = mock_server(20, move |line, headers, body| {
        if line == LOGIN {
            let info: Value = serde_json::from_str(body["info"].as_str().unwrap()).unwrap();
            if info["api_key_id"] == OWNER.id {
                return (200, OWNER.login(&body));
            }
            assert!(info["api_key_id"] == new_account.id);
            let Some(api) = created.as_ref() else {
                return (403, json!({}));
            };
            let verification =
                VerifyingKey::from_bytes(&decode(&api["verify_key"]).try_into().unwrap()).unwrap();
            let user = json!({"secret_key":api["user_secret_key"],"secret_key_nonce":api["user_secret_key_nonce"],
                "private_key":api["user_private_key"],"private_key_nonce":api["user_private_key_nonce"]});
            return (
                200,
                login(
                    &body,
                    new_account.id,
                    &verification,
                    new_account.token,
                    &new_account.session,
                    user,
                ),
            );
        }
        let account = if headers["authorization"] == "Token owner" {
            OWNER
        } else {
            new_account
        };
        let body = account.request(headers, &body);
        let reply = match line {
            "PUT /server/api-key/ HTTP/1.1" => {
                assert!(account.id == OWNER.id && created.is_none());
                assert!(
                    body["title"] == "Backup" && body["read"] == true && body["write"] == false
                );
                assert!(
                    body["restrict_to_secrets"] == false && body["allow_insecure_access"] == true
                );
                let signing = read_key(&OWNER.user, &body, "private_key", "private_key_nonce");
                let secret = read_key(&OWNER.user, &body, "secret_key", "secret_key_nonce");
                assert!(decode(&body["public_key"]).len() == 32);
                assert!(
                    body["verify_key"]
                        == hex::encode(SigningKey::from_bytes(&signing).verifying_key().as_bytes())
                );
                assert!(
                    read_key(&secret, &body, "user_private_key", "user_private_key_nonce")
                        == OWNER.private
                );
                assert!(
                    read_key(&secret, &body, "user_secret_key", "user_secret_key_nonce")
                        == OWNER.user
                );
                created = Some(body);
                json!({"api_key_id":new_account.id})
            }
            STORES => stores(),
            STORE => OWNER.store(&json!({"items":[entry()]})),
            "GET /server/api-key/ HTTP/1.1" => {
                let api = created.as_ref().unwrap();
                json!({"api_keys":[{"id":new_account.id,"title":api["title"],"read":api["read"],"write":api["write"],
                    "restrict_to_secrets":api["restrict_to_secrets"],"allow_insecure_access":api["allow_insecure_access"],
                    "active":true,"private_key":api["private_key"],"secret_key":api["secret_key"]}]})
            }
            "GET /server/api-key/created-key/ HTTP/1.1" => {
                let api = created.as_ref().unwrap();
                json!({"secret_key":api["secret_key"],"secret_key_nonce":api["secret_key_nonce"]})
            }
            "PUT /server/api-key-secret/ HTTP/1.1" => {
                assert!(body["api_key_id"] == new_account.id && body["secret_id"] == "sample");
                let secret = read_key(
                    &OWNER.user,
                    created.as_ref().unwrap(),
                    "secret_key",
                    "secret_key_nonce",
                );
                assert!(read_key(&secret, &body, "secret_key", "secret_key_nonce") == ENTRY_KEY);
                assert!(&*unbox(&secret, &body, "title", "title_nonce") == b"Sample");
                binding = Some(
                    json!({"id":"binding","secret_id":"sample","title":body["title"],"title_nonce":body["title_nonce"]}),
                );
                json!({})
            }
            "GET /server/api-key-secret/created-key/ HTTP/1.1" => {
                json!([binding.as_ref().unwrap()])
            }
            "DELETE /server/api-key-secret/ HTTP/1.1" => {
                assert!(body == json!({"api_key_secret_id":"binding"}) && binding.take().is_some());
                json!({})
            }
            "DELETE /server/api-key/ HTTP/1.1" => {
                assert!(body == json!({"api_key_id":new_account.id}) && created.take().is_some());
                json!({})
            }
            _ => panic!("unexpected API key lifecycle route"),
        };
        response(account, reply)
    });
    let owner = OWNER.credentials(&url);
    let output = command(
        dir.path(),
        &owner,
        &[
            "api-key",
            "create",
            "--title",
            "Backup",
            "--allow-insecure",
            "--json",
        ],
    );
    assert!(output.stderr.is_empty());
    let bundle = Zeroizing::new(success(output));
    let listed = json_output(command(dir.path(), &bundle, &["list", "--json"]));
    assert!(listed[0]["name"] == "Sample" && listed[0]["secret_id"] == "sample");
    let keys = json_output(command(dir.path(), &owner, &["api-key", "list", "--json"]));
    assert!(
        keys == json!([{"id":"created-key","title":"Backup","read":true,"write":false,"restrict_to_secrets":false,"allow_insecure_access":true,"active":true}])
    );
    success(command(
        dir.path(),
        &owner,
        &["api-key", "secret", "add", "created-key", "sample"],
    ));
    let bindings = json_output(command(
        dir.path(),
        &owner,
        &["api-key", "secret", "list", "created-key", "--json"],
    ));
    assert!(bindings == json!([{"id":"binding","secret_id":"sample","title":"Sample"}]));
    success(command(
        dir.path(),
        &owner,
        &["api-key", "secret", "remove", "binding"],
    ));
    success(command(
        dir.path(),
        &owner,
        &["api-key", "delete", "created-key"],
    ));
    let rejected = command(dir.path(), &bundle, &["--no-cache", "list"]);
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("403"));
    worker.join().unwrap();
}
