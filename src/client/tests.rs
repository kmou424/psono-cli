use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};

use clap::Parser;
use crypto_box::aead::{Aead, AeadCore};
use ed25519_dalek::{Signature, SigningKey};
use serde_json::json;

use super::*;
use crate::cli::Cli;

mod vault;

#[test]
fn signed_login_to_shared_secret() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}/server///", listener.local_addr().unwrap());
    let signing_key = [0x10; 32];
    let api_key = Zeroizing::new([0x20; 32]);
    let api_key_hex = hex::encode(*api_key);
    let worker = thread::spawn(move || serve(listener, signing_key, api_key));
    let mut output = Vec::new();
    Cli::try_parse_from([
        "psono-cli",
        "--server-url",
        &url,
        "--api-key-id",
        "example-key",
        "--api-key-private-key",
        &hex::encode(signing_key),
        "--api-key-secret-key",
        &api_key_hex,
        "--no-proxy",
        "--no-cache",
        "get",
        "shared account",
    ])
    .unwrap()
    .run(&mut output)
    .unwrap();
    assert_eq!(output, b"example-password\n");
    worker.join().unwrap();
}

fn serve(listener: TcpListener, signing_key: [u8; 32], api_key: Key) {
    let session = Zeroizing::new([0x30; 32]);
    let user = Zeroizing::new([0x40; 32]);
    let datastore = Zeroizing::new([0x50; 32]);
    let share = Zeroizing::new([0x60; 32]);
    let secret = Zeroizing::new([0x70; 32]);
    let mut validator_nonces = HashSet::new();
    for endpoint in [
        "api-key/login/",
        "datastore/",
        "datastore/password-store/",
        "share/shared-folder/",
        "secret/account/",
    ] {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (line, headers, body) = request(&mut stream);
        let method = if endpoint == "api-key/login/" {
            "POST"
        } else {
            "GET"
        };
        assert_eq!(line, format!("{method} /server/{endpoint} HTTP/1.1"));
        if method == "GET" {
            assert_eq!(headers["authorization"], "Token session-token");
            let encrypted: Encrypted =
                serde_json::from_str(&headers["authorization-validator"]).unwrap();
            assert!(validator_nonces.insert(encrypted.nonce.clone()));
            let validator =
                crypto::decrypt(&session, &encrypted.text, &encrypted.nonce, "validator").unwrap();
            let validator: Value = serde_json::from_slice(&validator).unwrap();
            assert_eq!(validator["request_device_fingerprint"], "");
            let time = validator["request_time"].as_str().unwrap();
            assert_eq!(time.len(), 20);
            let time = OffsetDateTime::parse(time, &time::format_description::well_known::Rfc3339)
                .unwrap();
            assert!((OffsetDateTime::now_utc() - time).whole_seconds().abs() < 10);
        }
        let response = match endpoint {
            "api-key/login/" => login_reply(&body, signing_key, &api_key, &session, &user),
            "datastore/" => json!({"datastores": [
                {"id": "other", "type": "other", "is_default": true},
                {"id": "not-default", "type": "password", "is_default": false},
                {"id": "password-store", "type": "password", "is_default": true}
            ]}),
            "datastore/password-store/" => {
                let key = crypto::encrypt(&user, hex::encode(*datastore).as_bytes()).unwrap();
                let data = seal(
                    &datastore,
                    json!({"folders": [
                        {"name": "Team", "share_id": "shared-folder", "share_secret_key": hex::encode(*share)}
                    ]}),
                );
                let payload = json!({
                    "secret_key": key.text, "secret_key_nonce": key.nonce,
                    "data": data.text, "data_nonce": data.nonce,
                });
                serde_json::to_value(seal(&session, payload)).unwrap()
            }
            "share/shared-folder/" => {
                let data = seal(
                    &share,
                    json!({"folders": [{"name": "Nested", "items": [{
                        "name": "Shared Account", "secret_id": "account",
                        "type": "website_password", "secret_key": hex::encode(*secret)
                    }]}]}),
                );
                json!({"data": data.text, "data_nonce": data.nonce})
            }
            "secret/account/" => {
                let data = seal(
                    &secret,
                    json!({"website_password_password": "example-password"}),
                );
                serde_json::to_value(seal(
                    &session,
                    json!({"data": data.text, "data_nonce": data.nonce}),
                ))
                .unwrap()
            }
            _ => unreachable!(),
        };
        let body = response.to_string();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    }
}

fn request(stream: &mut TcpStream) -> (String, HashMap<String, String>, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut headers = HashMap::<String, String>::new();
    loop {
        let mut header = String::new();
        assert!(reader.read_line(&mut header).unwrap() > 0);
        if header == "\r\n" {
            break;
        }
        let (name, value) = header.split_once(':').unwrap();
        headers.insert(name.to_ascii_lowercase(), value.trim().into());
    }
    let mut body = vec![
        0;
        headers
            .get("content-length")
            .map_or(0, |length| length.parse().unwrap())
    ];
    reader.read_exact(&mut body).unwrap();
    (line.trim_end().into(), headers, body)
}

fn login_reply(
    body: &[u8],
    signing_key: [u8; 32],
    api_key: &Key,
    session: &Key,
    user: &Key,
) -> Value {
    let body: Value = serde_json::from_slice(body).unwrap();
    let info = body["info"].as_str().unwrap();
    let signature = crypto::bytes(body["signature"].as_str().unwrap(), "signature").unwrap();
    SigningKey::from_bytes(&signing_key)
        .verifying_key()
        .verify_strict(info.as_bytes(), &Signature::from_bytes(&signature))
        .unwrap();
    let info: Value = serde_json::from_str(info).unwrap();
    assert_eq!(info["api_key_id"], "example-key");
    assert_eq!(info["session_duration"], 300);
    assert_eq!(info["device_description"], "psono-cli");
    let public = PublicKey::from(
        crypto::bytes(info["session_public_key"].as_str().unwrap(), "public key").unwrap(),
    );
    let server = SecretKey::generate(&mut OsRng);
    let cipher = SalsaBox::new(&public, &server);
    let user = crypto::encrypt(api_key, hex::encode(**user).as_bytes()).unwrap();
    let plaintext = json!({
        "token": "session-token",
        "session_secret_key": hex::encode(**session),
        "user": {"secret_key": user.text, "secret_key_nonce": user.nonce}
    })
    .to_string();
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ciphertext = cipher.encrypt(&nonce, plaintext.as_bytes()).unwrap();
    json!({
        "login_info": hex::encode(ciphertext),
        "login_info_nonce": hex::encode(nonce),
        "server_session_public_key": hex::encode(server.public_key().as_bytes())
    })
}

fn seal(key: &Key, data: Value) -> Encrypted {
    crypto::encrypt(key, data.to_string().as_bytes()).unwrap()
}
