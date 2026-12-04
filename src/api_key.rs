use std::io::Write;

use anyhow::ensure;
use clap::Subcommand;
use crypto_box::SecretKey;
use ed25519_dalek::SigningKey;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    cli::write_json,
    client::Client,
    crypto::{self, Key},
    datastore,
    error::Error,
};

#[derive(Subcommand)]
pub enum Command {
    List {
        #[arg(long)]
        json: bool,
    },
    Create {
        #[arg(long)]
        title: String,
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        read: Option<bool>,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        restrict_to_secrets: bool,
        #[arg(long)]
        allow_insecure: bool,
        #[arg(long)]
        json: bool,
    },
    Delete {
        #[arg(value_name = "API_KEY_ID")]
        id: String,
    },
    #[command(subcommand)]
    Secret(SecretCommand),
}

#[derive(Subcommand)]
pub enum SecretCommand {
    List {
        #[arg(value_name = "API_KEY_ID")]
        id: String,
        #[arg(long)]
        json: bool,
    },
    Add {
        #[arg(value_name = "API_KEY_ID")]
        id: String,
        secret_target: String,
    },
    Remove {
        api_key_secret_id: String,
    },
}

#[derive(Deserialize, Serialize)]
struct Summary {
    id: String,
    title: String,
    read: bool,
    write: bool,
    restrict_to_secrets: bool,
    allow_insecure_access: bool,
    active: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Summaries {
    Wrapped { api_keys: Vec<Summary> },
    List(Vec<Summary>),
}

#[derive(Serialize)]
struct Bundle<'a> {
    server_url: &'a str,
    api_key_id: String,
    api_key_private_key: Zeroizing<String>,
    api_key_secret_key: Zeroizing<String>,
}

#[derive(Deserialize)]
struct Binding {
    id: String,
    secret_id: String,
    title: String,
    title_nonce: String,
}

#[derive(Serialize)]
struct BindingSummary {
    id: String,
    secret_id: String,
    title: String,
}

impl Client {
    fn api_key_secret(&self, id: &str) -> Result<Key, Error> {
        #[derive(Deserialize)]
        struct Details {
            secret_key: String,
            secret_key_nonce: String,
        }
        let details: Details = self.get(&["api-key", id], "get API key")?;
        let plaintext = crypto::decrypt(
            &self.user_key,
            &details.secret_key,
            &details.secret_key_nonce,
            "API key secret key",
        )?;
        crypto::key_from_plaintext(&plaintext, "API key secret key")
    }
}

impl Command {
    pub fn run(self, client: &Client, mut out: impl Write) -> anyhow::Result<()> {
        match self {
            Self::List { json } => {
                let keys = match client.get(&["api-key"], "list API keys")? {
                    Summaries::Wrapped { api_keys } | Summaries::List(api_keys) => api_keys,
                };
                if json {
                    return write_json(out, &keys);
                }
                writeln!(
                    out,
                    "ID\tTitle\tRead\tWrite\tRestricted\tAllow insecure\tActive"
                )?;
                for key in keys {
                    writeln!(
                        out,
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        key.id.escape_debug(),
                        key.title.escape_debug(),
                        key.read,
                        key.write,
                        key.restrict_to_secrets,
                        key.allow_insecure_access,
                        key.active
                    )?;
                }
                Ok(())
            }
            Self::Create {
                title,
                read,
                write,
                restrict_to_secrets,
                allow_insecure,
                json,
            } => {
                let bundle = create(
                    client,
                    &title,
                    read.unwrap_or(!write),
                    write,
                    restrict_to_secrets,
                    allow_insecure,
                )?;
                if json {
                    return write_json(out, &bundle);
                }
                writeln!(
                    out,
                    "Server URL: {}\nAPI key ID: {}\nAPI key private key: {}\nAPI key secret key: {}",
                    bundle.server_url.escape_debug(),
                    bundle.api_key_id.escape_debug(),
                    bundle.api_key_private_key.as_str(),
                    bundle.api_key_secret_key.as_str()
                )?;
                Ok(())
            }
            Self::Delete { id } => Ok(client.write_empty(
                Method::DELETE,
                &["api-key"],
                &json!({"api_key_id": id}),
                "delete API key",
            )?),
            Self::Secret(command) => command.run(client, out),
        }
    }
}

fn create<'a>(
    client: &'a Client,
    title: &str,
    read: bool,
    write: bool,
    restricted: bool,
    insecure: bool,
) -> anyhow::Result<Bundle<'a>> {
    #[derive(Deserialize)]
    struct Created {
        api_key_id: String,
    }
    ensure!(!title.trim().is_empty(), "API key title is required");
    let user_private = client.user_private_key()?;
    let signing = crypto::random_key()?;
    let verify = SigningKey::from_bytes(&signing).verifying_key();
    let public = SecretKey::from(*crypto::random_key()?).public_key();
    let secret = crypto::random_key()?;
    let private_hex = Zeroizing::new(hex::encode(*signing));
    let secret_hex = Zeroizing::new(hex::encode(*secret));
    let encrypted_private = crypto::encrypt(&client.user_key, private_hex.as_bytes())?;
    let encrypted_secret = crypto::encrypt(&client.user_key, secret_hex.as_bytes())?;
    let user_private = crypto::encrypt(
        &secret,
        Zeroizing::new(hex::encode(**user_private)).as_bytes(),
    )?;
    let user_secret = crypto::encrypt(
        &secret,
        Zeroizing::new(hex::encode(*client.user_key)).as_bytes(),
    )?;
    let created: Created = client.write(Method::PUT, &["api-key"], &json!({
        "title": title, "public_key": hex::encode(public.as_bytes()), "verify_key": hex::encode(verify.as_bytes()),
        "private_key": encrypted_private.text, "private_key_nonce": encrypted_private.nonce,
        "secret_key": encrypted_secret.text, "secret_key_nonce": encrypted_secret.nonce,
        "user_private_key": user_private.text, "user_private_key_nonce": user_private.nonce,
        "user_secret_key": user_secret.text, "user_secret_key_nonce": user_secret.nonce,
        "read": read, "write": write, "restrict_to_secrets": restricted, "allow_insecure_access": insecure,
    }), "create API key")?;
    Ok(Bundle {
        server_url: client.base().as_str(),
        api_key_id: created.api_key_id,
        api_key_private_key: private_hex,
        api_key_secret_key: secret_hex,
    })
}

impl SecretCommand {
    fn run(self, client: &Client, mut out: impl Write) -> anyhow::Result<()> {
        match self {
            Self::List { id, json } => {
                let bindings: Vec<Binding> =
                    client.get(&["api-key-secret", &id], "list API key secrets")?;
                let mut summaries = Vec::with_capacity(bindings.len());
                if !bindings.is_empty() {
                    let key = client.api_key_secret(&id)?;
                    for binding in bindings {
                        let title = crypto::decrypt(
                            &key,
                            &binding.title,
                            &binding.title_nonce,
                            "API key secret title",
                        )?;
                        summaries.push(BindingSummary {
                            id: binding.id,
                            secret_id: binding.secret_id,
                            title: std::str::from_utf8(&title)
                                .map_err(|_| Error::Invalid("API key secret title"))?
                                .to_owned(),
                        });
                    }
                }
                if json {
                    return write_json(out, &summaries);
                }
                for binding in summaries {
                    writeln!(
                        out,
                        "{}\t{}\t{}",
                        binding.id.escape_debug(),
                        binding.secret_id.escape_debug(),
                        binding.title.escape_debug()
                    )?;
                }
                Ok(())
            }
            Self::Add { id, secret_target } => {
                let key = client.api_key_secret(&id)?;
                let entries = client.entries()?;
                let entry = datastore::resolve(&entries, &secret_target)?;
                let secret = crypto::encrypt(&key, entry.key.as_bytes())?;
                let title = crypto::encrypt(&key, entry.name.as_bytes())?;
                Ok(client.write_empty(
                    Method::PUT,
                    &["api-key-secret"],
                    &json!({
                    "api_key_id": id, "secret_id": entry.secret_id,
                        "secret_key": secret.text, "secret_key_nonce": secret.nonce,
                        "title": title.text, "title_nonce": title.nonce,
                    }),
                    "add API key secret",
                )?)
            }
            Self::Remove { api_key_secret_id } => Ok(client.write_empty(
                Method::DELETE,
                &["api-key-secret"],
                &json!({"api_key_secret_id": api_key_secret_id}),
                "remove API key secret",
            )?),
        }
    }
}
