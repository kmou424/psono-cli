use std::io::Write;

use anyhow::{Context, ensure};
use clap::Subcommand;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

use crate::{
    cli::write_json,
    client::Client,
    crypto::{self, Key},
    error::Error,
    vault::Vault,
};

#[derive(Subcommand)]
pub enum Command {
    /// List shares and invitations.
    List {
        /// Show only pending invitations.
        #[arg(long)]
        pending: bool,
        #[arg(long)]
        json: bool,
    },
    Create {
        path: String,
    },
    Grant {
        share_id: String,
        #[arg(long)]
        user: String,
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        read: Option<bool>,
        #[arg(long)]
        write: bool,
        #[arg(long)]
        grant: bool,
        #[arg(long, value_parser = expiration)]
        expires: Option<String>,
    },
    Accept {
        share_right_id: String,
        #[arg(long)]
        mount: Option<String>,
    },
    Decline {
        share_right_id: String,
    },
    Revoke {
        share_right_id: String,
    },
}

fn expiration(value: &str) -> Result<String, &'static str> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| "expected an RFC 3339 timestamp")?;
    Ok(value.to_owned())
}

#[derive(Deserialize)]
struct Right {
    id: String,
    share_right_id: String,
    share_right_accepted: Option<bool>,
    share_right_read: bool,
    share_right_write: bool,
    share_right_grant: bool,
    share_right_key: Option<String>,
    share_right_key_nonce: Option<String>,
    share_right_key_type: Option<String>,
    share_right_title: Option<String>,
    share_right_title_nonce: Option<String>,
    share_right_type: Option<String>,
    share_right_type_nonce: Option<String>,
    share_right_create_user_public_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Rights {
    Wrapped { shares: Vec<Right> },
    List(Vec<Right>),
}

#[derive(Deserialize)]
struct Recipient {
    #[serde(alias = "user_id")]
    id: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Recipients {
    Single(Recipient),
    List(Vec<Recipient>),
}

#[derive(Serialize)]
struct Summary<'a> {
    id: &'a str,
    share_right_id: &'a str,
    title: Option<String>,
    status: &'static str,
    read: bool,
    write: bool,
    grant: bool,
}

impl Right {
    fn key(&self, client: &Client) -> anyhow::Result<Key> {
        let text = self
            .share_right_key
            .as_deref()
            .context("share right key is unavailable")?;
        let nonce = self
            .share_right_key_nonce
            .as_deref()
            .context("share right key nonce is unavailable")?;
        let label = "share right key";
        let kind = self.share_right_key_type.as_deref();
        let plaintext = match kind {
            Some("symmetric") => crypto::decrypt(&client.user_key, text, nonce, label)?,
            Some("asymmetric") => self.open_asymmetric(client, text, nonce)?,
            None if self.share_right_accepted == Some(true) => {
                crypto::decrypt(&client.user_key, text, nonce, label)?
            }
            None => self.open_asymmetric(client, text, nonce)?,
            _ => return Err(Error::Invalid("share right key type").into()),
        };
        Ok(crypto::key_from_plaintext(&plaintext, label)?)
    }

    fn open_asymmetric(
        &self,
        client: &Client,
        text: &str,
        nonce: &str,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let peer = self
            .share_right_create_user_public_key
            .as_deref()
            .context("share sender public key is unavailable")?;
        let cipher = crypto::asymmetric(client.user_private_key()?, peer)?;
        Ok(crypto::open(&cipher, text, nonce, "share right key")?)
    }

    fn title(&self, key: &Key) -> anyhow::Result<Option<String>> {
        open_text(
            key,
            self.share_right_title.as_deref(),
            self.share_right_title_nonce.as_deref(),
            "share title",
        )
    }

    fn kind(&self, key: &Key) -> anyhow::Result<Option<String>> {
        open_text(
            key,
            self.share_right_type.as_deref(),
            self.share_right_type_nonce.as_deref(),
            "share type",
        )
    }
}

fn open_text(
    key: &Key,
    text: Option<&str>,
    nonce: Option<&str>,
    label: &'static str,
) -> anyhow::Result<Option<String>> {
    match (
        text.filter(|text| !text.is_empty()),
        nonce.filter(|nonce| !nonce.is_empty()),
    ) {
        (None, None) => Ok(None),
        (Some(text), Some(nonce)) => {
            let plaintext = crypto::decrypt(key, text, nonce, label)?;
            Ok(Some(
                std::str::from_utf8(&plaintext)
                    .map_err(|_| Error::Invalid(label))?
                    .to_owned(),
            ))
        }
        _ => Err(Error::Invalid(label).into()),
    }
}

impl Client {
    fn share_rights(&self) -> Result<Vec<Right>, Error> {
        match self.get(&["share"], "list shares")? {
            Rights::Wrapped { shares } | Rights::List(shares) => Ok(shares),
        }
    }

    fn share_recipient(&self, username: &str) -> anyhow::Result<Recipient> {
        match self.write(
            Method::POST,
            &["user", "search"],
            &json!({"user_username": username}),
            "search for share recipient",
        )? {
            Recipients::Single(recipient) => Ok(recipient),
            Recipients::List(mut list) => {
                ensure!(
                    list.len() == 1,
                    "recipient search must return exactly one user"
                );
                Ok(list.remove(0))
            }
        }
    }
}

impl Command {
    pub fn run(self, client: &Client, mut out: impl Write) -> anyhow::Result<()> {
        match self {
            Self::List { pending, json } => list(client, pending, json, out),
            Self::Create { path } => {
                let id = Vault::load_default(client)?.create_share(&path)?;
                writeln!(out, "Created share {}", id.escape_debug())?;
                Ok(())
            }
            Self::Grant {
                share_id,
                user,
                read,
                write,
                grant,
                expires,
            } => {
                let (key, title, kind) = grant_metadata(client, &share_id)?;
                let recipient = client.share_recipient(&user)?;
                let cipher = crypto::asymmetric(client.user_private_key()?, &recipient.public_key)?;
                let key_hex = Zeroizing::new(hex::encode(*key));
                let wrapped = crypto::seal(&cipher, key_hex.as_bytes())?;
                let title = crypto::encrypt(&key, title.as_bytes())?;
                let kind = crypto::encrypt(&key, kind.as_bytes())?;
                let mut body = json!({
                    "share_id": share_id, "user_id": recipient.id,
                    "key": wrapped.text, "key_nonce": wrapped.nonce,
                    "title": title.text, "title_nonce": title.nonce,
                    "type": kind.text, "type_nonce": kind.nonce,
                    "read": read.unwrap_or(!write && !grant), "write": write, "grant": grant,
                });
                if let Some(expires) = expires {
                    body["expiration_date"] = json!(expires);
                }
                Ok(client.write_empty(
                    Method::PUT,
                    &["share", "right"],
                    &body,
                    "grant share right",
                )?)
            }
            Self::Accept {
                share_right_id,
                mount,
            } => accept(client, &share_right_id, mount.as_deref()),
            Self::Decline { share_right_id } => Ok(client.write_empty(
                Method::POST,
                &["share", "right", "decline"],
                &json!({"share_right_id": share_right_id}),
                "decline share right",
            )?),
            Self::Revoke { share_right_id } => Ok(client.write_empty(
                Method::DELETE,
                &["share", "right"],
                &json!({"user_share_right_id": share_right_id}),
                "revoke share right",
            )?),
        }
    }
}

fn grant_metadata(client: &Client, id: &str) -> anyhow::Result<(Key, String, String)> {
    let rights = client.share_rights()?;
    let right = rights
        .iter()
        .filter(|right| right.id == id && right.share_right_accepted == Some(true))
        .max_by_key(|right| right.share_right_grant);
    if let Some(right) = right {
        ensure!(
            right.share_right_grant,
            "share right does not permit granting access"
        );
        if right
            .share_right_title
            .as_deref()
            .is_some_and(|title| !title.is_empty())
        {
            let key = right.key(client)?;
            let title = right.title(&key)?.context("share title is unavailable")?;
            let kind = match right.kind(&key)? {
                Some(kind) => kind,
                None => share_kind(client, id, &key)?,
            };
            return Ok((key, title, kind));
        }
    }
    let vault = Vault::load_default(client)?;
    let (title, key) = vault
        .share_pointer(id)?
        .context("share metadata is unavailable")?;
    let kind = share_kind(client, id, &key)?;
    Ok((key, title.to_owned(), kind))
}

fn share_kind(client: &Client, id: &str, key: &Key) -> anyhow::Result<String> {
    let tree = client.share_tree(id, key)?;
    let kind = tree
        .extra
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("folder");
    Ok(kind.to_owned())
}

fn accept(client: &Client, id: &str, mount: Option<&str>) -> anyhow::Result<()> {
    let rights = client.share_rights()?;
    let right = rights
        .iter()
        .find(|right| right.share_right_id == id && right.share_right_accepted != Some(false))
        .context("pending or accepted share right not found")?;
    let accepted = right.share_right_accepted == Some(true);
    let mut vault = Vault::load_default(client)?;
    if accepted && vault.has_share_mount(&right.id)? {
        return Ok(());
    }
    let key = right.key(client)?;
    let name = match mount {
        Some(name) => name.to_owned(),
        None => right.title(&key)?.context("share title is unavailable")?,
    };
    vault.prepare_share_mount(&name, &right.id, &key)?;
    if !accepted {
        let key_hex = Zeroizing::new(hex::encode(*key));
        let wrapped = crypto::encrypt(&client.user_key, key_hex.as_bytes())?;
        client.write_empty(
            Method::POST, &["share", "right", "accept"], &json!({
                "share_right_id": id, "key": wrapped.text, "key_nonce": wrapped.nonce, "key_type": "symmetric",
            }), "accept share right",
        ).context("share acceptance could not be confirmed; inspect the right before retrying")?;
    }
    vault.save_share_mount().with_context(|| {
        format!("share right {id:?} was accepted, but its datastore pointer could not be saved")
    })
}

fn list(client: &Client, pending: bool, json: bool, mut out: impl Write) -> anyhow::Result<()> {
    let rights = client.share_rights()?;
    let mut vault = None;
    let mut summaries = Vec::new();
    for right in rights
        .iter()
        .filter(|right| !pending || right.share_right_accepted.is_none())
    {
        let title = if right
            .share_right_title
            .as_deref()
            .is_some_and(|text| !text.is_empty())
            && (right.share_right_accepted != Some(false)
                || right
                    .share_right_key
                    .as_deref()
                    .is_some_and(|key| !key.is_empty()))
        {
            right.title(&right.key(client)?)?
        } else if right.share_right_accepted == Some(true) {
            if vault.is_none() {
                vault = Some(match Vault::load_default(client) {
                    Ok(vault) => Some(vault),
                    Err(Error::NoDatastore) => None,
                    Err(error) => return Err(error.into()),
                });
            }
            match vault.as_ref().and_then(Option::as_ref) {
                Some(vault) => vault
                    .share_pointer(&right.id)?
                    .map(|(name, _)| name.to_owned()),
                None => None,
            }
        } else {
            None
        };
        summaries.push(Summary {
            id: &right.id,
            share_right_id: &right.share_right_id,
            title,
            status: match right.share_right_accepted {
                Some(true) => "accepted",
                Some(false) => "declined",
                None => "pending",
            },
            read: right.share_right_read,
            write: right.share_right_write,
            grant: right.share_right_grant,
        });
    }
    if json {
        return write_json(out, &summaries);
    }
    for share in summaries {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}{}{}",
            share.id.escape_debug(),
            share.share_right_id.escape_debug(),
            share.title.as_deref().unwrap_or("-").escape_debug(),
            share.status,
            if share.read { "R" } else { "-" },
            if share.write { "W" } else { "-" },
            if share.grant { "G" } else { "-" },
        )?;
    }
    Ok(())
}
