use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    cli::Field,
    client::Client,
    crypto::{self, Key},
    error::Error,
};

#[derive(Deserialize)]
struct Summary {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    is_default: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Summaries {
    Wrapped { datastores: Vec<Summary> },
    List(Vec<Summary>),
}

#[derive(Deserialize)]
struct StoredDatastore {
    secret_key: String,
    secret_key_nonce: String,
    #[serde(flatten)]
    tree: StoredData,
}

#[derive(Deserialize)]
struct StoredData {
    data: String,
    data_nonce: String,
}

impl StoredData {
    fn open<T: serde::de::DeserializeOwned>(
        &self,
        key: &Key,
        label: &'static str,
    ) -> Result<T, Error> {
        let plaintext = crypto::decrypt(key, &self.data, &self.data_nonce, label)?;
        crypto::json(&plaintext, label)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Tree {
    items: Vec<Item>,
    folders: Vec<Folder>,
}

#[derive(Deserialize)]
struct Folder {
    #[serde(default)]
    name: String,
    #[serde(default)]
    deleted: bool,
    share_id: Option<String>,
    #[serde(default, deserialize_with = "crate::config::secret")]
    share_secret_key: Option<Zeroizing<String>>,
    #[serde(flatten)]
    tree: Tree,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    name: String,
    secret_id: Option<String>,
    #[serde(default, deserialize_with = "crate::config::secret")]
    secret_key: Option<Zeroizing<String>>,
    #[serde(default)]
    urlfilter: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    deleted: bool,
}

#[derive(Serialize)]
pub struct Entry {
    pub name: String,
    pub secret_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub path: String,
    pub urlfilter: String,
    #[serde(skip)]
    key: Zeroizing<String>,
}

impl Entry {
    pub fn matches_query(&self, lowercase_query: &str) -> bool {
        [&self.name, &self.urlfilter, &self.path]
            .iter()
            .any(|part| part.to_lowercase().contains(lowercase_query))
    }

    pub fn in_folder(&self, prefix: &str) -> bool {
        self.path.starts_with(prefix)
    }
}

impl Client {
    pub fn entries(&self) -> Result<Vec<Entry>, Error> {
        let summaries: Summaries = self.get(&["datastore"], "datastore list")?;
        let summaries = match summaries {
            Summaries::List(list) | Summaries::Wrapped { datastores: list } => list,
        };
        let default = summaries
            .iter()
            .find(|store| store.kind == "password" && store.is_default)
            .ok_or(Error::NoDatastore)?;
        let datastore: StoredDatastore = self.get(&["datastore", &default.id], "datastore")?;
        let key = crypto::decrypt(
            &self.user_key,
            &datastore.secret_key,
            &datastore.secret_key_nonce,
            "datastore secret key",
        )?;
        let key = crypto::key_from_plaintext(&key, "datastore secret key")?;
        let tree = datastore.tree.open(&key, "datastore data")?;
        Walker::new(|id: &str, key: &Key| {
            let share: StoredData = self.get(&["share", id], "share")?;
            share.open(key, "share data")
        })
        .collect(tree)
    }

    pub fn secret(&self, entry: &Entry) -> Result<serde_json::Map<String, Value>, Error> {
        let key = crypto::key(&entry.key, "entry secret key")?;
        let data: StoredData = self.get(&["secret", &entry.secret_id], "secret")?;
        data.open(&key, "secret data")
    }
}

struct Walker<F> {
    fetch_share: F,
    active: HashSet<String>,
    entries: Vec<Entry>,
}

impl<F: FnMut(&str, &Key) -> Result<Tree, Error>> Walker<F> {
    fn new(fetch_share: F) -> Self {
        Self {
            fetch_share,
            active: HashSet::new(),
            entries: Vec::new(),
        }
    }

    fn collect(mut self, tree: Tree) -> Result<Vec<Entry>, Error> {
        self.walk(tree, "", 0)?;
        Ok(self.entries)
    }

    fn walk(&mut self, tree: Tree, path: &str, depth: usize) -> Result<(), Error> {
        if depth > 128 {
            return Err(Error::TreeDepth);
        }
        for item in tree.items.into_iter().filter(|item| !item.deleted) {
            if let (Some(secret_id), Some(key)) = (item.secret_id, item.secret_key) {
                self.entries.push(Entry {
                    name: item.name,
                    secret_id,
                    kind: item.kind,
                    path: path.to_owned(),
                    urlfilter: item.urlfilter,
                    key,
                });
            }
        }
        for folder in tree.folders.into_iter().filter(|folder| !folder.deleted) {
            let next = if path.is_empty() {
                folder.name
            } else {
                format!("{path}/{}", folder.name)
            };
            self.walk(folder.tree, &next, depth + 1)?;
            if let (Some(id), Some(key)) = (folder.share_id, folder.share_secret_key) {
                if !self.active.insert(id.clone()) {
                    return Err(Error::ShareCycle);
                }
                let key = crypto::key(&key, "share secret key")?;
                let share = (self.fetch_share)(&id, &key)?;
                self.walk(share, &next, depth + 1)?;
                self.active.remove(&id);
            }
        }
        Ok(())
    }
}

pub fn resolve<'a>(entries: &'a [Entry], target: &str) -> Result<&'a Entry, Error> {
    if let Some(entry) = entries.iter().find(|entry| entry.secret_id == target) {
        return Ok(entry);
    }
    let target = target.to_lowercase();
    let mut ids = HashSet::new();
    let matches: Vec<_> = entries
        .iter()
        .filter(|entry| entry.name.to_lowercase() == target && ids.insert(&entry.secret_id))
        .collect();
    match matches.as_slice() {
        [] => Err(Error::NotFound),
        [entry] => Ok(entry),
        entries => Err(Error::Ambiguous(
            entries
                .iter()
                .map(|entry| {
                    format!(
                        "  {:?} / {:?} ({:?})",
                        entry.path, entry.name, entry.secret_id
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )),
    }
}

pub fn field(secret: &serde_json::Map<String, Value>, field: Field) -> Result<&str, Error> {
    let names: &[&str] = match field {
        Field::Password => &["website_password_password", "application_password_password"],
        Field::Username => &["website_password_username", "application_password_username"],
        Field::Url => &["website_password_url"],
        Field::Notes => &[
            "website_password_notes",
            "application_password_notes",
            "note_notes",
            "totp_notes",
        ],
        Field::Totp => &["website_password_totp_code", "totp_code"],
        Field::Json => return Err(Error::MissingField),
    };
    names
        .iter()
        .find_map(|name| secret.get(*name).and_then(Value::as_str))
        .ok_or(Error::MissingField)
}

#[cfg(test)]
mod tests;
