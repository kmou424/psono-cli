use std::{
    borrow::Borrow,
    collections::{BTreeMap, HashSet},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    client::Client,
    crypto::{self, Encrypted, Key},
    entry::Data,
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

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Tree {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<Item>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<Folder>,
    #[serde(flatten)]
    pub extra: Data,
}

#[derive(Serialize)]
struct ShareIndexEntry<'a> {
    secret_key: &'a str,
    paths: Vec<Vec<&'a str>>,
}

type ShareIndex<'a> = BTreeMap<&'a str, ShareIndexEntry<'a>>;

impl Tree {
    pub fn sync_share_index(&mut self) -> Result<(), Error> {
        let mut index = ShareIndex::new();
        self.collect_share_index(&mut Vec::new(), &mut index);
        if index.is_empty() {
            self.extra.remove("share_index");
        } else {
            let index = serde_json::to_value(index).map_err(|_| Error::Invalid("share index"))?;
            self.extra.insert("share_index".to_owned(), index);
        }
        Ok(())
    }

    fn collect_share_index<'a>(&'a self, path: &mut Vec<&'a str>, index: &mut ShareIndex<'a>) {
        for folder in self.folders.iter().filter(|folder| !folder.deleted) {
            let Some(id) = string_field(&folder.tree.extra, "id") else {
                continue;
            };
            path.push(id);
            if let Some(share_id) = folder.share_id.as_deref() {
                // The pointer belongs to this tree, but its contents do not.
                if let Some(key) = folder.share_secret_key.as_ref() {
                    index_share(index, share_id, key, path);
                }
            } else {
                folder.tree.collect_share_index(path, index);
            }
            path.pop();
        }
        for item in self.items.iter().filter(|item| !item.deleted) {
            if let (Some(id), Some(share_id), Some(key)) = (
                string_field(&item.extra, "id"),
                string_field(&item.extra, "share_id"),
                string_field(&item.extra, "share_secret_key"),
            ) {
                path.push(id);
                index_share(index, share_id, key, path);
                path.pop();
            }
        }
    }
}

fn string_field<'a>(data: &'a Data, field: &str) -> Option<&'a str> {
    data.get(field).and_then(Value::as_str)
}

fn index_share<'a>(
    index: &mut ShareIndex<'a>,
    share_id: &'a str,
    secret_key: &'a str,
    path: &[&'a str],
) {
    index
        .entry(share_id)
        .or_insert_with(|| ShareIndexEntry {
            secret_key,
            paths: Vec::new(),
        })
        .paths
        .push(path.to_vec());
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Folder {
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_id: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::config::secret"
    )]
    pub share_secret_key: Option<Zeroizing<String>>,
    #[serde(flatten)]
    pub tree: Tree,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Item {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::config::secret"
    )]
    pub secret_key: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub urlfilter: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "is_false")]
    pub deleted: bool,
    #[serde(flatten)]
    pub extra: Data,
}

fn is_false(flag: &bool) -> bool {
    !flag
}

#[derive(Clone, Serialize)]
pub struct Entry {
    pub name: String,
    pub secret_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub path: String,
    pub urlfilter: String,
    #[serde(skip_serializing_if = "Data::is_empty")]
    pub metadata: Data,
    #[serde(skip)]
    pub(crate) key: Zeroizing<String>,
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
    pub fn default_datastore(&self) -> Result<(String, Key, Tree), Error> {
        let summaries: Summaries = self.get(&["datastore"], "datastore list")?;
        let summaries = match summaries {
            Summaries::List(list) | Summaries::Wrapped { datastores: list } => list,
        };
        let default = summaries
            .iter()
            .find(|store| store.kind == "password" && store.is_default)
            .ok_or(Error::NoDatastore)?;
        let (key, tree) = self.datastore_tree(&default.id)?;
        Ok((default.id.clone(), key, tree))
    }

    pub fn datastore_tree(&self, id: &str) -> Result<(Key, Tree), Error> {
        let datastore: StoredDatastore = self.get(&["datastore", id], "datastore")?;
        let key = crypto::decrypt(
            &self.user_key,
            &datastore.secret_key,
            &datastore.secret_key_nonce,
            "datastore secret key",
        )?;
        let key = crypto::key_from_plaintext(&key, "datastore secret key")?;
        let tree = datastore.tree.open(&key, "datastore data")?;
        Ok((key, tree))
    }

    pub fn share_tree(&self, id: &str, key: &Key) -> Result<Tree, Error> {
        let share: StoredData = self.get(&["share", id], "share")?;
        share.open(key, "share data")
    }

    pub fn entries(&self) -> Result<Vec<Entry>, Error> {
        let (_, _, tree) = self.default_datastore()?;
        Walker::new(|id: &str, key: &Key| self.share_tree(id, key)).collect(&tree)
    }

    pub fn export_snapshot(&self) -> Result<(Vec<String>, Vec<Entry>), Error> {
        let (_, _, tree) = self.default_datastore()?;
        let mut walker = Walker::new(|id: &str, key: &Key| self.share_tree(id, key));
        walker.folders = Some(Vec::new());
        walker.walk(&tree, "", 0)?;
        Ok((walker.folders.unwrap(), walker.entries))
    }

    pub fn secret(&self, entry: &Entry) -> Result<Data, Error> {
        let mut data = self.secret_data(&entry.secret_id, &entry.key)?;
        if entry.kind == "passkey" {
            data = crate::entry::passkey_metadata(data);
        }
        Ok(data)
    }

    pub fn secret_data(&self, id: &str, key: &str) -> Result<Data, Error> {
        let key = crypto::key(key, "entry secret key")?;
        let data: StoredData = self.get(&["secret", id], "secret")?;
        data.open(&key, "secret data")
    }
}

pub fn seal(key: &Key, data: &impl Serialize) -> Result<Encrypted, Error> {
    let plaintext =
        Zeroizing::new(serde_json::to_vec(data).map_err(|_| Error::Invalid("vault data"))?);
    crypto::encrypt(key, &plaintext)
}

pub(crate) struct Walker<F> {
    fetch_share: F,
    active: HashSet<String>,
    entries: Vec<Entry>,
    folders: Option<Vec<String>>,
}

impl<T: Borrow<Tree>, F: FnMut(&str, &Key) -> Result<T, Error>> Walker<F> {
    pub(crate) fn new(fetch_share: F) -> Self {
        Self {
            fetch_share,
            active: HashSet::new(),
            entries: Vec::new(),
            folders: None,
        }
    }

    pub(crate) fn collect(mut self, tree: &Tree) -> Result<Vec<Entry>, Error> {
        self.walk(tree, "", 0)?;
        Ok(self.entries)
    }

    fn walk(&mut self, tree: &Tree, path: &str, depth: usize) -> Result<(), Error> {
        if depth > 128 {
            return Err(Error::TreeDepth);
        }
        for item in tree.items.iter().filter(|item| !item.deleted) {
            if let (Some(secret_id), Some(key)) = (&item.secret_id, &item.secret_key) {
                self.entries.push(Entry {
                    name: item.name.clone(),
                    secret_id: secret_id.clone(),
                    kind: item.kind.clone(),
                    path: path.to_owned(),
                    urlfilter: item.urlfilter.clone(),
                    metadata: Data::new(),
                    key: key.clone(),
                });
            }
        }
        for folder in tree.folders.iter().filter(|folder| !folder.deleted) {
            let next = if path.is_empty() {
                folder.name.clone()
            } else {
                format!("{path}/{}", folder.name)
            };
            if let Some(folders) = &mut self.folders {
                folders.push(next.clone());
            }
            self.walk(&folder.tree, &next, depth + 1)?;
            if let (Some(id), Some(key)) = (&folder.share_id, &folder.share_secret_key) {
                if !self.active.insert(id.clone()) {
                    return Err(Error::ShareCycle);
                }
                let key = crypto::key(key, "share secret key")?;
                let share = (self.fetch_share)(id, &key)?;
                self.walk(share.borrow(), &next, depth + 1)?;
                self.active.remove(id);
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

#[cfg(test)]
mod tests;
