use std::{collections::HashSet, time::Duration};

use anyhow::Context;
use time::OffsetDateTime;

use crate::{
    cache::{self, CachedSecret, Locked, Snapshot, Store},
    client::Client,
    config::Config,
    crypto::Key,
    datastore::{self, Entry},
    entry::{self, Data},
    error::Error,
    vault::{Node, Vault},
};

struct Cached<'a> {
    file: Locked<'a>,
    config: &'a Config,
    key: Key,
    snapshot: Option<Snapshot>,
    ttl: Duration,
    offline: bool,
}

impl Cached<'_> {
    fn fresh(&self, at: OffsetDateTime) -> bool {
        self.offline || cache::fresh(at, OffsetDateTime::now_utc(), self.ttl)
    }
}

pub struct ReadVault<'a> {
    client: Option<Client>,
    cached: Option<Cached<'a>>,
    entries: Option<Vec<Entry>>,
    refreshed: bool,
}

impl<'a> ReadVault<'a> {
    pub fn live(client: Client) -> Self {
        Self {
            client: Some(client),
            cached: None,
            entries: None,
            refreshed: false,
        }
    }

    pub fn cached(
        config: &'a Config,
        store: &'a Store,
        ttl: Duration,
        offline: bool,
    ) -> anyhow::Result<Self> {
        let key = cache::derive_key(config)?;
        let file = store
            .lock(!offline)?
            .context("offline cache does not exist")?;
        let snapshot = file
            .load(config, &key, !offline)
            .map_err(|error| {
                if offline {
                    anyhow::anyhow!("cannot use offline cache: {error}")
                } else {
                    error
                }
            })?
            .map(|(snapshot, _)| snapshot);
        if offline {
            anyhow::ensure!(snapshot.is_some(), "offline cache does not exist");
        }
        Ok(Self {
            client: None,
            cached: Some(Cached {
                file,
                config,
                key,
                snapshot,
                ttl,
                offline,
            }),
            entries: None,
            refreshed: false,
        })
    }

    fn client(&mut self) -> anyhow::Result<&Client> {
        if self.client.is_none() {
            let cache = self
                .cached
                .as_ref()
                .context("vault client is unavailable")?;
            anyhow::ensure!(!cache.offline, "offline mode cannot contact the server");
            self.client = Some(Client::login(cache.config)?);
        }
        Ok(self.client.as_ref().unwrap())
    }

    fn refresh_index(&mut self) -> anyhow::Result<()> {
        let vault = Vault::load(self.client()?)?;
        let entries = vault.entries()?;
        let tree = vault.view(None, None);
        let cache = self.cached.as_mut().expect("cached vault");
        cache.snapshot = Some(Snapshot::new(
            cache.config,
            entries,
            tree,
            cache.snapshot.take(),
        ));
        self.entries = Some(cache.snapshot.as_ref().expect("cache index").entries());
        self.refreshed = true;
        Ok(())
    }

    fn save(&self) -> anyhow::Result<()> {
        let cache = self.cached.as_ref().expect("cached vault");
        cache
            .file
            .save(cache.snapshot.as_ref().expect("cache index"), &cache.key)
    }

    fn entries(&mut self) -> anyhow::Result<&[Entry]> {
        if self.entries.is_none() {
            if let Some(cache) = &self.cached {
                if !self.refreshed
                    && !cache
                        .snapshot
                        .as_ref()
                        .is_some_and(|snapshot| cache.fresh(snapshot.synced_at))
                {
                    self.refresh_index()?;
                    self.save()?;
                } else {
                    self.entries = cache.snapshot.as_ref().map(Snapshot::entries);
                }
            } else {
                self.entries = Some(self.client()?.entries()?);
            }
        }
        Ok(self.entries.as_deref().expect("vault entries"))
    }

    pub fn take_entries(&mut self) -> anyhow::Result<Vec<Entry>> {
        self.entries()?;
        Ok(self.entries.take().expect("vault entries"))
    }

    pub fn resolve(&mut self, target: &str) -> anyhow::Result<Entry> {
        Ok(self.resolve_all(&[target])?.pop().expect("one target"))
    }

    pub fn resolve_all(&mut self, targets: &[&str]) -> anyhow::Result<Vec<Entry>> {
        let resolve = |entries: &[Entry]| {
            targets
                .iter()
                .map(|target| datastore::resolve(entries, target).cloned())
                .collect::<Vec<_>>()
        };
        let mut results = resolve(self.entries()?);
        let offline = self.cached.as_ref().is_some_and(|cache| cache.offline);
        if self.cached.is_some()
            && !self.refreshed
            && !offline
            && results
                .iter()
                .any(|result| matches!(result, Err(Error::NotFound)))
        {
            self.refresh_index()?;
            self.save()?;
            results = resolve(self.entries()?);
        }
        results
            .into_iter()
            .map(|result| match result {
                Err(Error::NotFound) if offline => {
                    anyhow::bail!("entry not found in offline cache")
                }
                result => Ok(result?),
            })
            .collect()
    }

    pub fn secret(&mut self, entry: &Entry) -> anyhow::Result<Data> {
        if let Some(cache) = &self.cached {
            if let Some(secret) = cache
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.secrets.get(&entry.secret_id))
                .filter(|secret| secret.kind == entry.kind && cache.fresh(secret.cached_at))
            {
                let data = secret.data.clone();
                return Ok(if entry.kind == "passkey" {
                    entry::passkey_metadata(data)
                } else {
                    data
                });
            }
            anyhow::ensure!(!cache.offline, "secret is not available in offline cache");
            let data = self.fetch_secret(entry)?.clone();
            self.save()?;
            Ok(data)
        } else {
            Ok(self.client()?.secret(entry)?)
        }
    }

    fn fetch_secret(&mut self, entry: &Entry) -> anyhow::Result<&Data> {
        let data = self.client()?.secret(entry)?;
        let secrets = &mut self.snapshot_mut().secrets;
        secrets.insert(
            entry.secret_id.clone(),
            CachedSecret {
                cached_at: OffsetDateTime::now_utc(),
                kind: entry.kind.clone(),
                data,
            },
        );
        Ok(&secrets[&entry.secret_id].data)
    }

    pub fn tree(
        &mut self,
        folder: Option<&str>,
        depth: Option<usize>,
    ) -> anyhow::Result<Vec<Node>> {
        if let Some(cache) = &self.cached {
            if let Some(tree) = cache
                .snapshot
                .as_ref()
                .filter(|snapshot| cache.fresh(snapshot.synced_at))
                .and_then(|snapshot| snapshot.tree.as_ref())
            {
                return Ok(Node::filter(tree.clone(), folder, depth));
            }
            anyhow::ensure!(
                !cache.offline,
                "directory tree is not available in offline cache"
            );
            self.refresh_index()?;
            self.save()?;
            let tree = self.snapshot_mut().tree.clone().expect("refreshed tree");
            Ok(Node::filter(tree, folder, depth))
        } else {
            Ok(Vault::load(self.client()?)?.view(folder, depth))
        }
    }

    pub fn sync(&mut self, full: bool) -> anyhow::Result<&Snapshot> {
        self.refresh_index()?;
        let entries = self.take_entries()?;
        let mut seen = HashSet::new();
        for entry in &entries {
            if (full
                || self
                    .snapshot_mut()
                    .secrets
                    .get(&entry.secret_id)
                    .is_some_and(|secret| secret.kind == entry.kind))
                && seen.insert(entry.secret_id.as_str())
            {
                self.fetch_secret(entry)?;
            }
        }
        self.save()?;
        Ok(self.snapshot_mut())
    }

    fn snapshot_mut(&mut self) -> &mut Snapshot {
        self.cached
            .as_mut()
            .and_then(|cache| cache.snapshot.as_mut())
            .expect("cache index")
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn reuses_this_invocations_index_even_if_it_is_already_expired() {
        let config = Config {
            server_url: crate::config::server_url("https://example.org").unwrap(),
            api_key_id: "fixture".to_owned(),
            api_key_private_key: Zeroizing::new(String::new()),
            api_key_secret_key: Zeroizing::new(String::new()),
            no_proxy: true,
        };
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_dir(&dir.path().join("cache"), &config);
        let file = store.lock(true).unwrap().unwrap();
        let mut snapshot = Snapshot::new(&config, vec![], vec![], None);
        snapshot.synced_at = datetime!(2000-01-01 00:00 UTC);
        let mut vault = ReadVault {
            client: None,
            cached: Some(Cached {
                file,
                config: &config,
                key: Key::new([0; 32]),
                snapshot: Some(snapshot),
                ttl: Duration::from_nanos(1),
                offline: false,
            }),
            entries: None,
            refreshed: true,
        };
        assert!(vault.take_entries().unwrap().is_empty());
        assert!(vault.resolve_all(&[]).unwrap().is_empty());
        assert!(matches!(
            vault.resolve_all(&["missing"]),
            Err(error) if error.downcast_ref::<Error>().is_some_and(|err| matches!(err, Error::NotFound))
        ));
    }
}
