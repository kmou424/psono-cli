use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use anyhow::{Context, ensure};
use directories::BaseDirs;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    config::Config,
    crypto::{self, Encrypted, Key},
    datastore::Entry,
    entry::Data,
    profiles::atomic_write,
    vault::Node,
};

const VERSION: u32 = 1;
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(60);
const MAX_CACHE_BYTES: u64 = 64 * 1024 * 1024;

pub fn duration(input: &str) -> Result<Duration, &'static str> {
    const ERROR: &str = "expected a non-negative duration in seconds or with suffix s, m, h, or d";
    let (number, multiplier) = match input.as_bytes().last() {
        Some(b's') => (&input[..input.len() - 1], 1),
        Some(b'm') => (&input[..input.len() - 1], 60),
        Some(b'h') => (&input[..input.len() - 1], 3_600),
        Some(b'd') => (&input[..input.len() - 1], 86_400),
        _ => (input, 1),
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ERROR);
    }
    number
        .parse::<u64>()
        .ok()
        .and_then(|seconds| seconds.checked_mul(multiplier))
        .map(Duration::from_secs)
        .ok_or("cache TTL is too large")
}

pub fn fresh(at: OffsetDateTime, now: OffsetDateTime, ttl: Duration) -> bool {
    if ttl.is_zero() {
        return false;
    }
    let age = now - at;
    if age.is_negative() {
        age.unsigned_abs() <= MAX_CLOCK_SKEW
    } else {
        age.unsigned_abs() < ttl
    }
}

pub fn no_cache() -> bool {
    matches!(env::var("PSONO_NO_CACHE").as_deref(), Ok("1" | "true"))
}

fn directory() -> anyhow::Result<PathBuf> {
    if let Some(dir) = env::var_os("PSONO_CACHE_DIR").filter(|dir| !dir.is_empty()) {
        return Ok(Path::new(&dir).components().collect());
    }
    Ok(BaseDirs::new()
        .context("could not locate user cache directory; set PSONO_CACHE_DIR")?
        .cache_dir()
        .join("psono-cli"))
}

fn cache_id(config: &Config) -> String {
    let mut hash = Sha256::new();
    hash.update(b"psono-cli/cache-id/v1\0");
    hash.update(config.server_url.as_str().as_bytes());
    hash.update(b"\0");
    hash.update(config.api_key_id.as_bytes());
    hex::encode(&hash.finalize()[..16])
}

pub fn derive_key(config: &Config) -> anyhow::Result<Key> {
    let secret = crypto::key(&config.api_key_secret_key, "API key secret key")?;
    let private = crypto::key(&config.api_key_private_key, "API key private key")?;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_slice()).expect("HMAC accepts a 32-byte key");
    mac.update(b"psono-cli/cache-key/v1\0");
    mac.update(config.server_url.as_str().as_bytes());
    mac.update(b"\0");
    mac.update(config.api_key_id.as_bytes());
    mac.update(b"\0");
    mac.update(private.as_slice());
    let mut output = mac.finalize().into_bytes();
    let mut key = Key::new([0; 32]);
    key.copy_from_slice(&output);
    output.as_mut_slice().zeroize();
    Ok(key)
}

#[derive(Deserialize, Serialize)]
struct CachedEntry {
    name: String,
    secret_id: String,
    kind: String,
    path: String,
    urlfilter: String,
    key: Zeroizing<String>,
}

impl From<Entry> for CachedEntry {
    fn from(entry: Entry) -> Self {
        Self {
            name: entry.name,
            secret_id: entry.secret_id,
            kind: entry.kind,
            path: entry.path,
            urlfilter: entry.urlfilter,
            key: entry.key,
        }
    }
}

impl From<&CachedEntry> for Entry {
    fn from(entry: &CachedEntry) -> Self {
        Self {
            name: entry.name.clone(),
            secret_id: entry.secret_id.clone(),
            kind: entry.kind.clone(),
            path: entry.path.clone(),
            urlfilter: entry.urlfilter.clone(),
            key: entry.key.clone(),
            metadata: Data::new(),
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct CachedSecret {
    #[serde(with = "time::serde::rfc3339")]
    pub cached_at: OffsetDateTime,
    pub kind: String,
    pub data: Data,
}

#[derive(Deserialize, Serialize)]
pub struct Snapshot {
    version: u32,
    server_url: String,
    api_key_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub synced_at: OffsetDateTime,
    entries: Vec<CachedEntry>,
    pub tree: Option<Vec<Node>>,
    pub secrets: BTreeMap<String, CachedSecret>,
}

impl Snapshot {
    pub fn new(
        config: &Config,
        entries: Vec<Entry>,
        tree: Vec<Node>,
        previous: Option<Self>,
    ) -> Self {
        let mut secrets = previous.map_or_else(BTreeMap::new, |snapshot| snapshot.secrets);
        let identities: HashSet<_> = entries
            .iter()
            .map(|entry| (entry.secret_id.as_str(), entry.kind.as_str()))
            .collect();
        secrets.retain(|id, secret| identities.contains(&(id.as_str(), secret.kind.as_str())));
        Self {
            version: VERSION,
            server_url: config.server_url.to_string(),
            api_key_id: config.api_key_id.clone(),
            synced_at: OffsetDateTime::now_utc(),
            entries: entries.into_iter().map(CachedEntry::from).collect(),
            tree: Some(tree),
            secrets,
        }
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entries.iter().map(Entry::from).collect()
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Deserialize, Serialize)]
struct Envelope {
    version: u32,
    #[serde(flatten)]
    encrypted: Encrypted,
}

fn encode(snapshot: &Snapshot, key: &Key) -> anyhow::Result<Vec<u8>> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(snapshot).map_err(|_| anyhow::anyhow!("could not serialize cache"))?,
    );
    let encrypted = crypto::encrypt(key, &plaintext)?;
    Ok(serde_json::to_vec(&Envelope {
        version: VERSION,
        encrypted,
    })?)
}

fn decode(bytes: &[u8], config: &Config, key: &Key) -> anyhow::Result<Snapshot> {
    let outer: Envelope = crypto::json(bytes, "cache file")?;
    ensure!(outer.version == VERSION, "unsupported cache file version");
    let plaintext = crypto::decrypt(
        key,
        &outer.encrypted.text,
        &outer.encrypted.nonce,
        "cache file",
    )?;
    let mut decoder = serde_json::Deserializer::from_slice(&plaintext);
    // Authenticated snapshots can contain a full vault-depth tree.
    decoder.disable_recursion_limit();
    let snapshot =
        Snapshot::deserialize(&mut decoder).map_err(|_| anyhow::anyhow!("invalid cache data"))?;
    decoder
        .end()
        .map_err(|_| anyhow::anyhow!("invalid cache data"))?;
    ensure!(
        snapshot.version == VERSION,
        "unsupported cache data version"
    );
    ensure!(
        snapshot.server_url == config.server_url.as_str()
            && snapshot.api_key_id == config.api_key_id,
        "cache does not match the current server and API key"
    );
    Ok(snapshot)
}

pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        Ok(Self::in_dir(&directory()?, config))
    }

    pub(crate) fn in_dir(dir: &Path, config: &Config) -> Self {
        Self {
            path: dir.join(format!("{}.cache", cache_id(config))),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn dir(&self) -> &Path {
        self.path.parent().expect("cache path has a parent")
    }

    pub fn lock(&self, create_dir: bool) -> anyhow::Result<Option<Locked<'_>>> {
        if !check_directory(self.dir(), create_dir)? {
            return Ok(None);
        }
        let path = self.path.with_extension("lock");
        let exists = file_metadata(&path)?.is_some();
        if !create_dir && !exists && file_metadata(&self.path)?.is_none() {
            return Ok(None);
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let lock = if exists {
            options.open(&path)
        } else {
            match options.create_new(true).open(&path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    file_metadata(&path)?.context("cache lock disappeared")?;
                    options.create_new(false).open(&path)
                }
                result => result,
            }
        }
        .context("could not open cache lock")?;
        check_open_file(&path, &lock)?;
        lock.lock().context("could not acquire cache lock")?;
        check_open_file(&path, &lock)?;
        Ok(Some(Locked {
            store: self,
            _lock: lock,
        }))
    }

    pub fn clear(&self) -> anyhow::Result<bool> {
        match self.lock(false)? {
            Some(locked) => locked.clear(),
            None => Ok(false),
        }
    }

    pub fn clear_all() -> anyhow::Result<usize> {
        let dir = directory()?;
        if !check_directory(&dir, false)? {
            return Ok(0);
        }
        let mut stems = BTreeSet::new();
        for entry in fs::read_dir(&dir).context("could not list cache directory")? {
            let entry = entry.context("could not list cache directory")?;
            let name = entry.file_name();
            let name = Path::new(&name);
            if matches!(
                name.extension().and_then(|ext| ext.to_str()),
                Some("cache" | "lock")
            ) && let Some(stem) = name.file_stem().and_then(|stem| stem.to_str())
                && stem.len() == 32
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && !entry
                    .file_type()
                    .context("could not inspect cache file")?
                    .is_dir()
            {
                stems.insert(stem.to_owned());
            }
        }
        let mut removed = 0;
        for stem in stems {
            if (Self {
                path: dir.join(format!("{stem}.cache")),
            })
            .clear()?
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

pub struct Locked<'a> {
    store: &'a Store,
    _lock: File,
}

#[derive(Debug, thiserror::Error)]
#[error("cache file exceeds maximum size")]
struct CacheTooLarge;

fn read_bounded(reader: impl Read, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .context("could not read cache file")?;
    if bytes.len() as u64 > max_bytes {
        return Err(CacheTooLarge.into());
    }
    Ok(bytes)
}

impl Locked<'_> {
    pub fn load(
        &self,
        config: &Config,
        key: &Key,
        allow_recovery: bool,
    ) -> anyhow::Result<Option<(Snapshot, u64)>> {
        if file_metadata(&self.store.path)?.is_none() {
            return Ok(None);
        }
        let file = File::open(&self.store.path).context("could not open cache file")?;
        check_open_file(&self.store.path, &file)?;
        let bytes = match read_bounded(file, MAX_CACHE_BYTES) {
            Err(error) if allow_recovery && error.is::<CacheTooLarge>() => return Ok(None),
            result => result?,
        };
        match decode(&bytes, config, key) {
            Ok(snapshot) => Ok(Some((snapshot, bytes.len() as u64))),
            Err(_) if allow_recovery => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self, snapshot: &Snapshot, key: &Key) -> anyhow::Result<()> {
        ensure!(
            check_directory(self.store.dir(), false)?,
            "cache directory disappeared"
        );
        file_metadata(&self.store.path)?;
        atomic_write(self.store.dir(), &self.store.path, &encode(snapshot, key)?)
            .context("could not save encrypted cache")
    }

    fn clear(&self) -> anyhow::Result<bool> {
        if file_metadata(&self.store.path)?.is_none() {
            return Ok(false);
        }
        // Keep the lock inode so waiters and new readers take the same lock.
        fs::remove_file(&self.store.path).context("could not remove cache file")?;
        Ok(true)
    }
}

fn metadata(path: &Path) -> anyhow::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("could not inspect cache path"),
    }
}

fn check_directory(dir: &Path, create: bool) -> anyhow::Result<bool> {
    let mut found = metadata(dir)?;
    if found.is_none() && create {
        if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent).context("could not create cache directory parent")?;
        }
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(dir) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error).context("could not create cache directory"),
        }
        found = Some(metadata(dir)?.context("cache directory disappeared")?);
    }
    let Some(metadata) = found else {
        return Ok(false);
    };
    ensure!(
        metadata.is_dir(),
        "cache directory must be a directory, not a symlink"
    );
    check_permissions(&metadata)?;
    Ok(true)
}

fn file_metadata(path: &Path) -> anyhow::Result<Option<Metadata>> {
    let found = metadata(path)?;
    if let Some(metadata) = &found {
        ensure!(
            metadata.is_file(),
            "cache file or lock must be a regular file, not a symlink"
        );
        check_permissions(metadata)?;
    }
    Ok(found)
}

fn check_open_file(path: &Path, file: &File) -> anyhow::Result<()> {
    let path_meta = file_metadata(path)?.context("cache file or lock disappeared")?;
    let file_meta = file
        .metadata()
        .context("could not inspect open cache file")?;
    ensure!(
        file_meta.is_file(),
        "cache file or lock must be a regular file"
    );
    check_permissions(&file_meta)?;
    #[cfg(unix)]
    ensure!(
        file_meta.dev() == path_meta.dev() && file_meta.ino() == path_meta.ino(),
        "cache file or lock changed while opening it"
    );
    #[cfg(not(unix))]
    let _ = path_meta;
    Ok(())
}

fn check_permissions(_metadata: &Metadata) -> anyhow::Result<()> {
    #[cfg(unix)]
    ensure!(
        _metadata.permissions().mode() & 0o077 == 0,
        "cache directory, file, and lock must be private to the current user"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
