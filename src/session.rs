use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use anyhow::{Context, ensure};
use rand_core::{OsRng, RngCore};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::{
    client::{Client, http_client},
    config,
    crypto::{self, Encrypted, Key},
    profiles::{atomic_write, validate_name},
};

#[derive(Deserialize, Serialize)]
pub struct Session {
    pub server_url: String,
    pub username: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub token: Zeroizing<String>,
    pub session_key: Key,
    pub user_key: Key,
    pub user_private_key: Key,
}

impl Session {
    pub fn valid(&self) -> bool {
        self.expires_at > OffsetDateTime::now_utc()
    }

    pub fn base(&self) -> anyhow::Result<Url> {
        Ok(config::server_url(&self.server_url)?)
    }

    pub fn client(self, no_proxy: bool) -> anyhow::Result<Client> {
        Ok(Client::new(
            http_client(no_proxy)?,
            self.base()?,
            &self.token,
            self.session_key,
            self.user_key,
        )?
        .with_private_key(Some(self.user_private_key)))
    }
}

pub struct Store {
    dir: PathBuf,
    session: PathBuf,
    key: PathBuf,
}

impl Store {
    pub fn new(dir: &Path, name: &str) -> anyhow::Result<Self> {
        validate_name(name)?;
        let dir = dir.join("sessions");
        Ok(Self {
            session: dir.join(format!("{name}.session")),
            key: dir.join(format!("{name}.key")),
            dir,
        })
    }

    pub fn exists(&self) -> anyhow::Result<bool> {
        self.session
            .try_exists()
            .context("could not locate saved session")
    }

    pub fn load(&self) -> anyhow::Result<Option<Session>> {
        if !self.exists()? {
            return Ok(None);
        }
        let _lock = self.lock()?;
        self.load_locked()
    }

    fn load_locked(&self) -> anyhow::Result<Option<Session>> {
        if !self.exists()? {
            return Ok(None);
        }
        check_private_file(&self.session)?;
        check_private_file(&self.key)?;
        let key = Zeroizing::new(fs::read(&self.key).context("could not read local session key")?);
        let key = Zeroizing::new(
            <[u8; 32]>::try_from(key.as_slice())
                .ok()
                .context("invalid local session key")?,
        );
        let stored = fs::read(&self.session).context("could not read saved session")?;
        let stored: Encrypted = crypto::json(&stored, "saved session")?;
        let plaintext = crypto::decrypt(&key, &stored.text, &stored.nonce, "saved session")?;
        Ok(Some(crypto::json(&plaintext, "saved session")?))
    }

    pub fn save(&self, session: &Session) -> anyhow::Result<()> {
        fs::create_dir_all(
            self.dir
                .parent()
                .context("missing configuration directory")?,
        )
        .context("could not create configuration directory")?;
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        if let Err(error) = builder.create(&self.dir)
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(error).context("could not create session directory");
        }
        let _lock = self.lock()?;
        // The sibling key relies on Unix permissions, not a keyring. Anyone
        // who can read both files can decrypt the session; back up neither.
        let mut key = Zeroizing::new([0; 32]);
        if self
            .key
            .try_exists()
            .context("could not locate local session key")?
        {
            check_private_file(&self.key)?;
            let stored =
                Zeroizing::new(fs::read(&self.key).context("could not read local session key")?);
            ensure!(stored.len() == key.len(), "invalid local session key");
            key.copy_from_slice(&stored);
        } else {
            OsRng
                .try_fill_bytes(&mut *key)
                .map_err(|_| anyhow::anyhow!("could not generate local session key"))?;
            atomic_write(&self.dir, &self.key, key.as_slice())
                .context("could not save local session key")?;
        }
        let plaintext = Zeroizing::new(
            serde_json::to_vec(session)
                .map_err(|_| anyhow::anyhow!("could not serialize session"))?,
        );
        let encrypted = crypto::encrypt(&key, &plaintext)?;
        atomic_write(&self.dir, &self.session, &serde_json::to_vec(&encrypted)?)
            .context("could not save encrypted session")
    }

    pub fn logout(
        &self,
        revoke: impl FnOnce(&Session) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        ensure!(self.exists()?, "no saved session for the active profile");
        let _lock = self.lock()?;
        let session = self
            .load_locked()?
            .context("no saved session for the active profile")?;
        let result = revoke(&session);
        fs::remove_file(&self.session).context("could not remove saved session")?;
        fs::remove_file(&self.key).context("could not remove local session key")?;
        result.context("local session removed; server logout failed")
    }

    fn lock(&self) -> anyhow::Result<File> {
        let metadata =
            fs::symlink_metadata(&self.dir).context("could not access session directory")?;
        ensure!(metadata.is_dir(), "session directory must not be a symlink");
        check_permissions(&metadata)?;
        let path = self.dir.join(".lock");
        match fs::symlink_metadata(&path) {
            Ok(metadata) => check_file_metadata(&metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("could not access session lock"),
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(path).context("could not open session lock")?;
        file.lock().context("could not lock session directory")?;
        Ok(file)
    }
}

fn check_private_file(path: &Path) -> anyhow::Result<()> {
    check_file_metadata(&fs::symlink_metadata(path).context("could not access session state")?)
}

fn check_file_metadata(metadata: &fs::Metadata) -> anyhow::Result<()> {
    ensure!(metadata.is_file(), "session state must be a regular file");
    check_permissions(metadata)
}

fn check_permissions(_metadata: &fs::Metadata) -> anyhow::Result<()> {
    #[cfg(unix)]
    ensure!(
        _metadata.permissions().mode() & 0o077 == 0,
        "session state must be private to the current user"
    );
    Ok(())
}
