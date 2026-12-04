use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, bail, ensure};
use directories::BaseDirs;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::config;

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Profiles {
    pub default_profile: Option<String>,
    pub profiles: BTreeMap<String, ProfileConfig>,
}

#[derive(Deserialize, Serialize)]
pub struct ProfileConfig {
    pub server_url: String,
    pub username: Option<String>,
    pub no_proxy: Option<bool>,
}

pub fn config_dir() -> anyhow::Result<PathBuf> {
    if let Some(dir) = env::var_os("PSONO_CONFIG_DIR").filter(|dir| !dir.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    Ok(BaseDirs::new()
        .context("could not locate the configuration directory; set PSONO_CONFIG_DIR")?
        .config_dir()
        .join("psono-cli"))
}

pub fn validate_name(name: &str) -> anyhow::Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            }),
        "invalid profile name; use 1–64 lowercase ASCII letters, digits, hyphens or underscores, starting with a letter or digit"
    );
    Ok(())
}

impl Profiles {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        match fs::read_to_string(dir.join("config.toml")) {
            Ok(text) => {
                let profiles: Self =
                    toml::from_str(&text).map_err(|_| anyhow::anyhow!("invalid config.toml"))?;
                for (name, profile) in &profiles.profiles {
                    validate_name(name)?;
                    config::server_url(&profile.server_url)?;
                }
                if let Some(name) = &profiles.default_profile {
                    profiles.require_profile(name)?;
                }
                Ok(profiles)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).context("could not read config.toml"),
        }
    }

    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        let text = toml::to_string_pretty(self).context("could not serialize configuration")?;
        fs::create_dir_all(dir).context("could not create configuration directory")?;
        atomic_write(dir, &dir.join("config.toml"), text.as_bytes())
            .context("could not save config.toml")
    }

    pub fn active<'a>(&'a self, selected: Option<&'a str>) -> anyhow::Result<&'a str> {
        let name = selected
            .or(self.default_profile.as_deref())
            .unwrap_or("default");
        validate_name(name)?;
        Ok(name)
    }

    pub fn set(&mut self, name: &str, key: &str, value: &str) -> anyhow::Result<()> {
        validate_name(name)?;
        match key {
            "default_profile" => self.use_profile(value)?,
            "server_url" => {
                let url = config::server_url(value)?;
                self.profiles
                    .entry(name.to_owned())
                    .or_insert_with(|| ProfileConfig {
                        server_url: String::new(),
                        username: None,
                        no_proxy: None,
                    })
                    .server_url = url.into();
            }
            "username" | "no_proxy" => {
                let profile = self
                    .profiles
                    .get_mut(name)
                    .context("profile does not exist; set server_url first")?;
                if key == "username" {
                    profile.username = Some(value.to_owned());
                } else {
                    profile.no_proxy =
                        Some(value.parse().context("no_proxy must be true or false")?);
                }
            }
            _ => bail!(
                "unknown configuration key; use server_url, username, no_proxy or default_profile"
            ),
        }
        Ok(())
    }

    fn require_profile(&self, name: &str) -> anyhow::Result<()> {
        validate_name(name)?;
        ensure!(self.profiles.contains_key(name), "profile does not exist");
        Ok(())
    }

    pub fn use_profile(&mut self, name: &str) -> anyhow::Result<()> {
        self.require_profile(name)?;
        self.default_profile = Some(name.to_owned());
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> anyhow::Result<()> {
        self.require_profile(name)?;
        self.profiles.remove(name);
        if self.default_profile.as_deref() == Some(name) {
            self.default_profile = None;
        }
        Ok(())
    }
}

pub fn resolve_server_url(
    flag: Option<&str>,
    profile: Option<&ProfileConfig>,
) -> anyhow::Result<Url> {
    let env_url = env::var("PSONO_SERVER_URL").ok();
    let raw = flag
        .or(env_url.as_deref())
        .or(profile.map(|profile| profile.server_url.as_str()))
        .context(
            "missing server URL; use --server-url, PSONO_SERVER_URL or config set server_url",
        )?;
    Ok(config::server_url(raw)?)
}

pub fn no_proxy(flag: bool, profile: Option<&ProfileConfig>) -> bool {
    flag || config::env_no_proxy()
        || profile
            .and_then(|profile| profile.no_proxy)
            .unwrap_or(false)
}

pub fn atomic_write(dir: &Path, target: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = NamedTempFile::new_in(dir)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_crud_persists_and_resolves_selection() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let mut profiles = Profiles::load(dir).unwrap();
        assert_eq!(profiles.active(None).unwrap(), "default");
        assert!(
            profiles
                .set("work", "username", "user@example.com")
                .is_err()
        );
        profiles
            .set("work", "server_url", "https://example.com/server///")
            .unwrap();
        profiles
            .set("work", "username", "user@example.com")
            .unwrap();
        profiles.set("work", "no_proxy", "true").unwrap();
        profiles.set("work", "default_profile", "work").unwrap();
        profiles.save(dir).unwrap();
        let mut profiles = Profiles::load(dir).unwrap();
        assert_eq!(profiles.active(None).unwrap(), "work");
        assert_eq!(profiles.active(Some("other")).unwrap(), "other");
        assert_eq!(
            profiles.profiles["work"].server_url,
            "https://example.com/server"
        );
        assert_eq!(
            profiles.profiles["work"].username.as_deref(),
            Some("user@example.com")
        );
        assert_eq!(profiles.profiles["work"].no_proxy, Some(true));
        profiles.remove("work").unwrap();
        profiles.save(dir).unwrap();
        let profiles = Profiles::load(dir).unwrap();
        assert!(profiles.profiles.is_empty());
        assert_eq!(profiles.active(None).unwrap(), "default");
    }

    #[test]
    fn invalid_names_cannot_escape_the_session_directory() {
        for name in ["../example", "a/b", "", ".", "-a", "EXAMPLE"] {
            assert!(validate_name(name).is_err());
        }
    }
}
