use std::{
    collections::{HashMap, hash_map::Entry},
    env,
    ffi::{OsStr, OsString},
    fs::Metadata,
    path::{self, Path, PathBuf},
    process::Command,
    str::FromStr,
};

use anyhow::{Context, ensure};
use clap::Args;

use crate::{
    entry::{self, Field},
    read_vault::ReadVault,
};

#[derive(Args)]
pub struct Run {
    #[arg(long, value_name = "TARGET")]
    env_secret: Vec<String>,
    #[arg(long = "map", value_name = "VAR=TARGET[:FIELD]")]
    mappings: Vec<Mapping>,
    #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Clone)]
struct Mapping {
    variable: String,
    target: String,
    field: Field,
}

impl FromStr for Mapping {
    type Err = &'static str;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (variable, source) = input
            .split_once('=')
            .filter(|(key, _)| valid_key(key))
            .ok_or("expected a valid VAR=TARGET[:FIELD] mapping")?;
        let (target, field) = if let Some((target, key)) = source.split_once(":env:") {
            (target, Field::Env(key.to_owned()))
        } else if let Some((target, field)) = source.rsplit_once(':') {
            (target, field.parse()?)
        } else {
            (source, Field::Password)
        };
        if target.is_empty() || matches!(&field, Field::Json) {
            return Err("expected a target and an injectable field");
        }
        if let Field::Env(key) = &field
            && !valid_key(key)
        {
            return Err("expected a valid environment field key");
        }
        Ok(Self {
            variable: variable.to_owned(),
            target: target.to_owned(),
            field,
        })
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && !key.contains(['=', '\0'])
}

fn inject(command: &mut Command, key: &str, value: &str) -> anyhow::Result<()> {
    ensure!(
        valid_key(key) && !value.contains('\0'),
        "entry contains an invalid environment key or value"
    );
    command.env(key, value);
    Ok(())
}

fn resolve_program(program: &OsStr) -> anyhow::Result<PathBuf> {
    ensure!(!program.is_empty(), "child command name is empty");
    let path = Path::new(program);
    if program.as_encoded_bytes().contains(&b'/')
        || cfg!(windows)
            && (program.as_encoded_bytes().contains(&b'\\')
                || matches!(path.components().next(), Some(path::Component::Prefix(_))))
    {
        return Ok(path.to_owned());
    }
    let parent_path = env::var_os("PATH").context("parent PATH is not set")?;
    let program = env::split_paths(&parent_path)
        .map(|directory| {
            let candidate = directory.join(path);
            if cfg!(windows) && candidate.extension().is_none() {
                candidate.with_extension("exe")
            } else {
                candidate
            }
        })
        .find(|candidate| {
            candidate
                .metadata()
                .is_ok_and(|metadata| metadata.is_file() && executable(&metadata))
        })
        .context("child command is not executable on the parent PATH")?;
    // Relative and empty PATH entries must also bypass the child's PATH lookup.
    path::absolute(program).context("could not resolve child command path")
}

#[cfg(unix)]
fn executable(metadata: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;

    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_: &Metadata) -> bool {
    true
}

impl Run {
    pub fn needs_vault(&self) -> bool {
        !self.env_secret.is_empty() || !self.mappings.is_empty()
    }

    pub fn prepare(self, vault: Option<&mut ReadVault<'_>>) -> anyhow::Result<Command> {
        let program = if self.needs_vault() {
            resolve_program(&self.command[0])?
        } else {
            PathBuf::from(&self.command[0])
        };
        let mut command = Command::new(program);
        command.args(&self.command[1..]);
        if let Some(vault) = vault {
            let targets: Vec<_> = self
                .env_secret
                .iter()
                .map(String::as_str)
                .chain(self.mappings.iter().map(|mapping| mapping.target.as_str()))
                .collect();
            let entries = vault.resolve_all(&targets)?;
            let mut entries = entries.iter();
            let mut cache = HashMap::new();
            for entry in entries.by_ref().take(self.env_secret.len()) {
                ensure!(
                    entry.kind == "environment_variables",
                    "--env-secret requires an environment_variables entry"
                );
                let identity = (entry.secret_id.as_str(), entry.kind.as_str());
                if let Entry::Vacant(slot) = cache.entry(identity) {
                    slot.insert(vault.secret(entry)?);
                }
                for (key, value) in entry::env_pairs(&cache[&identity])? {
                    inject(&mut command, key, value)?;
                }
            }
            for (mapping, entry) in self.mappings.into_iter().zip(entries) {
                let identity = (entry.secret_id.as_str(), entry.kind.as_str());
                if let Entry::Vacant(slot) = cache.entry(identity) {
                    slot.insert(vault.secret(entry)?);
                }
                let value = entry::field(&cache[&identity], mapping.field)?;
                inject(&mut command, &mapping.variable, value)?;
            }
        }
        Ok(command)
    }
}

#[cfg(unix)]
pub fn execute(mut command: Command) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt;

    // Replacing the process preserves the child's actual signal termination.
    Err(command.exec()).context("could not execute child command")
}

#[cfg(not(unix))]
pub fn execute(mut command: Command) -> anyhow::Result<()> {
    let status = command
        .status()
        .context("could not execute child command")?;
    std::process::exit(status.code().unwrap_or(1))
}
