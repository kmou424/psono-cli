use std::{collections::HashMap, ffi::OsString, process::Command, str::FromStr};

use anyhow::{Context, ensure};
use clap::Args;

use crate::{
    client::Client,
    datastore,
    entry::{self, Field},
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

impl Run {
    pub fn needs_vault(&self) -> bool {
        !self.env_secret.is_empty() || !self.mappings.is_empty()
    }

    pub fn execute(self, client: Option<&Client>) -> anyhow::Result<()> {
        let mut command = Command::new(&self.command[0]);
        command.args(&self.command[1..]);
        if let Some(client) = client {
            let entries = client.entries()?;
            let mut cache = HashMap::new();
            for target in self.env_secret {
                let entry = datastore::resolve(&entries, &target)?;
                ensure!(
                    entry.kind == "environment_variables",
                    "--env-secret requires an environment_variables entry"
                );
                if !cache.contains_key(&entry.secret_id) {
                    cache.insert(&entry.secret_id, client.secret(entry)?);
                }
                for (key, value) in entry::env_pairs(&cache[&entry.secret_id])? {
                    inject(&mut command, key, value)?;
                }
            }
            for mapping in self.mappings {
                let entry = datastore::resolve(&entries, &mapping.target)?;
                if !cache.contains_key(&entry.secret_id) {
                    cache.insert(&entry.secret_id, client.secret(entry)?);
                }
                let value = entry::field(&cache[&entry.secret_id], mapping.field)?;
                inject(&mut command, &mapping.variable, value)?;
            }
        }
        execute(command)
    }
}

#[cfg(unix)]
fn execute(mut command: Command) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt;

    // Replacing the process preserves the child's actual signal termination.
    Err(command.exec()).context("could not execute child command")
}

#[cfg(not(unix))]
fn execute(mut command: Command) -> anyhow::Result<()> {
    let status = command
        .status()
        .context("could not execute child command")?;
    std::process::exit(status.code().unwrap_or(1))
}
