use std::io::{self, Write};

use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use crate::{client::Client, config, datastore, totp::Totp};

#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    #[arg(long, global = true)]
    server_url: Option<String>,
    #[arg(long, global = true)]
    api_key_id: Option<String>,
    #[arg(long, global = true, value_parser = secret)]
    api_key_private_key: Option<Zeroizing<String>>,
    #[arg(long, global = true, value_parser = secret)]
    api_key_secret_key: Option<Zeroizing<String>>,
    #[arg(long, global = true, help = "Read credential JSON from stdin")]
    credentials_stdin: bool,
    #[arg(long, global = true, help = "Disable HTTP proxies")]
    no_proxy: bool,
    #[command(subcommand)]
    command: Command,
}

fn secret(value: &str) -> Result<Zeroizing<String>, std::convert::Infallible> {
    Ok(Zeroizing::new(value.to_owned()))
}

#[derive(Subcommand)]
enum Command {
    /// List entries in the default password datastore.
    List {
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Search names, URL filters, and folder paths.
    Search {
        query: String,
        #[arg(long)]
        json: bool,
    },
    /// Print a field from the entry matching a name or secret ID.
    Get {
        target: String,
        #[arg(short, long, value_enum, default_value = "password")]
        field: Field,
    },
    /// Print the password prefixed with "Bearer ".
    Bearer { target: String },
    /// Generate a time-based one-time password for an entry.
    Totp { target: String },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Field {
    Password,
    Username,
    Url,
    Notes,
    Totp,
    Json,
}

impl Cli {
    pub fn run(self, mut out: impl Write) -> anyhow::Result<()> {
        let config = config::Config::load(
            config::Inputs {
                server_url: self.server_url,
                api_key_id: self.api_key_id,
                api_key_private_key: self.api_key_private_key,
                api_key_secret_key: self.api_key_secret_key,
            },
            self.credentials_stdin.then(|| io::stdin().lock()),
            self.no_proxy,
        )?;
        let client = Client::login(config)?;
        let entries = client.entries()?;
        match self.command {
            Command::List { folder, json } => {
                let prefix = folder
                    .as_deref()
                    .unwrap_or_default()
                    .trim_start_matches('/');
                write_entries(
                    &mut out,
                    entries.iter().filter(|entry| entry.in_folder(prefix)),
                    json,
                )?;
            }
            Command::Search { query, json } => {
                let query = query.to_lowercase();
                write_entries(
                    &mut out,
                    entries.iter().filter(|entry| entry.matches_query(&query)),
                    json,
                )?;
            }
            Command::Get { target, field } => {
                let data = client.secret(datastore::resolve(&entries, &target)?)?;
                if matches!(field, Field::Json) {
                    write_json(&mut out, &data)?;
                } else {
                    writeln!(out, "{}", datastore::field(&data, field)?)?;
                }
            }
            Command::Bearer { target } => {
                let data = client.secret(datastore::resolve(&entries, &target)?)?;
                writeln!(out, "Bearer {}", datastore::field(&data, Field::Password)?)?;
            }
            Command::Totp { target } => {
                let data = client.secret(datastore::resolve(&entries, &target)?)?;
                writeln!(
                    out,
                    "{}",
                    Totp::parse(datastore::field(&data, Field::Totp)?)?.now()?
                )?;
            }
        }
        out.flush()?;
        Ok(())
    }
}

fn write_json(mut out: impl Write, value: &impl serde::Serialize) -> anyhow::Result<()> {
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

fn write_entries<'a>(
    mut out: impl Write,
    entries: impl Iterator<Item = &'a datastore::Entry>,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        write_json(out, &entries.collect::<Vec<_>>())?;
    } else {
        for entry in entries {
            writeln!(
                out,
                "{}\t{}\t/{}\t{}",
                entry.name.escape_debug(),
                entry.secret_id.escape_debug(),
                entry.path.escape_debug(),
                entry.kind.escape_debug()
            )?;
        }
    }
    Ok(())
}
