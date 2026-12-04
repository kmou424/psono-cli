use std::{
    env,
    io::{self, Read, Write},
    path::PathBuf,
};

use anyhow::{Context, ensure};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::{
    api_key, auth, automation,
    client::{Client, http_client},
    config, datastore,
    entry::{self, Field, Kind, Patch},
    error::Error,
    generate,
    profiles::{self, ProfileConfig, Profiles},
    session::{Session, Store},
    share,
    totp::Totp,
    transfer,
    vault::Vault,
};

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
    #[arg(long, global = true, env = "PSONO_PROFILE")]
    profile: Option<String>,
    #[command(subcommand)]
    command: Command,
}

pub fn secret(value: &str) -> Result<Zeroizing<String>, std::convert::Infallible> {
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
        #[arg(short, long, default_value = "password")]
        field: Field,
    },
    /// Display folders, share roots, and item counts.
    Tree {
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        depth: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Generate random passwords without connecting to the server.
    Generate(generate::Options),
    /// Generate a shell completion script without connecting to the server.
    Completions { shell: Shell },
    /// Launch a command with selected vault secrets in its environment.
    Run(automation::Run),
    /// Export decrypted entries as plaintext JSON.
    Export {
        #[arg(long, value_enum)]
        format: transfer::ExportFormat,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Import entries from a plaintext JSON file.
    Import(transfer::Import),
    /// Create an entry.
    Create {
        #[arg(value_enum)]
        kind: Kind,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "/")]
        folder: String,
        #[command(flatten)]
        patch: Patch,
        #[arg(long)]
        json: bool,
    },
    /// Change fields on an existing entry.
    Edit {
        target: String,
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        patch: Patch,
        #[arg(long)]
        json: bool,
    },
    /// Move an entry into a folder.
    Move {
        target: String,
        #[arg(long)]
        to: String,
    },
    /// Trash an entry or permanently remove its link.
    Delete {
        target: String,
        #[arg(long)]
        permanent: bool,
    },
    /// Restore a trashed entry.
    Restore { target: String },
    /// Manage vault folders.
    #[command(subcommand)]
    Folder(FolderCommand),
    /// Manage shares and invitations.
    #[command(subcommand)]
    Share(share::Command),
    /// Manage API keys and secret bindings.
    #[command(subcommand)]
    ApiKey(api_key::Command),
    /// Print the password prefixed with "Bearer ".
    Bearer { target: String },
    /// Generate a time-based one-time password for an entry.
    Totp { target: String },
    /// Inspect or edit local profiles.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Inspect a server without credentials.
    #[command(subcommand)]
    Server(ServerCommand),
    /// Sign in with a Psono account and save an encrypted local session.
    Login {
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, value_parser = secret)]
        totp: Option<Zeroizing<String>>,
        #[arg(long, value_parser = secret)]
        yubikey_otp: Option<Zeroizing<String>>,
    },
    /// Revoke the saved session and clear it from disk.
    Logout,
    /// Show authentication status for the active profile.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Show the identity and authentication mode for the active profile.
    Whoami {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Shell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Subcommand)]
enum FolderCommand {
    Create {
        path: String,
    },
    Rename {
        path: String,
        new_name: String,
    },
    Move {
        path: String,
        #[arg(long)]
        to: String,
    },
    Delete {
        path: String,
        #[arg(long)]
        recursive: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    Show {
        #[arg(long)]
        json: bool,
    },
    Set {
        key: String,
        value: String,
    },
    #[command(subcommand)]
    Profile(ProfileCommand),
}

#[derive(Subcommand)]
enum ProfileCommand {
    List {
        #[arg(long)]
        json: bool,
    },
    Use {
        name: String,
    },
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
enum ServerCommand {
    Info {
        #[arg(long)]
        json: bool,
    },
    Healthcheck {
        #[arg(long)]
        json: bool,
    },
}

impl Cli {
    pub fn run(self, mut out: impl Write) -> anyhow::Result<()> {
        let auth = AuthInputs {
            inputs: config::Inputs {
                server_url: self.server_url,
                api_key_id: self.api_key_id,
                api_key_private_key: self.api_key_private_key,
                api_key_secret_key: self.api_key_secret_key,
            },
            credentials_stdin: self.credentials_stdin,
            no_proxy: self.no_proxy,
            profile: self.profile.as_deref(),
        };
        let stateless = auth.inputs.has_api_key(auth.credentials_stdin);
        match self.command {
            Command::Generate(options) => {
                for _ in 0..options.count {
                    writeln!(out, "{}", *options.password()?)?;
                }
            }
            Command::Completions { shell } => {
                let shell = match shell {
                    Shell::Bash => clap_complete::Shell::Bash,
                    Shell::Zsh => clap_complete::Shell::Zsh,
                    Shell::Fish => clap_complete::Shell::Fish,
                };
                let mut script = Vec::new();
                clap_complete::generate(shell, &mut Self::command(), "psono-cli", &mut script);
                out.write_all(&script)?;
            }
            Command::Run(command) if !command.needs_vault() => {
                command.execute(None)?;
            }
            Command::Config(command) => command.run(auth.profile, &mut out)?,
            Command::Server(command) => command.run(&auth, stateless, &mut out)?,
            Command::Login {
                username,
                password_stdin,
                totp,
                yubikey_otp,
            } => {
                ensure!(
                    !stateless,
                    "login uses a Psono account; remove stateless API key inputs before logging in"
                );
                let local = auth.local()?;
                let username = username
                    .as_deref()
                    .or(local
                        .profile()
                        .and_then(|profile| profile.username.as_deref()))
                    .context("missing username; use --username or config set username")?;
                let base = profiles::resolve_server_url(
                    auth.inputs.server_url.as_deref(),
                    local.profile(),
                )?;
                let password = if password_stdin {
                    let mut password = Zeroizing::new(String::new());
                    io::stdin().read_to_string(&mut password).map_err(|_| {
                        anyhow::anyhow!("could not read master password from stdin")
                    })?;
                    if password.ends_with('\n') {
                        password.pop();
                        if password.ends_with('\r') {
                            password.pop();
                        }
                    }
                    password
                } else {
                    auth::prompt_secret("Master password")?
                };
                ensure!(!password.is_empty(), "master password is required");
                let http = http_client(profiles::no_proxy(auth.no_proxy, local.profile()))?;
                let session = auth::login(&http, base, username, &password, totp, yubikey_otp)?;
                drop(password);
                local.store()?.save(&session)?;
                write_status(&mut out, &Status::session(&local.name, &session), false)?;
                out.flush()?;
                eprintln!(
                    "Session files are protected by local file permissions, not an OS keyring."
                );
            }
            Command::Logout => {
                ensure!(
                    !stateless,
                    "logout revokes saved user sessions; remove stateless API key inputs first"
                );
                let local = auth.local()?;
                local.store()?.logout(|session| {
                    let http = http_client(profiles::no_proxy(auth.no_proxy, local.profile()))?;
                    Ok(auth::logout(&http, &session.base()?, &session.token)?)
                })?;
                writeln!(out, "Logged out of profile {}.", local.name)?;
            }
            Command::Status { json } | Command::Whoami { json } => {
                if stateless {
                    let profile = auth.profile.unwrap_or("default").to_owned();
                    profiles::validate_name(&profile)?;
                    let config = auth.api_key()?;
                    write_status(
                        &mut out,
                        &Status {
                            profile: &profile,
                            auth_mode: "api_key",
                            server_url: Some(config.server_url.as_str()),
                            username: None,
                            expires_at: None,
                            active: true,
                        },
                        json,
                    )?;
                } else {
                    let local = auth.local()?;
                    let session = local.store()?.load()?;
                    let status = match &session {
                        Some(session) => Status::session(&local.name, session),
                        None => Status {
                            profile: &local.name,
                            auth_mode: "none",
                            server_url: local.profile().map(|profile| profile.server_url.as_str()),
                            username: local
                                .profile()
                                .and_then(|profile| profile.username.as_deref()),
                            expires_at: None,
                            active: false,
                        },
                    };
                    write_status(&mut out, &status, json)?;
                }
            }
            command => {
                if let Command::Create { patch, .. } | Command::Edit { patch, .. } = &command {
                    ensure!(
                        !auth.credentials_stdin
                            || patch.from_json.as_deref() != Some(std::path::Path::new("-")),
                        "--credentials-stdin and --from-json - cannot share stdin"
                    );
                }
                let client = if stateless {
                    Client::login(auth.api_key()?)?
                } else {
                    auth.session_client()?
                };
                command.run_vault(&client, &mut out)?;
            }
        }
        out.flush()?;
        Ok(())
    }
}

struct AuthInputs<'a> {
    inputs: config::Inputs,
    credentials_stdin: bool,
    no_proxy: bool,
    profile: Option<&'a str>,
}

struct Local {
    dir: PathBuf,
    profiles: Profiles,
    name: String,
}

impl Local {
    fn profile(&self) -> Option<&ProfileConfig> {
        self.profiles.profiles.get(&self.name)
    }

    fn store(&self) -> anyhow::Result<Store> {
        Store::new(&self.dir, &self.name)
    }
}

impl AuthInputs<'_> {
    fn api_key(self) -> anyhow::Result<config::Config> {
        config::Config::load(
            self.inputs,
            self.credentials_stdin.then(|| io::stdin().lock()),
            self.no_proxy,
        )
    }

    fn local(&self) -> anyhow::Result<Local> {
        let dir = profiles::config_dir()?;
        let profiles = Profiles::load(&dir)?;
        let name = profiles.active(self.profile)?.to_owned();
        Ok(Local {
            dir,
            profiles,
            name,
        })
    }

    fn session_client(&self) -> anyhow::Result<Client> {
        let local = self.local()?;
        let session = local
            .store()?
            .load()
            .context("could not load user session")?
            .context(
                "no saved session for the active profile; run login or supply API key credentials",
            )?;
        ensure!(
            session.valid(),
            "saved session has expired; run login again"
        );
        let env_url = env::var("PSONO_SERVER_URL").ok();
        if let Some(raw) = self.inputs.server_url.as_deref().or(env_url.as_deref()) {
            ensure!(
                config::server_url(raw)? == session.base()?,
                "server URL does not match the saved session; run login for this server"
            );
        }
        session.client(profiles::no_proxy(self.no_proxy, local.profile()))
    }
}

impl ConfigCommand {
    fn run(self, selected: Option<&str>, mut out: impl Write) -> anyhow::Result<()> {
        let dir = profiles::config_dir()?;
        let mut profiles = Profiles::load(&dir)?;
        match self {
            Self::Show { json: true } => write_json(out, &profiles),
            Self::Show { json: false } => {
                write!(out, "{}", toml::to_string_pretty(&profiles)?)?;
                Ok(())
            }
            Self::Set { key, value } => {
                let name = profiles.active(selected)?.to_owned();
                profiles.set(&name, &key, &value)?;
                profiles.save(&dir)
            }
            Self::Profile(ProfileCommand::List { json }) => {
                let active = profiles.active(selected)?;
                let summaries: Vec<_> = profiles
                    .profiles
                    .iter()
                    .map(|(name, profile)| ProfileSummary {
                        name,
                        active: name == active,
                        profile,
                    })
                    .collect();
                if json {
                    write_json(out, &summaries)?;
                } else {
                    for summary in summaries {
                        writeln!(
                            out,
                            "{}{}\t{}",
                            if summary.active { "* " } else { "  " },
                            summary.name,
                            summary.profile.server_url.escape_debug()
                        )?;
                    }
                }
                Ok(())
            }
            Self::Profile(ProfileCommand::Use { name }) => {
                profiles.use_profile(&name)?;
                profiles.save(&dir)
            }
            Self::Profile(ProfileCommand::Remove { name }) => {
                profiles.remove(&name)?;
                ensure!(
                    !Store::new(&dir, &name)?.exists()?,
                    "profile has a saved session; run logout before removing it"
                );
                profiles.save(&dir)
            }
        }
    }
}

#[derive(Serialize)]
struct ProfileSummary<'a> {
    name: &'a str,
    active: bool,
    #[serde(flatten)]
    profile: &'a ProfileConfig,
}

impl ServerCommand {
    fn run(
        self,
        auth: &AuthInputs<'_>,
        stateless: bool,
        mut out: impl Write,
    ) -> anyhow::Result<()> {
        let explicit_url = auth
            .inputs
            .server_url
            .clone()
            .or_else(|| env::var("PSONO_SERVER_URL").ok());
        let local = if explicit_url.is_none() && !stateless {
            Some(auth.local()?)
        } else {
            None
        };
        let profile = local.as_ref().and_then(Local::profile);
        let base = profiles::resolve_server_url(explicit_url.as_deref(), profile)?;
        let http = http_client(profiles::no_proxy(auth.no_proxy, profile))?;
        let (body, json, status) = match self {
            Self::Info { json } => (auth::info(&http, &base)?, json, None),
            Self::Healthcheck { json } => {
                let (status, body) = auth::healthcheck(&http, &base)?;
                (body, json, Some(status))
            }
        };
        if let (false, Some(fields)) = (json, body.as_object()) {
            for (key, value) in fields {
                writeln!(out, "{}: {value}", key.escape_debug())?;
            }
        } else {
            write_json(&mut out, &body)?;
        }
        out.flush()?;
        if let Some(status) = status.filter(|status| !status.is_success()) {
            return Err(Error::Http("server healthcheck", status).into());
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Status<'a> {
    profile: &'a str,
    auth_mode: &'static str,
    server_url: Option<&'a str>,
    username: Option<&'a str>,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
    active: bool,
}

impl<'a> Status<'a> {
    fn session(profile: &'a str, session: &'a Session) -> Self {
        Self {
            profile,
            auth_mode: "user_session",
            server_url: Some(&session.server_url),
            username: Some(&session.username),
            expires_at: Some(session.expires_at),
            active: session.valid(),
        }
    }
}

fn write_status(mut out: impl Write, status: &Status<'_>, json: bool) -> anyhow::Result<()> {
    if json {
        return write_json(out, status);
    }
    let expires = status
        .expires_at
        .map(|date| date.format(&time::format_description::well_known::Rfc3339))
        .transpose()?;
    writeln!(
        out,
        "Profile: {}\nAuth mode: {}\nServer URL: {}\nUsername: {}\nExpires at: {}\nActive: {}",
        status.profile,
        status.auth_mode,
        status.server_url.unwrap_or("-").escape_debug(),
        status.username.unwrap_or("-").escape_debug(),
        expires.as_deref().unwrap_or("-"),
        status.active
    )?;
    Ok(())
}

impl Command {
    fn run_vault(self, client: &Client, mut out: impl Write) -> anyhow::Result<()> {
        match self {
            Command::List { folder, json } => {
                let prefix = folder
                    .as_deref()
                    .unwrap_or_default()
                    .trim_start_matches('/');
                let mut entries: Vec<_> = client
                    .entries()?
                    .into_iter()
                    .filter(|entry| entry.in_folder(prefix))
                    .collect();
                for entry in &mut entries {
                    if entry.kind == "passkey" {
                        entry.metadata = client.secret(entry)?;
                    }
                }
                write_entries(&mut out, entries.iter(), json)?;
            }
            Command::Search { query, json } => {
                let entries = client.entries()?;
                let query = query.to_lowercase();
                write_entries(
                    &mut out,
                    entries.iter().filter(|entry| entry.matches_query(&query)),
                    json,
                )?;
            }
            Command::Get { target, field } => {
                let entries = client.entries()?;
                let data = client.secret(datastore::resolve(&entries, &target)?)?;
                if matches!(field, Field::Json) {
                    write_json(&mut out, &data)?;
                } else {
                    writeln!(out, "{}", entry::field(&data, field)?)?;
                }
            }
            Command::Bearer { target } => {
                let entries = client.entries()?;
                let data = client.secret(datastore::resolve(&entries, &target)?)?;
                writeln!(out, "Bearer {}", entry::field(&data, Field::Password)?)?;
            }
            Command::Totp { target } => {
                let entries = client.entries()?;
                let data = client.secret(datastore::resolve(&entries, &target)?)?;
                writeln!(
                    out,
                    "{}",
                    Totp::parse(entry::field(&data, Field::Totp)?)?.now()?
                )?;
            }
            Command::Run(command) => command.execute(Some(client))?,
            Command::Export {
                format: transfer::ExportFormat::PsonoJson,
                folder,
                output,
            } => transfer::export(client, folder.as_deref(), output.as_deref(), &mut out)?,
            Command::Import(command) => command.run(client, &mut out)?,
            Command::Tree {
                folder,
                depth,
                json,
            } => {
                let roots = Vault::load(client)?.view(folder.as_deref(), depth);
                if json {
                    write_json(&mut out, &roots)?;
                } else {
                    for root in roots {
                        root.render(&mut out)?;
                    }
                }
            }
            Command::Create {
                kind,
                name,
                folder,
                patch,
                json,
            } => {
                let change = Vault::load(client)?.create(kind, &name, &folder, patch)?;
                if json {
                    write_json(&mut out, &change)?;
                } else {
                    writeln!(out, "Created {}", change.secret_id.escape_debug())?;
                }
            }
            Command::Edit {
                target,
                name,
                patch,
                json,
            } => {
                let change = Vault::load(client)?.edit(&target, name.as_deref(), patch)?;
                if json {
                    write_json(&mut out, &change)?;
                } else {
                    writeln!(out, "Updated {}", change.secret_id.escape_debug())?;
                }
            }
            Command::Move { target, to } => Vault::load(client)?.move_item(&target, &to)?,
            Command::Delete { target, permanent } => {
                Vault::load(client)?.delete(&target, permanent)?
            }
            Command::Restore { target } => Vault::load(client)?.restore(&target)?,
            Command::Folder(command) => {
                let mut vault = Vault::load(client)?;
                match command {
                    FolderCommand::Create { path } => vault.create_folder(&path)?,
                    FolderCommand::Rename { path, new_name } => {
                        vault.rename_folder(&path, &new_name)?
                    }
                    FolderCommand::Move { path, to } => vault.move_folder(&path, &to)?,
                    FolderCommand::Delete { path, recursive } => {
                        vault.delete_folder(&path, recursive)?
                    }
                }
            }
            Command::Share(command) => command.run(client, &mut out)?,
            Command::ApiKey(command) => command.run(client, &mut out)?,
            _ => unreachable!(),
        }
        Ok(())
    }
}

pub(crate) fn write_json(mut out: impl Write, value: &impl serde::Serialize) -> anyhow::Result<()> {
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
            write!(
                out,
                "{}\t{}\t/{}\t{}",
                entry.name.escape_debug(),
                entry.secret_id.escape_debug(),
                entry.path.escape_debug(),
                entry.kind.escape_debug()
            )?;
            if !entry.metadata.is_empty() {
                write!(out, "\t{}", serde_json::to_string(&entry.metadata)?)?;
            }
            writeln!(out)?;
        }
    }
    Ok(())
}
