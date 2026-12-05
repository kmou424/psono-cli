use std::{
    env,
    io::{self, Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::{
    api_key, auth, automation, cache,
    client::{Client, http_client},
    config, datastore,
    entry::{self, Field, Kind, Patch},
    error::Error,
    generate,
    profiles::{self, ProfileConfig, Profiles},
    read_vault::ReadVault,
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
    /// Bypass the API-key read cache (also PSONO_NO_CACHE=1 or true).
    #[arg(long, global = true)]
    no_cache: bool,
    /// Cache lifetime in seconds, or with suffix s, m, h, or d. Zero disables caching.
    #[arg(long, global = true, env = "PSONO_CACHE_TTL", value_name = "DURATION", default_value = "24h", allow_hyphen_values = true, value_parser = cache::duration)]
    cache_ttl: Duration,
    /// Read the API-key cache without connecting, even if it is expired.
    #[arg(long, global = true)]
    offline: bool,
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
    /// Refresh the API-key cache and its previously cached secrets.
    Sync {
        /// Fetch every secret, not just previously cached secrets.
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or clear the encrypted API-key cache.
    #[command(subcommand)]
    Cache(CacheCommand),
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
enum CacheCommand {
    /// Show the API key's local cache status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Remove the API key's local cache.
    Clear {
        /// Remove all caches without requiring credentials.
        #[arg(long)]
        all: bool,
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
        let no_cache = self.no_cache || cache::no_cache();
        if self.offline {
            ensure!(
                !no_cache,
                "--offline cannot be combined with --no-cache or PSONO_NO_CACHE"
            );
            ensure!(
                !self.cache_ttl.is_zero(),
                "--offline cannot be combined with a zero cache TTL"
            );
            ensure!(
                self.command.is_cached_read()
                    || matches!(self.command, Command::Cache(CacheCommand::Status { .. })),
                "--offline is only supported for cached vault reads and cache status"
            );
            ensure!(stateless, "--offline requires API key credentials");
        }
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
                automation::execute(command.prepare(None)?)?;
            }
            Command::Sync { full, json } => {
                ensure!(stateless, "sync requires API key credentials");
                let config = auth.api_key()?;
                let started = Instant::now();
                let store = cache::Store::new(&config)?;
                let mut vault = ReadVault::cached(&config, &store, self.cache_ttl, false)?;
                let snapshot = vault.sync(full)?;
                let summary = SyncSummary {
                    entries: snapshot.entry_count(),
                    secrets_cached: snapshot.secrets.len(),
                    full,
                    synced_at: snapshot.synced_at,
                    elapsed_ms: started.elapsed().as_millis(),
                };
                drop(vault);
                summary.write(&mut out, json)?;
            }
            Command::Cache(CacheCommand::Clear { all: true }) => {
                let removed = cache::Store::clear_all()?;
                writeln!(out, "Removed {removed} cache file(s).")?;
            }
            Command::Cache(command) => {
                ensure!(
                    stateless,
                    "cache status and cache clear require API key credentials (or use cache clear --all)"
                );
                let config = auth.api_key()?;
                let store = cache::Store::new(&config)?;
                let key = cache::derive_key(&config)?;
                match command {
                    CacheCommand::Status { json } => {
                        let stored = match store.lock(false)? {
                            Some(file) => file.load(&config, &key, false)?,
                            None => None,
                        };
                        CacheStatus::new(store.path(), self.cache_ttl, stored)
                            .write(&mut out, json)?;
                    }
                    CacheCommand::Clear { all: false } => {
                        let removed = store.clear()?;
                        writeln!(
                            out,
                            "{}",
                            if removed {
                                "Cache cleared."
                            } else {
                                "No cache to clear."
                            }
                        )?;
                    }
                    CacheCommand::Clear { all: true } => unreachable!(),
                }
            }
            Command::Config(command) => command.run(auth.profile, &mut out)?,
            Command::Server(command) => command.run(&auth, &mut out)?,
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
            command if command.is_cached_read() => {
                if stateless {
                    let config = auth.api_key()?;
                    if no_cache || self.cache_ttl.is_zero() {
                        command.run_read(ReadVault::live(Client::login(&config)?), &mut out)?;
                    } else {
                        let store = cache::Store::new(&config)?;
                        let vault =
                            ReadVault::cached(&config, &store, self.cache_ttl, self.offline)?;
                        command.run_read(vault, &mut out)?;
                    }
                } else {
                    command.run_read(ReadVault::live(auth.session_client()?), &mut out)?;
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
                if stateless {
                    let config = auth.api_key()?;
                    let client = Client::login(&config)?;
                    let mutates = command.mutates_vault();
                    let result = command.run_live(&client, &mut out);
                    // A partial write or an output error can still leave the vault changed.
                    if mutates
                        && let Err(error) =
                            cache::Store::new(&config).and_then(|store| store.clear())
                    {
                        if result.is_ok() {
                            return Err(error.context(
                                "vault mutation succeeded, but could not invalidate API key cache",
                            ));
                        }
                        eprintln!("Warning: could not invalidate API key cache: {error}");
                    }
                    result?;
                } else {
                    command.run_live(&auth.session_client()?, &mut out)?;
                }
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
    fn run(self, auth: &AuthInputs<'_>, mut out: impl Write) -> anyhow::Result<()> {
        let explicit_url = auth
            .inputs
            .server_url
            .clone()
            .or_else(|| env::var("PSONO_SERVER_URL").ok());
        let local = if explicit_url.is_none() {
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
        if let Some(status) = status.filter(|&status| status != reqwest::StatusCode::OK) {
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

#[derive(Serialize)]
struct SyncSummary {
    entries: usize,
    secrets_cached: usize,
    full: bool,
    #[serde(with = "time::serde::rfc3339")]
    synced_at: OffsetDateTime,
    elapsed_ms: u128,
}

impl SyncSummary {
    fn write(&self, mut out: impl Write, json: bool) -> anyhow::Result<()> {
        if json {
            return write_json(out, self);
        }
        writeln!(
            out,
            "Entries: {}\nSecrets cached: {}\nFull: {}\nSynced at: {}\nElapsed: {} ms",
            self.entries,
            self.secrets_cached,
            self.full,
            self.synced_at
                .format(&time::format_description::well_known::Rfc3339)?,
            self.elapsed_ms
        )?;
        Ok(())
    }
}

#[derive(Serialize)]
struct CacheStatus<'a> {
    exists: bool,
    path: &'a std::path::Path,
    size_bytes: u64,
    #[serde(with = "time::serde::rfc3339::option")]
    synced_at: Option<OffsetDateTime>,
    entries: usize,
    secrets_cached: usize,
    ttl_seconds: u64,
    fresh: bool,
}

impl<'a> CacheStatus<'a> {
    fn new(
        path: &'a std::path::Path,
        ttl: Duration,
        stored: Option<(cache::Snapshot, u64)>,
    ) -> Self {
        let snapshot = stored.as_ref().map(|(snapshot, _)| snapshot);
        let synced_at = snapshot.map(|snapshot| snapshot.synced_at);
        Self {
            exists: stored.is_some(),
            path,
            size_bytes: stored.as_ref().map_or(0, |(_, size)| *size),
            synced_at,
            entries: snapshot.map_or(0, cache::Snapshot::entry_count),
            secrets_cached: snapshot.map_or(0, |snapshot| snapshot.secrets.len()),
            ttl_seconds: ttl.as_secs(),
            fresh: synced_at.is_some_and(|at| cache::fresh(at, OffsetDateTime::now_utc(), ttl)),
        }
    }

    fn write(&self, mut out: impl Write, json: bool) -> anyhow::Result<()> {
        if json {
            return write_json(out, self);
        }
        let synced_at = self
            .synced_at
            .map(|at| at.format(&time::format_description::well_known::Rfc3339))
            .transpose()?;
        writeln!(
            out,
            "Exists: {}\nPath: {}\nSize: {} bytes\nSynced at: {}\nEntries: {}\nSecrets cached: {}\nTTL: {} seconds\nFresh: {}",
            self.exists,
            self.path.to_string_lossy().escape_debug(),
            self.size_bytes,
            synced_at.as_deref().unwrap_or("-"),
            self.entries,
            self.secrets_cached,
            self.ttl_seconds,
            self.fresh
        )?;
        Ok(())
    }
}

impl Command {
    fn is_cached_read(&self) -> bool {
        matches!(
            self,
            Self::List { .. }
                | Self::Search { .. }
                | Self::Tree { .. }
                | Self::Get { .. }
                | Self::Bearer { .. }
                | Self::Totp { .. }
                | Self::Run(_)
        )
    }

    fn mutates_vault(&self) -> bool {
        match self {
            Self::Create { .. }
            | Self::Edit { .. }
            | Self::Move { .. }
            | Self::Delete { .. }
            | Self::Restore { .. }
            | Self::Folder(_) => true,
            Self::Import(command) => command.mutates_vault(),
            Self::Share(command) => !matches!(command, share::Command::List { .. }),
            Self::ApiKey(command) => !matches!(
                command,
                api_key::Command::List { .. }
                    | api_key::Command::Secret(api_key::SecretCommand::List { .. })
            ),
            _ => false,
        }
    }

    fn run_read(self, mut vault: ReadVault<'_>, mut out: impl Write) -> anyhow::Result<()> {
        match self {
            Command::List { folder, json } => {
                let prefix = folder
                    .as_deref()
                    .unwrap_or_default()
                    .trim_start_matches('/');
                let mut entries: Vec<_> = vault
                    .take_entries()?
                    .into_iter()
                    .filter(|entry| entry.in_folder(prefix))
                    .collect();
                for entry in &mut entries {
                    if entry.kind == "passkey" {
                        entry.metadata = vault.secret(entry)?;
                    }
                }
                drop(vault);
                write_entries(&mut out, entries.iter(), json)?;
            }
            Command::Search { query, json } => {
                let query = query.to_lowercase();
                let entries: Vec<_> = vault
                    .take_entries()?
                    .into_iter()
                    .filter(|entry| entry.matches_query(&query))
                    .collect();
                drop(vault);
                write_entries(&mut out, entries.iter(), json)?;
            }
            Command::Get { target, field } => {
                let entry = vault.resolve(&target)?;
                let data = vault.secret(&entry)?;
                drop(vault);
                if matches!(field, Field::Json) {
                    write_json(&mut out, &data)?;
                } else {
                    writeln!(out, "{}", entry::field(&data, field)?)?;
                }
            }
            Command::Bearer { target } => {
                let entry = vault.resolve(&target)?;
                let data = vault.secret(&entry)?;
                drop(vault);
                writeln!(out, "Bearer {}", entry::field(&data, Field::Password)?)?;
            }
            Command::Totp { target } => {
                let entry = vault.resolve(&target)?;
                let data = vault.secret(&entry)?;
                drop(vault);
                writeln!(
                    out,
                    "{}",
                    Totp::parse(entry::field(&data, Field::Totp)?)?.now()?
                )?;
            }
            Command::Run(command) => {
                let child = command.prepare(Some(&mut vault))?;
                drop(vault);
                automation::execute(child)?;
            }
            Command::Tree {
                folder,
                depth,
                json,
            } => {
                let roots = vault.tree(folder.as_deref(), depth)?;
                drop(vault);
                if json {
                    write_json(&mut out, &roots)?;
                } else {
                    for root in roots {
                        root.render(&mut out)?;
                    }
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn run_live(self, client: &Client, mut out: impl Write) -> anyhow::Result<()> {
        match self {
            Command::Export {
                format: transfer::ExportFormat::PsonoJson,
                folder,
                output,
            } => transfer::export(client, folder.as_deref(), output.as_deref(), &mut out)?,
            Command::Import(command) => command.run(client, &mut out)?,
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
