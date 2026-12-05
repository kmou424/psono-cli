use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, ensure};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    cli::write_json,
    client::Client,
    crypto,
    entry::{self, Data, Field, Kind},
    vault::{Vault, valid_segment},
};

#[derive(Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    PsonoJson,
}

#[derive(Clone, Copy, ValueEnum)]
enum ImportFormat {
    BitwardenJson,
    PsonoJson,
}

#[derive(Args)]
pub struct Import {
    #[arg(long, value_enum)]
    format: ImportFormat,
    file: PathBuf,
    #[arg(long, default_value = "/")]
    folder: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    skip_duplicates: bool,
}

impl Import {
    pub fn mutates_vault(&self) -> bool {
        !self.dry_run
    }
}

#[derive(Default, Deserialize, Serialize)]
struct Backup {
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize, Serialize)]
struct Folder {
    name: String,
    #[serde(flatten)]
    contents: Backup,
}

#[derive(Deserialize, Serialize)]
struct Item {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(flatten)]
    data: Data,
}

impl Backup {
    fn folder_mut(&mut self, path: &str) -> &mut Self {
        let mut current = self;
        for name in path.split('/').filter(|name| !name.is_empty()) {
            let index = match current
                .folders
                .iter()
                .position(|folder| folder.name == name)
            {
                Some(index) => index,
                None => {
                    current.folders.push(Folder {
                        name: name.to_owned(),
                        contents: Self::default(),
                    });
                    current.folders.len() - 1
                }
            };
            current = &mut current.folders[index].contents;
        }
        current
    }

    fn into_import(self, prefix: &str, source: &mut Source) -> anyhow::Result<()> {
        for item in self.items {
            match Kind::parse(&item.kind) {
                Ok(Kind::Passkey) => source.skip("passkey"),
                Ok(kind) => source.items.push(Pending {
                    folder: prefix.to_owned(),
                    name: item.name,
                    kind,
                    data: item.data,
                }),
                Err(_) => source.skip("unknown"),
            }
        }
        for folder in self.folders {
            ensure!(valid_segment(&folder.name), "invalid Psono folder name");
            let folder_path = join(prefix, &folder.name);
            source.folders.insert(folder_path.clone());
            folder.contents.into_import(&folder_path, source)?;
        }
        Ok(())
    }
}

pub fn export(
    client: &Client,
    prefix: Option<&str>,
    output: Option<&Path>,
    out: impl Write,
) -> anyhow::Result<()> {
    let prefix = prefix.unwrap_or_default().trim_start_matches('/');
    let (folders, entries) = client.export_snapshot()?;
    let mut backup = Backup::default();
    for folder in folders.iter().filter(|folder| folder.starts_with(prefix)) {
        backup.folder_mut(folder);
    }
    let mut count = 0;
    for entry in entries.iter().filter(|entry| entry.in_folder(prefix)) {
        let mut data = client.secret(entry)?;
        // Metadata belongs to the backup item, not its decrypted fields.
        data.remove("name");
        data.remove("type");
        if !entry.urlfilter.is_empty() {
            data.entry("website_password_urlfilter")
                .or_insert_with(|| json!(entry.urlfilter));
        }
        backup.folder_mut(&entry.path).items.push(Item {
            name: entry.name.clone(),
            kind: entry.kind.clone(),
            data,
        });
        count += 1;
    }
    if let Some(path) = output {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file =
            tempfile::NamedTempFile::new_in(parent).context("could not open export file")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .context("could not restrict export file permissions")?;
        }
        write_json(&mut file, &backup).context("could not write export file")?;
        file.as_file()
            .sync_all()
            .context("could not sync export file")?;
        file.persist_noclobber(path)
            .map_err(|error| error.error)
            .context("could not create export file")?;
        eprintln!("Exported {count} entries to a plaintext file.");
        Ok(())
    } else {
        write_json(out, &backup)
    }
}

#[derive(Default)]
struct Source {
    folders: BTreeSet<String>,
    items: Vec<Pending>,
    skipped_unsupported_types: BTreeMap<&'static str, usize>,
    skipped_unsupported_fields: BTreeMap<&'static str, usize>,
}

impl Source {
    fn skip(&mut self, kind: &'static str) {
        *self.skipped_unsupported_types.entry(kind).or_default() += 1;
    }

    fn skip_fields(&mut self, field: &'static str, count: usize) {
        if count != 0 {
            *self.skipped_unsupported_fields.entry(field).or_default() += count;
        }
    }
}

struct Pending {
    folder: String,
    name: String,
    kind: Kind,
    data: Data,
}

#[derive(Deserialize)]
struct Bitwarden {
    #[serde(default)]
    encrypted: bool,
    folders: Vec<BitwardenFolder>,
    items: Vec<BitwardenItem>,
}

#[derive(Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(rename = "type")]
    kind: u32,
    name: String,
    folder_id: Option<String>,
    notes: Option<String>,
    login: Option<BitwardenLogin>,
    fields: Option<Vec<serde_json::Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Option<Vec<BitwardenUri>>,
    fido2_credentials: Option<Vec<serde_json::Value>>,
}

#[derive(Deserialize)]
struct BitwardenUri {
    uri: Option<String>,
}

impl Bitwarden {
    fn into_import(self, prefix: &str, source: &mut Source) -> anyhow::Result<()> {
        ensure!(!self.encrypted, "Bitwarden export must be unencrypted");
        let mut folders = BTreeMap::new();
        for folder in self.folders {
            let name = join(prefix, &folder.name);
            ensure!(
                !folder.name.is_empty() && folders.insert(folder.id, name.clone()).is_none(),
                "invalid Bitwarden folder"
            );
            source.folders.insert(name);
        }
        for item in self.items {
            let mut data = Data::new();
            let mut notes = item.notes;
            let kind = match item.kind {
                1 => {
                    let login = item.login.context("Bitwarden login data is missing")?;
                    let passkeys = login.fido2_credentials.as_ref().map_or(0, Vec::len);
                    if passkeys != 0
                        && login.password.as_deref().is_none_or(str::is_empty)
                        && login.totp.as_deref().is_none_or(str::is_empty)
                    {
                        source.skip("passkey");
                        continue;
                    }
                    source.skip_fields("passkeys", passkeys);
                    let mut urls = login.uris.into_iter().flatten().filter_map(|uri| uri.uri);
                    for (key, value) in [
                        ("website_password_username", login.username),
                        ("website_password_password", login.password),
                        ("website_password_totp_code", login.totp),
                        ("website_password_url", urls.next()),
                    ] {
                        if let Some(value) = value {
                            data.insert(key.to_owned(), json!(value));
                        }
                    }
                    if let Some(first) = urls.next() {
                        let notes = notes.get_or_insert_default();
                        if !notes.is_empty() {
                            notes.push_str("\n\n");
                        }
                        notes.push_str("Additional URIs:\n");
                        notes.push_str(&first);
                        for uri in urls {
                            notes.push('\n');
                            notes.push_str(&uri);
                        }
                    }
                    Kind::WebsitePassword
                }
                2 => Kind::Note,
                kind => {
                    source.skip(match kind {
                        3 => "card",
                        4 => "identity",
                        5 => "ssh_key",
                        _ => "unknown",
                    });
                    continue;
                }
            };
            source.skip_fields("custom_fields", item.fields.as_ref().map_or(0, Vec::len));
            if let Some(notes) = notes {
                data.insert(format!("{}_notes", kind.name()), json!(notes));
            }
            let folder = match item.folder_id {
                Some(id) => folders.get(&id).context("unknown Bitwarden folder ID")?,
                None => prefix,
            };
            source.items.push(Pending {
                folder: folder.to_owned(),
                name: item.name,
                kind,
                data,
            });
        }
        Ok(())
    }
}

fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn normalized(name: &str) -> String {
    name.trim().to_lowercase()
}

fn credential_hash(data: &Data) -> [u8; 32] {
    let mut digest = Sha256::new();
    for field in [Field::Username, Field::Password] {
        let value = entry::field(data, field).unwrap_or_default();
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value);
    }
    digest.finalize().into()
}

#[derive(Serialize)]
struct Summary {
    dry_run: bool,
    folders_to_create: usize,
    items_to_create: usize,
    folders_created: usize,
    items_created: usize,
    skipped_duplicates: usize,
    skipped_unsupported_types: BTreeMap<&'static str, usize>,
    skipped_unsupported_fields: BTreeMap<&'static str, usize>,
}

impl Import {
    pub fn run(self, client: &Client, out: impl Write) -> anyhow::Result<()> {
        let input = Zeroizing::new(fs::read(&self.file).context("could not read import file")?);
        let prefix = self.folder.trim_matches('/');
        let mut source = Source::default();
        match self.format {
            ImportFormat::PsonoJson => {
                let backup: Backup = crypto::json(&input, "Psono JSON export")?;
                backup.into_import(prefix, &mut source)?;
            }
            ImportFormat::BitwardenJson => {
                let backup: Bitwarden = crypto::json(&input, "Bitwarden JSON export")?;
                backup.into_import(prefix, &mut source)?;
            }
        }
        drop(input);
        let mut vault = Vault::load(client)?;
        let mut skipped_duplicates = 0;
        if self.skip_duplicates && !source.items.is_empty() {
            let names: HashSet<_> = source
                .items
                .iter()
                .map(|item| normalized(&item.name))
                .collect();
            let mut seen = HashSet::new();
            vault.visit_matching_secrets(
                |name| names.contains(&normalized(name)),
                |name, data| {
                    seen.insert((normalized(name), credential_hash(data)));
                },
            )?;
            source.items.retain(|item| {
                let fresh = seen.insert((normalized(&item.name), credential_hash(&item.data)));
                skipped_duplicates += usize::from(!fresh);
                fresh
            });
        }
        let mut folders = BTreeSet::new();
        for folder in source
            .folders
            .iter()
            .map(String::as_str)
            .chain(source.items.iter().map(|item| item.folder.as_str()))
        {
            folders.extend(vault.missing_folders(folder)?);
        }
        for item in &source.items {
            ensure!(
                !item.name.trim().is_empty(),
                "import entry title must not be empty"
            );
        }
        let mut summary = Summary {
            dry_run: self.dry_run,
            folders_to_create: folders.len(),
            items_to_create: source.items.len(),
            folders_created: 0,
            items_created: 0,
            skipped_duplicates,
            skipped_unsupported_types: source.skipped_unsupported_types,
            skipped_unsupported_fields: source.skipped_unsupported_fields,
        };
        if !self.dry_run {
            for folder in folders {
                vault.create_folder(&folder).context("import stopped while creating folders; inspect the destination before retrying")?;
                summary.folders_created += 1;
            }
            for item in source.items {
                vault.create_data(item.kind, &item.name, &item.folder, item.data)
                    .context("import stopped while creating entries; inspect the destination before retrying")?;
                summary.items_created += 1;
            }
        }
        write_json(out, &summary)
    }
}
