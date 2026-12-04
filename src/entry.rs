use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, ensure};
use clap::{Args, ValueEnum};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{error::Error, generate};

pub type Data = Map<String, Value>;

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum Kind {
    WebsitePassword,
    ApplicationPassword,
    Note,
    Totp,
    EnvironmentVariables,
    SshKey,
    CreditCard,
    #[value(skip)]
    Passkey,
}

impl Kind {
    pub fn parse(kind: &str) -> anyhow::Result<Self> {
        if kind == "passkey" {
            Ok(Self::Passkey)
        } else {
            Self::from_str(kind, false).map_err(|_| anyhow::anyhow!("unsupported entry type"))
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::WebsitePassword => "website_password",
            Self::ApplicationPassword => "application_password",
            Self::Note => "note",
            Self::Totp => "totp",
            Self::EnvironmentVariables => "environment_variables",
            Self::SshKey => "ssh_key",
            Self::CreditCard => "credit_card",
            Self::Passkey => "passkey",
        }
    }

    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::WebsitePassword => &["url", "username", "password", "totp", "urlfilter"],
            Self::ApplicationPassword => &["username", "password"],
            Self::Note => &[],
            Self::Totp => &["totp"],
            Self::EnvironmentVariables => &["env"],
            Self::SshKey => &["public_key", "private_key"],
            Self::CreditCard => &["number", "name", "cvc", "valid_through", "pin"],
            Self::Passkey => &[],
        }
    }

    fn wire(self, field: &str) -> String {
        let field = match field {
            "totp" if matches!(self, Self::WebsitePassword) => "totp_code",
            "totp" => "code",
            "env" => "variables",
            _ => field,
        };
        format!("{}_{field}", self.name())
    }
}

#[derive(Args, Default)]
pub struct Patch {
    #[arg(long, value_parser = crate::cli::secret)]
    username: Option<Zeroizing<String>>,
    #[arg(long, conflicts_with = "generate", value_parser = crate::cli::secret)]
    password: Option<Zeroizing<String>>,
    #[arg(long)]
    generate: bool,
    #[arg(long, value_parser = crate::cli::secret)]
    url: Option<Zeroizing<String>>,
    #[arg(long, value_parser = crate::cli::secret)]
    urlfilter: Option<Zeroizing<String>>,
    #[arg(long, value_parser = crate::cli::secret)]
    notes: Option<Zeroizing<String>>,
    #[arg(long, value_parser = crate::cli::secret)]
    totp: Option<Zeroizing<String>>,
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = crate::cli::secret)]
    env: Vec<Zeroizing<String>>,
    #[arg(long, value_parser = crate::cli::secret)]
    public_key: Option<Zeroizing<String>>,
    #[arg(long, value_parser = crate::cli::secret)]
    private_key: Option<Zeroizing<String>>,
    #[arg(long, value_name = "PATH|-")]
    pub from_json: Option<PathBuf>,
}

#[derive(Default)]
pub struct Changed {
    pub title: bool,
    pub urlfilter: bool,
}

impl Patch {
    pub fn apply(
        self,
        kind: Kind,
        data: &mut Data,
        title: Option<&str>,
    ) -> anyhow::Result<Changed> {
        ensure!(
            !matches!(kind, Kind::Passkey),
            "passkey entries are read-only"
        );
        let mut changed = Changed::default();
        if let Some(path) = self.from_json {
            let input = Zeroizing::new(if path == Path::new("-") {
                let mut input = Vec::new();
                io::stdin()
                    .read_to_end(&mut input)
                    .context("could not read entry JSON")?;
                input
            } else {
                std::fs::read(path).context("could not read entry JSON")?
            });
            let input: Data = crate::crypto::json(&input, "entry JSON object")?;
            let mut seen = std::collections::HashSet::new();
            for (field, value) in input {
                let aliases = match (kind, field.as_str()) {
                    (Kind::EnvironmentVariables, "environment_variables" | "variables") => "env",
                    (_, "totp_code") => "totp",
                    _ => &field,
                };
                let field = ["title", "notes"]
                    .into_iter()
                    .chain(kind.fields().iter().copied())
                    .find(|key| *key == aliases || kind.wire(key) == field)
                    .context("entry JSON contains a field unsupported by this type")?;
                ensure!(
                    seen.insert(field),
                    "entry JSON specifies a field more than once"
                );
                changed.title |= field == "title";
                changed.urlfilter |= field == "urlfilter";
                set(kind, data, field, value)?;
            }
        }
        let password = if self.generate {
            Some(generate::Options::default().password()?)
        } else {
            self.password
        };
        for (field, value) in [
            ("username", self.username),
            ("password", password),
            ("url", self.url),
            ("urlfilter", self.urlfilter),
            ("notes", self.notes),
            ("totp", self.totp),
            ("public_key", self.public_key),
            ("private_key", self.private_key),
        ] {
            if let Some(value) = value {
                changed.urlfilter |= field == "urlfilter";
                set(kind, data, field, json!(&*value))?;
            }
        }
        if !self.env.is_empty() {
            ensure!(
                matches!(kind, Kind::EnvironmentVariables),
                "--env requires an environment_variables entry"
            );
            let wire = kind.wire("env");
            let mut pairs = data
                .remove(&wire)
                .or_else(|| data.remove("environment_variables"))
                .unwrap_or_else(|| json!([]));
            let pairs = pairs
                .as_array_mut()
                .context("invalid environment variables array")?;
            for pair in &self.env {
                let (key, value) = pair
                    .split_once('=')
                    .filter(|(key, _)| !key.is_empty())
                    .context("--env requires a non-empty KEY=VALUE pair")?;
                pairs.retain(|pair| pair["key"].as_str() != Some(key));
                pairs.push(json!({"key": key, "value": value}));
            }
            set(kind, data, "env", json!(pairs))?;
        }
        if let Some(title) = title {
            set(kind, data, "title", json!(title))?;
            changed.title = true;
        }
        Ok(changed)
    }
}

fn set(kind: Kind, data: &mut Data, field: &str, value: Value) -> anyhow::Result<()> {
    ensure!(
        matches!(field, "title" | "notes") || kind.fields().contains(&field),
        "one or more fields are unsupported by this entry type"
    );
    if field == "env" {
        ensure!(
            value
                .as_array()
                .is_some_and(|pairs| pairs.iter().all(|pair| {
                    pair["key"]
                        .as_str()
                        .is_some_and(|key| !key.is_empty() && !key.contains('='))
                        && pair["value"].is_string()
                })),
            "environment variables must be an array of key/value string pairs"
        );
    } else {
        ensure!(value.is_string(), "entry field must be a string");
    }
    data.insert(kind.wire(field), value);
    Ok(())
}

#[derive(Clone)]
pub enum Field {
    Password,
    Username,
    Url,
    Notes,
    Totp,
    Json,
    PublicKey,
    PrivateKey,
    Env(String),
}

impl FromStr for Field {
    type Err = &'static str;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Ok(match input {
            "password" => Self::Password,
            "username" => Self::Username,
            "url" => Self::Url,
            "notes" => Self::Notes,
            "totp" => Self::Totp,
            "json" => Self::Json,
            "public_key" => Self::PublicKey,
            "private_key" => Self::PrivateKey,
            _ => match input.strip_prefix("env:").filter(|key| !key.is_empty()) {
                Some(key) => Self::Env(key.to_owned()),
                None => {
                    return Err(
                        "expected password, username, url, notes, totp, json, public_key, private_key, or env:<KEY>",
                    );
                }
            },
        })
    }
}

pub fn field(data: &Data, field: Field) -> Result<&str, Error> {
    let names: &[&str] = match field {
        Field::Password => &["website_password_password", "application_password_password"],
        Field::Username => &["website_password_username", "application_password_username"],
        Field::Url => &["website_password_url"],
        Field::Notes => &[
            "website_password_notes",
            "application_password_notes",
            "note_notes",
            "totp_notes",
            "environment_variables_notes",
            "ssh_key_notes",
            "credit_card_notes",
            "passkey_notes",
        ],
        Field::Totp => &["website_password_totp_code", "totp_code"],
        Field::PublicKey => &["ssh_key_public_key", "ssh_key_public"],
        Field::PrivateKey => &["ssh_key_private_key", "ssh_key_private"],
        Field::Env(key) => {
            return env_values(data)
                .and_then(|pairs| {
                    pairs
                        .iter()
                        .rev()
                        .find(|pair| pair["key"].as_str() == Some(&key))
                })
                .and_then(|pair| pair["value"].as_str())
                .ok_or(Error::MissingField);
        }
        Field::Json => return Err(Error::MissingField),
    };
    names
        .iter()
        .find_map(|name| data.get(*name).and_then(Value::as_str))
        .ok_or(Error::MissingField)
}

fn env_values(data: &Data) -> Option<&Vec<Value>> {
    data.get("environment_variables_variables")
        .or_else(|| data.get("environment_variables"))
        .and_then(Value::as_array)
}

pub fn env_pairs(data: &Data) -> anyhow::Result<Vec<(&str, &str)>> {
    env_values(data)
        .context("environment variables array is unavailable")?
        .iter()
        .map(|pair| {
            pair["key"]
                .as_str()
                .zip(pair["value"].as_str())
                .context("invalid environment variable pair")
        })
        .collect()
}

pub fn passkey_metadata(data: Data) -> Data {
    data.into_iter()
        .filter(|(field, value)| {
            let field = field.strip_prefix("passkey_").unwrap_or(field);
            matches!(
                field,
                "title"
                    | "rp_id"
                    | "rpId"
                    | "rp_name"
                    | "rpName"
                    | "username"
                    | "user_name"
                    | "userName"
                    | "user_display_name"
                    | "userDisplayName"
                    | "credential_id"
                    | "credentialId"
                    | "created_at"
                    | "createdAt"
            ) && (value.is_string() || value.is_number())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn editable_entry_types_round_trip_through_wire_json() {
        for (kind, input, expected_fields) in [
            (
                Kind::WebsitePassword,
                json!({"url":"u","username":"a","password":"p","totp":"t","urlfilter":"f"}),
                &["url", "username", "password", "totp_code", "urlfilter"][..],
            ),
            (
                Kind::ApplicationPassword,
                json!({"username":"a","password":"p"}),
                &["username", "password"],
            ),
            (Kind::Note, json!({}), &[]),
            (Kind::Totp, json!({"totp":"t"}), &["code"]),
            (
                Kind::EnvironmentVariables,
                json!({"env":[{"key":"MODE","value":"v"}]}),
                &["variables"],
            ),
            (
                Kind::SshKey,
                json!({"public_key":"u","private_key":"p"}),
                &["public_key", "private_key"],
            ),
            (
                Kind::CreditCard,
                json!({"name":"n","number":"0","cvc":"0","valid_through":"v","pin":"0"}),
                &["name", "number", "cvc", "valid_through", "pin"],
            ),
        ] {
            let mut input = input;
            input["notes"] = json!("fixture");
            let mut file = tempfile::NamedTempFile::new().unwrap();
            serde_json::to_writer(&mut file, &input).unwrap();
            file.flush().unwrap();
            let patch = Patch {
                from_json: Some(file.path().to_owned()),
                ..Patch::default()
            };
            let mut output = Data::new();
            patch.apply(kind, &mut output, Some("Example")).unwrap();
            let wire = serde_json::to_vec(&output).unwrap();
            let decoded: Data = crate::crypto::json(&wire, "test entry").unwrap();
            assert!(decoded == output);
            assert!(decoded[&format!("{}_title", kind.name())] == "Example");
            assert!(field(&decoded, Field::Notes).is_ok());
            for field in expected_fields {
                assert!(decoded.contains_key(&format!("{}_{field}", kind.name())));
            }
        }
    }

    #[test]
    fn env_extraction_and_patch_keep_unrelated_keys() {
        let mut data = json!({"environment_variables_variables": [
            {"key": "MODE", "value": "original"},
            {"key": "KEEP", "value": "unchanged"}
        ]})
        .as_object()
        .unwrap()
        .clone();
        Patch {
            env: vec![Zeroizing::new("MODE=value=with=equals".to_owned())],
            ..Patch::default()
        }
        .apply(Kind::EnvironmentVariables, &mut data, None)
        .unwrap();
        assert!(field(&data, "env:MODE".parse().unwrap()).unwrap() == "value=with=equals");
        assert!(field(&data, "env:KEEP".parse().unwrap()).unwrap() == "unchanged");
        assert!(matches!(
            field(&data, "env:mode".parse().unwrap()),
            Err(Error::MissingField)
        ));
        assert!("env:".parse::<Field>().is_err());
    }

    #[test]
    fn passkey_returns_only_allowed_metadata_and_cannot_be_edited() {
        let data = json!({"passkey_rp_id":"example.com","passkey_username":"example",
            "passkey_private_key":"fixture","passkey_credential_id":"fixture-id",
            "passkey_user_name":{"nested":"fixture"}})
        .as_object()
        .unwrap()
        .clone();
        let mut data = passkey_metadata(data);
        let serialized = serde_json::to_vec(&data).unwrap();
        let decoded: Data = crate::crypto::json(&serialized, "test passkey").unwrap();
        assert!(decoded.len() == 3 && !decoded.contains_key("passkey_private_key"));
        assert!(
            Patch::default()
                .apply(Kind::Passkey, &mut data, Some("Example"))
                .is_err()
        );
    }
}
