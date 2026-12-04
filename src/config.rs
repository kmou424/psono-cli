use std::{env, io::Read};

use reqwest::Url;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::Error;

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Inputs {
    pub server_url: Option<String>,
    pub api_key_id: Option<String>,
    #[serde(deserialize_with = "secret")]
    pub api_key_private_key: Option<Zeroizing<String>>,
    #[serde(deserialize_with = "secret")]
    pub api_key_secret_key: Option<Zeroizing<String>>,
}

pub(crate) fn secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(|value| value.map(Zeroizing::new))
}

pub struct Config {
    pub server_url: Url,
    pub api_key_id: String,
    pub api_key_private_key: Zeroizing<String>,
    pub api_key_secret_key: Zeroizing<String>,
    pub no_proxy: bool,
}

impl Inputs {
    pub fn has_api_key(&self, credentials_stdin: bool) -> bool {
        self.has_cli_api_key(credentials_stdin)
            || [
                "PSONO_CREDENTIALS_JSON",
                "PSONO_API_KEY_ID",
                "PSONO_API_KEY_PRIVATE_KEY",
                "PSONO_API_KEY_SECRET_KEY",
            ]
            .into_iter()
            .any(|name| env::var_os(name).is_some())
    }

    fn has_cli_api_key(&self, credentials_stdin: bool) -> bool {
        credentials_stdin
            || self.api_key_id.is_some()
            || self.api_key_private_key.is_some()
            || self.api_key_secret_key.is_some()
    }

    fn parse(json: &str, source: &'static str) -> Result<Self, Error> {
        serde_json::from_str(json).map_err(|_| Error::Invalid(source))
    }

    fn with_fallback(self, fallback: Self) -> Self {
        Self {
            server_url: self.server_url.or(fallback.server_url),
            api_key_id: self.api_key_id.or(fallback.api_key_id),
            api_key_private_key: self.api_key_private_key.or(fallback.api_key_private_key),
            api_key_secret_key: self.api_key_secret_key.or(fallback.api_key_secret_key),
        }
    }

    fn complete(&self) -> bool {
        self.server_url.is_some()
            && self.api_key_id.is_some()
            && self.api_key_private_key.is_some()
            && self.api_key_secret_key.is_some()
    }
}

impl Config {
    pub fn load(
        mut inputs: Inputs,
        stdin: Option<impl Read>,
        no_proxy: bool,
    ) -> anyhow::Result<Self> {
        if let Some(mut stdin) = stdin {
            let mut json = Zeroizing::new(String::new());
            stdin
                .read_to_string(&mut json)
                .map_err(|_| Error::Invalid("credentials from stdin"))?;
            inputs = inputs.with_fallback(Inputs::parse(&json, "credentials JSON from stdin")?);
        }
        if !inputs.complete() {
            if let Ok(json) = env::var("PSONO_CREDENTIALS_JSON") {
                let json = Zeroizing::new(json);
                inputs = inputs.with_fallback(Inputs::parse(&json, "PSONO_CREDENTIALS_JSON")?);
            }
            if !inputs.complete() {
                inputs = inputs.with_fallback(Inputs {
                    server_url: env::var("PSONO_SERVER_URL").ok(),
                    api_key_id: env::var("PSONO_API_KEY_ID").ok(),
                    api_key_private_key: env::var("PSONO_API_KEY_PRIVATE_KEY")
                        .ok()
                        .map(Zeroizing::new),
                    api_key_secret_key: env::var("PSONO_API_KEY_SECRET_KEY")
                        .ok()
                        .map(Zeroizing::new),
                });
            }
        }
        Self::from_inputs(inputs, no_proxy || env_no_proxy()).map_err(Into::into)
    }

    fn from_inputs(inputs: Inputs, no_proxy: bool) -> Result<Self, Error> {
        let raw_url = inputs
            .server_url
            .ok_or(Error::MissingCredential("server URL"))?;
        Ok(Self {
            server_url: server_url(&raw_url)?,
            no_proxy,
            api_key_id: inputs
                .api_key_id
                .filter(|id| !id.is_empty())
                .ok_or(Error::MissingCredential("API key ID"))?,
            api_key_private_key: inputs
                .api_key_private_key
                .ok_or(Error::MissingCredential("API key private key"))?,
            api_key_secret_key: inputs
                .api_key_secret_key
                .ok_or(Error::MissingCredential("API key secret key"))?,
        })
    }
}

pub fn server_url(raw: &str) -> Result<Url, Error> {
    let mut url =
        Url::parse(raw.trim_end_matches('/')).map_err(|_| Error::Invalid("server URL"))?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Invalid("server URL"));
    }
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    Ok(url)
}

pub fn env_no_proxy() -> bool {
    env::var("PSONO_NO_PROXY").as_deref() == Ok("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_url_alone_does_not_select_api_key_auth() {
        let mut inputs = Inputs {
            server_url: Some("https://example.com".into()),
            ..Inputs::default()
        };
        assert!(!inputs.has_cli_api_key(false));
        assert!(inputs.has_cli_api_key(true));
        inputs.api_key_id = Some(String::new());
        assert!(inputs.has_cli_api_key(false));
    }

    #[test]
    fn cli_and_stdin_merge_per_field() {
        let inputs = Inputs {
            server_url: Some("https://example.com/server///".into()),
            api_key_private_key: Some(Zeroizing::new("cli-private".into())),
            ..Inputs::default()
        };
        let stdin = br#"{
            "server_url": "https://example.org/",
            "api_key_id": "stdin-id",
            "api_key_private_key": "stdin-private",
            "api_key_secret_key": "stdin-secret"
        }"#;
        let config = Config::load(inputs, Some(stdin.as_slice()), true).unwrap();
        assert_eq!(config.server_url.as_str(), "https://example.com/server");
        assert_eq!(config.api_key_id, "stdin-id");
        assert_eq!(config.api_key_private_key.as_str(), "cli-private");
        assert_eq!(config.api_key_secret_key.as_str(), "stdin-secret");
        assert!(config.no_proxy);
    }

    #[test]
    fn env_json_values_win_and_absent_values_fall_back() {
        let json = Inputs::parse(r#"{"api_key_id":"json-id"}"#, "test JSON").unwrap();
        let individual = Inputs {
            api_key_id: Some("individual-id".into()),
            api_key_secret_key: Some(Zeroizing::new("individual-secret".into())),
            ..Inputs::default()
        };
        let merged = json.with_fallback(individual);
        assert_eq!(merged.api_key_id.as_deref(), Some("json-id"));
        assert_eq!(
            merged.api_key_secret_key.unwrap().as_str(),
            "individual-secret"
        );
    }

    #[test]
    fn malformed_credentials_json_does_not_echo_values() {
        let result = Config::load(
            Inputs::default(),
            Some(br#"{"api_key_secret_key":["sensitive-value"]}"#.as_slice()),
            false,
        );
        assert!(
            matches!(result, Err(error) if error.to_string() == "invalid credentials JSON from stdin")
        );
    }
}
