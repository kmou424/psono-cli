use std::time::Duration;

use crypto_box::{PublicKey, SalsaBox, SecretKey};
use rand_core::OsRng;
use reqwest::{
    Method, Url,
    blocking::{Client as HttpClient, RequestBuilder, Response},
    header::HeaderValue,
    redirect::Policy,
};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use time::{OffsetDateTime, macros::format_description};
use zeroize::Zeroizing;

use crate::{
    config::Config,
    crypto::{self, Encrypted, Key},
    error::Error,
};

#[derive(Serialize)]
struct LoginInfo<'a> {
    api_key_id: &'a str,
    session_public_key: String,
    session_duration: u32,
    device_description: &'static str,
}

#[derive(Serialize)]
struct LoginRequest {
    info: String,
    signature: String,
}

#[derive(Deserialize)]
struct LoginEnvelope {
    login_info: String,
    login_info_nonce: String,
    server_session_public_key: String,
}

#[derive(Deserialize)]
struct LoginResponse {
    token: String,
    session_secret_key: String,
    user: LoginUser,
}

#[derive(Deserialize)]
struct LoginUser {
    secret_key: String,
    secret_key_nonce: String,
}

#[derive(Serialize)]
struct Validator<'a> {
    request_time: &'a str,
    request_device_fingerprint: &'static str,
}

pub struct Client {
    http: HttpClient,
    base: Url,
    authorization: HeaderValue,
    session_key: Key,
    pub user_key: Key,
}

impl Client {
    pub fn login(config: Config) -> Result<Self, Error> {
        let signing_key = crypto::key(&config.api_key_private_key, "API key private key")?;
        let api_key = crypto::key(&config.api_key_secret_key, "API key secret key")?;
        let http = http_client(config.no_proxy)?;
        let ephemeral = SecretKey::generate(&mut OsRng);
        let info = serde_json::to_string(&LoginInfo {
            api_key_id: &config.api_key_id,
            session_public_key: hex::encode(ephemeral.public_key().as_bytes()),
            session_duration: 300,
            device_description: "psono-cli",
        })
        .map_err(|_| Error::Invalid("login request"))?;
        let signature = crypto::sign(&signing_key, info.as_bytes());
        let response = send(
            http.request(
                Method::POST,
                endpoint(&config.server_url, &["api-key", "login"])?,
            )
            .json(&LoginRequest { info, signature }),
            "login",
        )?;
        let envelope: LoginEnvelope = parse_response(response, "login response")?;
        let server_pub = PublicKey::from(crypto::bytes::<32>(
            &envelope.server_session_public_key,
            "server session public key",
        )?);
        let login = crypto::open_login(
            &SalsaBox::new(&server_pub, &ephemeral),
            &envelope.login_info,
            &envelope.login_info_nonce,
        )?;
        let login: LoginResponse = crypto::json(&login, "login information")?;
        let session_secret_key = Zeroizing::new(login.session_secret_key);
        let token = Zeroizing::new(login.token);
        let session_key = crypto::key(&session_secret_key, "session secret key")?;
        let user_secret = crypto::decrypt(
            &api_key,
            &login.user.secret_key,
            &login.user.secret_key_nonce,
            "user secret key",
        )?;
        let user_key = crypto::key_from_plaintext(&user_secret, "user secret key")?;
        Self::new(http, config.server_url, &token, session_key, user_key)
    }

    pub fn new(
        http: HttpClient,
        base: Url,
        token: &str,
        session_key: Key,
        user_key: Key,
    ) -> Result<Self, Error> {
        let authorization = token_header(token)?;
        Ok(Self {
            http,
            base,
            authorization,
            session_key,
            user_key,
        })
    }

    pub fn get<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        operation: &'static str,
    ) -> Result<T, Error> {
        let response = send(
            self.http
                .get(endpoint(&self.base, segments)?)
                .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
                .header("Authorization-Validator", self.validator()?),
            operation,
        )?;
        decode_response(response, &self.session_key, operation)
    }

    fn validator(&self) -> Result<HeaderValue, Error> {
        let time = OffsetDateTime::now_utc()
            .format(format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
            ))
            .map_err(|_| Error::Invalid("request time"))?;
        let validator = serde_json::to_vec(&Validator {
            request_time: &time,
            request_device_fingerprint: "",
        })
        .map_err(|_| Error::Invalid("authorization validator"))?;
        let encrypted = crypto::encrypt(&self.session_key, &validator)?;
        let mut header = HeaderValue::from_str(
            &serde_json::to_string(&encrypted)
                .map_err(|_| Error::Invalid("authorization validator"))?,
        )
        .map_err(|_| Error::Invalid("authorization validator"))?;
        header.set_sensitive(true);
        Ok(header)
    }
}

pub fn token_header(token: &str) -> Result<HeaderValue, Error> {
    if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(Error::Invalid("authorization token"));
    }
    let mut header = HeaderValue::from_str(&Zeroizing::new(format!("Token {token}")))
        .map_err(|_| Error::Invalid("authorization token"))?;
    header.set_sensitive(true);
    Ok(header)
}

pub fn decode_response<T: DeserializeOwned>(
    response: Response,
    session_key: &Key,
    operation: &'static str,
) -> Result<T, Error> {
    let value: Value = parse_response(response, operation)?;
    if value.get("text").is_some() && value.get("nonce").is_some() {
        let encrypted: Encrypted =
            serde_json::from_value(value).map_err(|_| Error::Invalid(operation))?;
        let plaintext = crypto::decrypt(session_key, &encrypted.text, &encrypted.nonce, operation)?;
        crypto::json(&plaintext, operation)
    } else {
        serde_json::from_value(value).map_err(|_| Error::Invalid(operation))
    }
}

pub fn http_client(no_proxy: bool) -> Result<HttpClient, Error> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls = ClientConfig::builder_with_provider(oxitls_rustcrypto_provider::provider().into())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Request("TLS setup"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let builder = HttpClient::builder()
        .use_preconfigured_tls(tls)
        .timeout(Duration::from_secs(30))
        .redirect(Policy::none());
    if no_proxy {
        builder.no_proxy()
    } else {
        builder
    }
    .build()
    .map_err(|_| Error::Request("HTTP client setup"))
}

pub fn endpoint(base: &Url, segments: &[&str]) -> Result<Url, Error> {
    let mut url = base.clone();
    let mut path = url
        .path_segments_mut()
        .map_err(|_| Error::Invalid("server URL"))?;
    path.pop_if_empty();
    for segment in segments {
        if matches!(*segment, "" | "." | "..") {
            return Err(Error::Invalid("endpoint path"));
        }
        path.push(segment);
    }
    path.push("");
    drop(path);
    Ok(url)
}

pub fn send(request: RequestBuilder, operation: &'static str) -> Result<Response, Error> {
    let response = request.send().map_err(|_| Error::Request(operation))?;
    if !response.status().is_success() {
        return Err(Error::Http(operation, response.status()));
    }
    Ok(response)
}

pub fn parse_response<T: DeserializeOwned>(
    response: Response,
    label: &'static str,
) -> Result<T, Error> {
    let bytes = response.bytes().map_err(|_| Error::Request(label))?;
    crypto::json(&bytes, label)
}

#[cfg(test)]
mod tests;
