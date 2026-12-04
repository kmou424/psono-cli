use anyhow::{Context, bail, ensure};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use rand_core::OsRng;
use reqwest::{Url, blocking::Client as HttpClient, header};
use scrypt::{Params, scrypt};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::{
    client::{decode_response, endpoint, parse_response, send, token_header},
    crypto::{self, Key},
    error::Error,
    session::Session,
};

#[derive(Clone, Copy, Deserialize)]
struct HashingParameters {
    u: u8,
    r: u32,
    p: u32,
    l: usize,
}

impl HashingParameters {
    fn derive(self, password: &str, salt_input: &str) -> Result<Zeroizing<String>, Error> {
        let invalid = Error::Invalid("scrypt parameters");
        let n = 1u64.checked_shl(self.u.into()).ok_or(invalid)?;
        let blocks = n.saturating_mul(u64::from(self.r));
        // Prelogin is unauthenticated; bound memory and work before allocating.
        if blocks > (1 << 21)
            || blocks.saturating_mul(self.p.into()) > (1 << 22)
            || u64::from(self.r) * u64::from(self.p) > (1 << 16)
            || !(1..=1024).contains(&self.l)
        {
            return Err(Error::Invalid("scrypt parameters"));
        }
        let params = Params::new(self.u, self.r, self.p, self.l.clamp(10, 64))
            .map_err(|_| Error::Invalid("scrypt parameters"))?;
        let salt = hex::encode(Sha512::digest(salt_input.as_bytes()));
        let mut derived = Zeroizing::new(vec![0; self.l]);
        scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut derived)
            .map_err(|_| Error::Invalid("scrypt parameters"))?;
        Ok(Zeroizing::new(hex::encode(&*derived)))
    }

    fn authkey(self, username: &str, password: &str) -> Result<Zeroizing<String>, Error> {
        self.derive(password, username.to_lowercase().trim())
    }

    fn encryption_key(self, user_sauce: &str, password: &str) -> Result<Key, Error> {
        let derived = self.derive(password, user_sauce)?;
        Ok(Zeroizing::new(Sha256::digest(derived.as_bytes()).into()))
    }
}

#[derive(Deserialize)]
struct Prelogin {
    hashing_parameters: HashingParameters,
    hashing_algorithm: Option<String>,
}

#[derive(Deserialize)]
struct LoginEnvelope {
    login_info: String,
    login_info_nonce: String,
}

#[derive(Deserialize)]
struct LoginResponse {
    token: Zeroizing<String>,
    session_public_key: String,
    session_secret_key: String,
    session_secret_key_nonce: String,
    user_validator: String,
    user_validator_nonce: String,
    #[serde(with = "time::serde::rfc3339")]
    session_valid_till: OffsetDateTime,
    required_multifactors: Vec<String>,
    user: LoginUser,
}

#[derive(Deserialize)]
struct LoginUser {
    username: String,
    public_key: String,
    private_key: String,
    private_key_nonce: String,
    user_sauce: String,
    hashing_parameters: Option<HashingParameters>,
}

#[derive(Deserialize)]
struct Activation {
    user: ActivatedUser,
}

#[derive(Deserialize)]
struct ActivatedUser {
    secret_key: String,
    secret_key_nonce: String,
}

pub fn info(http: &HttpClient, base: &Url) -> Result<Value, Error> {
    let response = send(http.get(endpoint(base, &["info"])?), "server info")?;
    let envelope: Value = parse_response(response, "server info")?;
    let info = match envelope.get("info") {
        Some(Value::String(encoded)) => crypto::json(encoded.as_bytes(), "server info")?,
        Some(info) => info.clone(),
        None => envelope,
    };
    if !info.is_object() {
        return Err(Error::Invalid("server info"));
    }
    Ok(info)
}

pub fn healthcheck(http: &HttpClient, base: &Url) -> Result<(reqwest::StatusCode, Value), Error> {
    let response = http
        .get(endpoint(base, &["healthcheck"])?)
        .send()
        .map_err(|_| Error::Request("server healthcheck"))?;
    let status = response.status();
    match parse_response(response, "server healthcheck") {
        Ok(body) => Ok((status, body)),
        Err(_) if status != reqwest::StatusCode::OK => {
            Err(Error::Http("server healthcheck", status))
        }
        Err(error) => Err(error),
    }
}

pub fn login(
    http: &HttpClient,
    base: Url,
    username: &str,
    password: &str,
    totp: Option<Zeroizing<String>>,
    yubikey_otp: Option<Zeroizing<String>>,
) -> anyhow::Result<Session> {
    let username = username.trim().to_lowercase();
    ensure!(!username.is_empty(), "username is required");
    let server_info = info(http, &base)?;
    let require_all_factors = server_info["multifactor_enabled"]
        .as_bool()
        .unwrap_or(false);
    let server_public = public_key(
        server_info["public_key"]
            .as_str()
            .context("missing server public key")?,
        "server public key",
    )?;
    let prelogin: Prelogin = post(http, &base, "prelogin", &json!({"username": username}))?;
    ensure!(
        matches!(prelogin.hashing_algorithm.as_deref(), None | Some("scrypt")),
        "server does not support scrypt authentication for this user"
    );
    let ephemeral = SecretKey::generate(&mut OsRng);
    let cipher = SalsaBox::new(&server_public, &ephemeral);
    let encrypted = {
        let authkey = prelogin.hashing_parameters.authkey(&username, password)?;
        let payload = Zeroizing::new(
            serde_json::to_vec(&LoginPayload {
                username: &username,
                authkey: &authkey,
                client_type: "webclient",
                device_description: "psono-cli",
            })
            .map_err(|_| Error::Invalid("login request"))?,
        );
        crypto::seal(&cipher, &payload)?
    };
    let envelope: LoginEnvelope = post(
        http,
        &base,
        "login",
        &json!({
            "public_key": hex::encode(ephemeral.public_key().as_bytes()),
            "login_info": encrypted.text,
            "login_info_nonce": encrypted.nonce,
        }),
    )?;
    let plaintext = crypto::open_login(&cipher, &envelope.login_info, &envelope.login_info_nonce)?;
    let response: LoginResponse = crypto::json(&plaintext, "login information")?;
    drop(plaintext);
    ensure!(
        response.session_valid_till > OffsetDateTime::now_utc(),
        "server returned an expired session"
    );

    let pw_key = response
        .user
        .hashing_parameters
        .unwrap_or(prelogin.hashing_parameters)
        .encryption_key(&response.user.user_sauce, password)?;
    let private_key = crypto::decrypt(
        &pw_key,
        &response.user.private_key,
        &response.user.private_key_nonce,
        "user private key",
    )?;
    let user_private_key = crypto::key_from_plaintext(&private_key, "user private key")?;
    let user_private = SecretKey::from(*user_private_key);
    ensure!(
        user_private.public_key() == public_key(&response.user.public_key, "user public key")?,
        "user private key does not match the user public key"
    );
    let session_public = public_key(&response.session_public_key, "session public key")?;
    let plaintext = crypto::open(
        &SalsaBox::new(&session_public, &ephemeral),
        &response.session_secret_key,
        &response.session_secret_key_nonce,
        "session secret key",
    )?;
    let session_key = crypto::key_from_plaintext(&plaintext, "session secret key")?;
    let validator = crypto::open(
        &SalsaBox::new(&session_public, &user_private),
        &response.user_validator,
        &response.user_validator_nonce,
        "user validator",
    )?;
    let mut factors = [
        (
            "google_authenticator_2fa",
            "ga-verify",
            "ga_token",
            totp,
            "TOTP code (--totp)",
        ),
        (
            "yubikey_otp_2fa",
            "yubikey-otp-verify",
            "yubikey_otp",
            yubikey_otp,
            "YubiKey OTP (--yubikey-otp)",
        ),
    ];
    let required = &response.required_multifactors;
    let supported = factors
        .iter()
        .filter(|(factor, ..)| required.iter().any(|name| name == factor))
        .count();
    if !required.is_empty()
        && (supported == 0 || (require_all_factors && supported < required.len()))
    {
        if response
            .required_multifactors
            .iter()
            .any(|factor| factor == "webauthn_2fa")
        {
            bail!(
                "browser-only WebAuthn is unsupported in the terminal; use the web client or configure a supported MFA policy"
            );
        }
        bail!(
            "this account requires an unsupported MFA method; use the web client or enable TOTP or YubiKey OTP"
        );
    }
    factors.sort_by_key(|(_, _, _, code, _)| code.is_none());
    for (factor, path, field, code, prompt) in factors {
        if !required.iter().any(|name| name == factor) {
            continue;
        }
        let code = match code {
            Some(code) => code,
            None => prompt_secret(prompt)?,
        };
        ensure!(!code.trim().is_empty(), "MFA code is required");
        let payload = Zeroizing::new(
            serde_json::to_vec(&std::collections::BTreeMap::from([(field, code.trim())]))
                .map_err(|_| Error::Invalid("MFA request"))?,
        );
        auth_post(http, &base, &response.token, path, &payload)?;
        if !require_all_factors {
            break;
        }
    }
    let proof = crypto::encrypt(&session_key, &validator)?;
    let payload = json!({"verification": proof.text, "verification_nonce": proof.nonce});
    let activation = auth_post(
        http,
        &base,
        &response.token,
        "activate-token",
        &serde_json::to_vec(&payload)?,
    )?;
    let activation: Activation = decode_response(activation, &session_key, "token activation")?;
    let user_key = crypto::decrypt(
        &pw_key,
        &activation.user.secret_key,
        &activation.user.secret_key_nonce,
        "user secret key",
    )?;
    Ok(Session {
        server_url: base.into(),
        username: response.user.username,
        expires_at: response.session_valid_till,
        token: response.token,
        session_key,
        user_key: crypto::key_from_plaintext(&user_key, "user secret key")?,
        user_private_key,
    })
}

#[derive(serde::Serialize)]
struct LoginPayload<'a> {
    username: &'a str,
    authkey: &'a str,
    client_type: &'static str,
    device_description: &'static str,
}

pub fn logout(http: &HttpClient, base: &Url, token: &str) -> Result<(), Error> {
    auth_post(http, base, token, "logout", b"{}")?;
    Ok(())
}

pub fn prompt_secret(label: &'static str) -> anyhow::Result<Zeroizing<String>> {
    rpassword::prompt_password(format!("{label}: "))
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("could not read {label} from a terminal"))
}

fn public_key(value: &str, label: &'static str) -> Result<PublicKey, Error> {
    Ok(PublicKey::from(crypto::bytes::<32>(value, label)?))
}

fn post<T: DeserializeOwned>(
    http: &HttpClient,
    base: &Url,
    path: &'static str,
    payload: &Value,
) -> Result<T, Error> {
    let response = send(
        http.post(endpoint(base, &["authentication", path])?)
            .json(payload),
        path,
    )?;
    parse_response(response, path)
}

fn auth_post(
    http: &HttpClient,
    base: &Url,
    token: &str,
    path: &'static str,
    payload: &[u8],
) -> Result<reqwest::blocking::Response, Error> {
    send(
        http.post(endpoint(base, &["authentication", path])?)
            .header(header::AUTHORIZATION, token_header(token)?)
            .header(header::CONTENT_TYPE, "application/json")
            .body(payload.to_vec()),
        path,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARAMS: HashingParameters = HashingParameters {
        u: 4,
        r: 1,
        p: 1,
        l: 64,
    };

    #[test]
    fn authkey_matches_psono_scrypt_vector() {
        let actual = PARAMS
            .authkey("  User@Example.COM  ", "example passphrase")
            .unwrap();
        assert!(
            actual.as_str()
                == "4ca6ede8c999ac55148eec1107c8656eaf62000594738796e564e64ab9a48af4c3c0b6cc71603f3d13764d8a8aa4dd35117a71894c4727e074d4d133fcbcb62e"
        );
    }

    #[test]
    fn password_encryption_key_matches_psono_vector() {
        let actual = PARAMS
            .encryption_key("example sauce", "example passphrase")
            .unwrap();
        assert!(
            hex::encode(*actual)
                == "0967c5d8ea22a0364df79027b44803b8489c3db111cdca620c04b7c545423461"
        );
    }

    #[test]
    fn server_cannot_request_unbounded_scrypt() {
        for params in [
            HashingParameters { u: 63, ..PARAMS },
            HashingParameters { u: 30, ..PARAMS },
            HashingParameters {
                p: u32::MAX,
                ..PARAMS
            },
        ] {
            assert!(
                params
                    .authkey("user@example.com", "example passphrase")
                    .is_err()
            );
        }
    }
}
