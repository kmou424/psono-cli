use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore, KeyInit},
};
use crypto_secretbox::XSalsa20Poly1305;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::Error;

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Deserialize, Serialize)]
pub struct Encrypted {
    pub text: String,
    pub nonce: String,
}

pub fn bytes<const N: usize>(input: &str, label: &'static str) -> Result<[u8; N], Error> {
    let mut output = Zeroizing::new([0; N]);
    hex::decode_to_slice(input, output.as_mut()).map_err(|_| Error::Invalid(label))?;
    Ok(*output)
}

pub fn key(input: &str, label: &'static str) -> Result<Key, Error> {
    Ok(Zeroizing::new(bytes(input, label)?))
}

pub fn key_from_plaintext(input: &[u8], label: &'static str) -> Result<Key, Error> {
    let input = std::str::from_utf8(input).map_err(|_| Error::Invalid(label))?;
    key(input, label)
}

pub fn sign(private_key: &Key, message: &[u8]) -> String {
    hex::encode(SigningKey::from_bytes(private_key).sign(message).to_bytes())
}

pub fn random_key() -> anyhow::Result<Key> {
    let mut key = Key::new([0; 32]);
    OsRng
        .try_fill_bytes(&mut *key)
        .map_err(|_| anyhow::anyhow!("operating system randomness unavailable"))?;
    Ok(key)
}

pub fn asymmetric(private: &Key, peer: &str) -> Result<SalsaBox, Error> {
    let peer = PublicKey::from(bytes::<32>(peer, "peer public key")?);
    Ok(SalsaBox::new(&peer, &SecretKey::from(**private)))
}

pub fn open(
    cipher: &impl Aead<NonceSize = crypto_box::aead::consts::U24>,
    text: &str,
    nonce: &str,
    label: &'static str,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let nonce = bytes::<24>(nonce, label)?;
    let ciphertext = hex::decode(text).map_err(|_| Error::Invalid(label))?;
    cipher
        .decrypt(&nonce.into(), ciphertext.as_ref())
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt(label))
}

pub fn open_login(cipher: &SalsaBox, text: &str, nonce: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    open(cipher, text, nonce, "login information")
}

pub fn decrypt(
    key: &Key,
    text: &str,
    nonce: &str,
    label: &'static str,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    open(&XSalsa20Poly1305::new((&**key).into()), text, nonce, label)
}

pub fn encrypt(key: &Key, payload: &[u8]) -> Result<Encrypted, Error> {
    seal(&XSalsa20Poly1305::new((&**key).into()), payload)
}

pub fn seal(
    cipher: &impl Aead<NonceSize = crypto_box::aead::consts::U24>,
    payload: &[u8],
) -> Result<Encrypted, Error> {
    let nonce = XSalsa20Poly1305::generate_nonce(&mut OsRng);
    let text = cipher
        .encrypt(&nonce, payload)
        .map_err(|_| Error::Encrypt)?;
    Ok(Encrypted {
        text: hex::encode(text),
        nonce: hex::encode(nonce),
    })
}

pub fn json<T: serde::de::DeserializeOwned>(data: &[u8], label: &'static str) -> Result<T, Error> {
    serde_json::from_slice(data).map_err(|_| Error::Invalid(label))
}

#[cfg(test)]
mod tests {
    use crypto_box::{SalsaBox, SecretKey};
    use ed25519_dalek::{Signature, SigningKey};

    use super::*;

    #[test]
    fn secretbox_round_trip_and_authentication() {
        let key = Zeroizing::new([7; 32]);
        let encrypted = encrypt(&key, b"payload").unwrap();
        assert_eq!(
            &**decrypt(&key, &encrypted.text, &encrypted.nonce, "test").unwrap(),
            b"payload"
        );
        assert!(
            decrypt(
                &Zeroizing::new([8; 32]),
                &encrypted.text,
                &encrypted.nonce,
                "test"
            )
            .is_err()
        );
        assert!(decrypt(&key, &encrypted.text, "00", "test").is_err());
    }

    #[test]
    fn salsa_box_round_trip() {
        let alice = SecretKey::generate(&mut OsRng);
        let bob = SecretKey::generate(&mut OsRng);
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let ciphertext = SalsaBox::new(&bob.public_key(), &alice)
            .encrypt(&nonce, b"login".as_slice())
            .unwrap();
        let plaintext = open_login(
            &SalsaBox::new(&alice.public_key(), &bob),
            &hex::encode(ciphertext),
            &hex::encode(nonce),
        )
        .unwrap();
        assert_eq!(&**plaintext, b"login");
    }

    #[test]
    fn ed25519_signature_binds_exact_message() {
        let key = Zeroizing::new([11; 32]);
        let verify = SigningKey::from_bytes(&key).verifying_key();
        let signature = Signature::from_bytes(&bytes(&sign(&key, b"{}"), "signature").unwrap());
        assert!(verify.verify_strict(b"{}", &signature).is_ok());
        assert!(verify.verify_strict(b"{ }", &signature).is_err());
    }
}
