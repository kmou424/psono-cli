use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE32, BASE32_NOPAD};
use hmac::{Hmac, Mac};
use reqwest::Url;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::Error;

#[derive(Clone, Copy)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    digits: u32,
    period: u64,
    algorithm: Algorithm,
}

impl Totp {
    pub fn parse(input: &str) -> Result<Self, Error> {
        let input = input.trim();
        let mut digits = 6;
        let mut period = 30;
        let mut algorithm = Algorithm::Sha1;
        let mut secret = Zeroizing::new(input.to_owned());
        if input
            .get(..10)
            .is_some_and(|s| s.eq_ignore_ascii_case("otpauth://"))
        {
            let uri = Url::parse(input).map_err(|_| Error::Invalid("otpauth URI"))?;
            if uri.host_str() != Some("totp")
                || !uri.username().is_empty()
                || uri.password().is_some()
                || uri.port().is_some()
                || uri.fragment().is_some()
            {
                return Err(Error::Invalid("otpauth TOTP URI"));
            }
            let mut seen = std::collections::HashSet::new();
            secret.clear();
            for (key, value) in uri.query_pairs() {
                let value = Zeroizing::new(value.into_owned());
                if matches!(key.as_ref(), "secret" | "digits" | "period" | "algorithm")
                    && !seen.insert(key.clone())
                {
                    return Err(Error::Invalid("duplicate otpauth parameter"));
                }
                match key.as_ref() {
                    "secret" => secret = value,
                    "digits" => {
                        digits = value.parse().map_err(|_| Error::Invalid("TOTP digits"))?;
                    }
                    "period" => {
                        period = value.parse().map_err(|_| Error::Invalid("TOTP period"))?;
                    }
                    "algorithm" => {
                        algorithm = match value.to_ascii_uppercase().as_str() {
                            "SHA1" => Algorithm::Sha1,
                            "SHA256" => Algorithm::Sha256,
                            "SHA512" => Algorithm::Sha512,
                            _ => return Err(Error::Invalid("TOTP algorithm")),
                        }
                    }
                    _ => {}
                }
            }
        }
        if !(6..=8).contains(&digits) {
            return Err(Error::Invalid("TOTP digits"));
        }
        if period == 0 {
            return Err(Error::Invalid("TOTP period"));
        }
        let normalized = Zeroizing::new(
            secret
                .bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .map(|byte| byte.to_ascii_uppercase())
                .collect::<Vec<_>>(),
        );
        let encoding = if normalized.ends_with(b"=") {
            BASE32
        } else {
            BASE32_NOPAD
        };
        let secret = encoding
            .decode(&normalized)
            .map(Zeroizing::new)
            .map_err(|_| Error::Invalid("Base32 TOTP secret"))?;
        if secret.is_empty() {
            return Err(Error::Invalid("Base32 TOTP secret"));
        }
        Ok(Self {
            secret,
            digits,
            period,
            algorithm,
        })
    }

    pub fn now(&self) -> Result<String, Error> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invalid("system time"))?
            .as_secs();
        Ok(self.at(seconds))
    }

    fn at(&self, seconds: u64) -> String {
        let counter = (seconds / self.period).to_be_bytes();
        let number = match self.algorithm {
            Algorithm::Sha1 => self.truncate::<Hmac<Sha1>>(&counter),
            Algorithm::Sha256 => self.truncate::<Hmac<Sha256>>(&counter),
            Algorithm::Sha512 => self.truncate::<Hmac<Sha512>>(&counter),
        };
        format!(
            "{:0width$}",
            number % 10_u32.pow(self.digits),
            width = self.digits as usize
        )
    }

    fn truncate<M: Mac + hmac::digest::KeyInit>(&self, counter: &[u8]) -> u32 {
        let mut mac =
            <M as Mac>::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(counter);
        let hash = mac.finalize().into_bytes();
        let offset = (hash[hash.len() - 1] & 0x0f) as usize;
        let bytes = hash[offset..offset + 4].try_into().expect("four bytes");
        u32::from_be_bytes(bytes) & 0x7fff_ffff
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        let cases = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        let keys = [
            ("SHA1", "12345678901234567890"),
            ("SHA256", "12345678901234567890123456789012"),
            (
                "SHA512",
                "1234567890123456789012345678901234567890123456789012345678901234",
            ),
        ];
        for (index, (algorithm, key)) in keys.into_iter().enumerate() {
            let secret = BASE32_NOPAD.encode(key.as_bytes());
            let uri =
                format!("otpauth://totp/Example?secret={secret}&digits=8&algorithm={algorithm}");
            let totp = Totp::parse(&uri).unwrap();
            for (time, expected) in cases {
                assert_eq!(totp.at(time), expected[index]);
            }
        }
    }

    #[test]
    fn raw_and_uri_defaults_and_custom_period() {
        let raw = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        let uri = Totp::parse(
            "otpauth://totp/Example?period=60&secret=gezd%20gnbv+gy3tqojqgezdgnbvgy3tqojq",
        )
        .unwrap();
        assert_eq!(raw.at(59), "287082");
        assert_eq!(uri.at(59), raw.at(0));
        assert_eq!(uri.at(60), raw.at(30));
        assert_eq!(Totp::parse("MY======").unwrap().secret.as_slice(), b"f");
    }

    #[test]
    fn rejects_invalid_parameters() {
        for input in [
            "",
            "not base32!",
            "otpauth://hotp/Example?secret=MY",
            "otpauth://totp/Example",
            "otpauth://totp/Example?secret=MY&secret=MY",
            "otpauth://totp/Example?secret=MY&digits=9",
            "otpauth://totp/Example?secret=MY&period=0",
            "otpauth://totp/Example?secret=MY&algorithm=MD5",
        ] {
            assert!(Totp::parse(input).is_err(), "{input}");
        }
    }
}
