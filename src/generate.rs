use anyhow::ensure;
use clap::Args;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

#[derive(Args)]
pub struct Options {
    #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    pub length: u32,
    #[arg(long)]
    no_upper: bool,
    #[arg(long)]
    no_lower: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    symbols: bool,
    #[arg(long)]
    no_ambiguous: bool,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    pub count: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: 24,
            no_upper: false,
            no_lower: false,
            no_digits: false,
            symbols: false,
            no_ambiguous: false,
            count: 1,
        }
    }
}

impl Options {
    pub fn password(&self) -> anyhow::Result<Zeroizing<String>> {
        let mut alphabet = Vec::new();
        for (enabled, chars) in [
            (!self.no_upper, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".as_slice()),
            (!self.no_lower, b"abcdefghijklmnopqrstuvwxyz".as_slice()),
            (!self.no_digits, b"0123456789".as_slice()),
            (self.symbols, b"!@#$%^&*()-_=+[]{}:,.?/".as_slice()),
        ] {
            if enabled {
                alphabet.extend(
                    chars
                        .iter()
                        .copied()
                        .filter(|byte| !self.no_ambiguous || !b"0O1Il".contains(byte)),
                );
            }
        }
        ensure!(!alphabet.is_empty(), "enable at least one character class");
        let mut output = Zeroizing::new(String::with_capacity(self.length as usize));
        let limit = 256 - 256 % alphabet.len();
        let mut random = Zeroizing::new([0; 64]);
        while output.len() < self.length as usize {
            OsRng
                .try_fill_bytes(&mut *random)
                .map_err(|_| anyhow::anyhow!("operating system randomness unavailable"))?;
            for index in random
                .iter()
                .copied()
                .map(usize::from)
                .filter(|i| *i < limit)
            {
                output.push(char::from(alphabet[index % alphabet.len()]));
                if output.len() == self.length as usize {
                    break;
                }
            }
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_length_and_alphabet() {
        let output = Options::default().password().unwrap();
        assert_eq!(output.len(), 24);
        assert!(output.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn removes_ambiguous_characters_and_excludes_disabled_classes() {
        let options = Options {
            length: 512,
            no_upper: true,
            no_digits: true,
            no_ambiguous: true,
            ..Options::default()
        };
        let output = options.password().unwrap();
        assert_eq!(output.len(), 512);
        assert!(output.bytes().all(|b| b.is_ascii_lowercase() && b != b'l'));
        let options = Options {
            no_lower: true,
            ..options
        };
        assert!(options.password().is_err());
        let output = Options {
            symbols: true,
            ..options
        }
        .password()
        .unwrap();
        assert!(output.bytes().all(|b| b.is_ascii_punctuation()));
    }
}
