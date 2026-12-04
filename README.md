# psono-cli

A read-only vault CLI for Psono accounts and API keys. List and search entries
across folders and shares, read individual fields or complete entries, and
generate RFC 6238 one-time passwords. Secrets are decrypted locally.

## Installation

Download `install.sh` from this repository and run `sh install.sh` to install the
latest release on Linux (glibc) or macOS. The script verifies the archive against
the release's `SHA256SUMS`. Set `VERSION` to a release tag (such as `v0.1.0`) to
pin a release or set `INSTALL_DIR` to override `$HOME/.local/bin`.

To build and install from a checkout:

```sh
cargo install --locked --path .
```

Use the Rust toolchain in `rust-toolchain.toml`. Linux builds also require
`clang` and `mold`.

## Sign in

```sh
psono-cli --profile work config set server_url https://psono.example.com/server
psono-cli --profile work config set username user@example.com
psono-cli config profile use work
psono-cli login
psono-cli status --json
psono-cli list
psono-cli logout
```

`login` prompts for your master password and, if required, a TOTP or YubiKey
OTP. For non-interactive sign-in, pass the password on stdin with
`--password-stdin` and supply `--totp` or `--yubikey-otp` as needed. Prefer the
terminal prompts so codes do not appear in process listings. Use the web client
when your account requires WebAuthn.

To inspect a server without signing in:

```sh
psono-cli server info --server-url https://psono.example.com/server --json
psono-cli server healthcheck --server-url https://psono.example.com/server
```

See [profiles and sessions](docs/reference/profiles-and-sessions.md) for the
configuration paths, precedence, and session storage limits.

## Stateless API keys

Create a Psono API key and give it access to the entries you want to read. Set
`PSONO_SERVER_URL` to the Psono API base URL, for example
`https://psono.example.com/server`. Set `PSONO_API_KEY_ID`,
`PSONO_API_KEY_PRIVATE_KEY`, and `PSONO_API_KEY_SECRET_KEY` from the API key.
Both keys are 32 bytes encoded as hex.

Alternatively, provide a JSON object through `PSONO_CREDENTIALS_JSON` or feed
it to `--credentials-stdin`:

```json
{
  "server_url": "https://psono.example.com/server",
  "api_key_id": "<API key ID>",
  "api_key_private_key": "<private key in hex>",
  "api_key_secret_key": "<secret key in hex>"
}
```

```sh
psono-cli --credentials-stdin list < credentials.json
```

For each credential, flags (`--server-url`, `--api-key-id`,
`--api-key-private-key`, `--api-key-secret-key`) take precedence over stdin JSON,
then environment JSON, then individual environment variables. Prefer stdin
over key flags to avoid exposing keys in shell history or process listings.
Explicit API key credentials override saved account sessions without using
local config or session files.
Use HTTPS and protect any credential files. Standard proxy environment variables
apply unless `--no-proxy` or `PSONO_NO_PROXY=1` is set.

## Usage

```sh
psono-cli list --folder 'Team/Services' --json
psono-cli search 'example.com'
psono-cli get 'Example Account' --field username
psono-cli get '<secret ID>' --field json
psono-cli bearer 'Example Account'
psono-cli totp 'Example Account'
```

`list` filters by folder path prefix. `search` matches a case-insensitive substring
in names, URL filters, or folder paths. Use a secret ID to disambiguate entries
with the same name. `get` defaults to `password` and also accepts `username`,
`url`, `notes`, `totp` (raw secret or URI), and `json` (full decrypted entry).
`totp` prints the current code from a Base32 secret or `otpauth://totp/` URI.
Treat the output of `get`, `bearer`, and `totp` as sensitive.

## Development

Run `just check` for formatting, Clippy, and tests. Use `just test-cargo` to
run the tests directly with Cargo, or `just build` for a release build.

Licensed under the [MIT License](LICENSE).
