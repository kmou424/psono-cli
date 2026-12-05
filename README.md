# psono-cli

A vault CLI for Psono accounts and API keys. Read and manage entries across
folders and shares, and generate passwords or RFC 6238 one-time codes. Secrets
are encrypted and decrypted locally.

## Installation

**Linux (glibc) and macOS**

```sh
curl -fsSL https://raw.githubusercontent.com/kmou424/psono-cli/main/install.sh | sh
```

Canary (rolling pre-release from `main`):

```sh
curl -fsSL https://raw.githubusercontent.com/kmou424/psono-cli/main/install.sh | sh -s -- --canary
```

To pin a release tag or choose a different install directory:

```sh
curl -fsSL https://raw.githubusercontent.com/kmou424/psono-cli/main/install.sh | sh -s -- --version v0.1.1 --install-dir "$HOME/.local/bin"
```

The installer verifies the downloaded archive against the release's `SHA256SUMS`
and installs `psono-cli` into `$HOME/.local/bin` by default. Environment
variables `VERSION` and `INSTALL_DIR` are also supported.

### Build from source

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

Create a Psono API key and grant the access needed for your commands. Set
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

Prefer stdin over key flags to avoid exposing keys in shell history or process
listings. Use HTTPS and protect any credential files. See
[authentication precedence](docs/reference/cli.md#global-options-and-authentication)
for credential sources, session selection, and proxy options.

### Encrypted API-key cache

API-key reads use a local encrypted cache with a default TTL of 24 hours.
The directory index and each cached secret expire independently. Use
`--no-cache` (or `PSONO_NO_CACHE=1` or `true`) or `--cache-ttl 0` to bypass
the cache for reads. Set a different TTL with `--cache-ttl`, for example `10m`,
or `PSONO_CACHE_TTL`.

```sh
psono-cli sync              # Refresh the index and cached secrets
psono-cli sync --full       # Fetch all secrets for offline use
psono-cli --offline get 'Example Account'
psono-cli cache status
psono-cli cache clear       # Remove this API key's cache
psono-cli cache clear --all # Remove all caches without credentials
```

Offline reads require API key credentials and can return expired data, but
never contact the server. User sessions do not use the cache. Exports and
vault changes require a live connection. API-key mutations attempt to
clear the current key's cache even with caching disabled. If the server
change succeeds but clearing fails, the CLI reports an error.

The cache stores encrypted entry keys and fetched secret data, not server
session tokens or session keys. It has no separate encryption key file:
anyone with a cache copy and both API key credentials can decrypt it.
Remote revocation does not delete local copies. See the
[cache reference](docs/reference/cli.md#api-key-cache) for storage and options.

## Usage

See the [CLI reference](docs/reference/cli.md) for all commands, flags, JSON
output, and exit codes.

| Task | Commands |
|---|---|
| Accounts and settings | `login`, `logout`, `status`, `whoami`, `config`, `server` |
| Read vault entries | `list`, `search`, `tree`, `get`, `bearer`, `totp` |
| Manage the API-key cache | `sync`, `cache status`, `cache clear` |
| Manage the vault | `create`, `edit`, `move`, `delete`, `restore`, `folder`, `share`, `api-key` |
| Automate and migrate | `generate`, `run`, `export`, `import`, `completions` |

```sh
psono-cli list --folder 'Team/Services' --json
psono-cli tree --folder 'Team' --depth 2
psono-cli search 'example.com'
psono-cli get 'Example Account' --field username
psono-cli get '<secret ID>' --field json
psono-cli get 'Build Variables' -f env:BUILD_MODE
psono-cli bearer 'Example Account'
psono-cli totp 'Example Account'
```

`list` filters by folder path prefix. `search` matches a case-insensitive substring
in names, URL filters, or folder paths. Use a secret ID to disambiguate entries
with the same name. `get` defaults to `password` and also accepts `username`,
`url`, `notes`, `totp` (raw secret or URI), `public_key`, `private_key`,
`env:<KEY>`, and `json`. Passkey reads expose metadata only.
`totp` prints the current code from a Base32 secret or `otpauth://totp/` URI.
Treat the output of `get`, `bearer`, and `totp` as sensitive.

### Manage the vault

```sh
psono-cli generate --length 32 --symbols --no-ambiguous
psono-cli folder create 'Team/Services'
psono-cli create website_password --name 'Example Account' \
  --folder 'Team/Services' --url https://example.com --generate
psono-cli edit 'Example Account' --generate
psono-cli create environment_variables --name 'Build Variables' --from-json variables.json
psono-cli move 'Example Account' --to 'Team'
psono-cli delete 'Example Account'
psono-cli restore '<secret ID>'
psono-cli folder rename 'Team/Services' 'Applications'
```

Writes require write access to the affected datastore or share. Use
`--from-json <path>` or `--from-json -` (stdin) to avoid putting entry values in
process arguments. For environment variables, use an `env` array containing
`{"key": "...", "value": "..."}` objects. Credit card fields such as `number`,
`name` (cardholder), `cvc`, `valid_through`, and `pin` are JSON strings.

`delete --permanent` removes the entry's link. Folder moves stay within one
datastore or share. `folder delete --recursive` hides a non-empty subtree
without permanently deleting its entry links.

### Share folders and entries

```sh
psono-cli share create 'Team/Services'
psono-cli share grant '<share ID>' --user reader@example.com --read
psono-cli share list --pending
psono-cli share accept '<share right ID>' --mount Services
psono-cli share revoke '<share right ID>'
```

If share creation reports a migration or datastore save failure, inspect the
reported share and links before retrying; creating again can make a duplicate share.

### Manage API keys

```sh
psono-cli api-key list
psono-cli api-key create --title 'Backup reader' --read --json \
  | age -r '<age recipient>' -o backup-key.json.age
psono-cli api-key secret add '<API key ID>' '<secret ID>'
psono-cli api-key delete '<API key ID>'
```

Creation outputs the credentials once. Pipe JSON directly to an encryption
tool; the decrypted JSON can be fed to `--credentials-stdin`.

### Automate and migrate

```sh
psono-cli run --env-secret 'Build Variables' --map APP_USER='Example Account':username -- ./build
psono-cli export --format psono-json --folder Team --output backup.json
psono-cli import --format bitwarden-json bitwarden.json --folder Migration --dry-run --skip-duplicates
psono-cli completions bash > psono-cli.bash
```

`run` passes secrets directly to the child environment. Exports and import
files contain plaintext secrets; protect them accordingly.

## Development

Run `just check` for formatting, Clippy, and tests. The test gate tries Blaze
when available and falls back to Cargo if Blaze fails. Use `just test-blaze`
or `just test-cargo` to select a runner, or `just build` for a release build.

Licensed under the [MIT License](LICENSE).
