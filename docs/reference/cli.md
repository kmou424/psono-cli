# CLI reference

Run `psono-cli <command> --help` for the command's argument syntax and accepted
values. `-h`/`--help` displays help, `help` accepts a subcommand path, and
`-V`/`--version` displays the CLI version.

## Global options and authentication

The global options are `--profile`, `--server-url`, `--no-proxy`,
`--credentials-stdin`, `--api-key-id`, `--api-key-private-key`, and
`--api-key-secret-key`, plus the [cache options](#api-key-cache).

Vault commands use API key authentication when any API key input is present;
incomplete or invalid credentials do not fall back to a saved session.
`--server-url` alone is not an API key input. The order for each credential
is:

1. Command-line flags.
2. JSON from `--credentials-stdin`.
3. JSON from `PSONO_CREDENTIALS_JSON`.
4. Individual variables: `PSONO_SERVER_URL`, `PSONO_API_KEY_ID`,
   `PSONO_API_KEY_PRIVATE_KEY`, and `PSONO_API_KEY_SECRET_KEY`.

The JSON keys are `server_url`, `api_key_id`, `api_key_private_key`, and
`api_key_secret_key`. The keys are each 32 bytes in hex. Prefer stdin to putting
secrets on the command line. API key authentication does not read profiles or
sessions. `--no-proxy` or `PSONO_NO_PROXY=1` disables proxies.

Without API key inputs, vault commands use the unexpired session on the active
profile. See [profiles and sessions](profiles-and-sessions.md) for the order of
profile, account URL, and account proxy settings. Diagnostics do not
authenticate. `generate`, `completions`, and `run` without injection flags do
not require authentication or contact a server.

## Read entries

| Command | Result |
|---|---|
| `list [--folder <prefix>] [--json]` | Entries whose folder paths start with the prefix, or all entries. |
| `search <query> [--json]` | Entries matching a case-insensitive substring in their names, URL filters, or folder paths. |
| `tree [--folder <prefix>] [--depth <n>] [--json]` | Folder and share tree with item counts. `--depth 0` prints only the selected roots. |
| `get <target> [-f/--field <field>]` | One field, defaulting to `password`. `json` returns the decrypted field object. |
| `bearer <target>` | The password prefixed with `Bearer `. |
| `totp <target>` | A current one-time code from a Base32 secret or `otpauth://totp/` URI. |

A target selects a secret ID or an unambiguous, case-insensitive name. Besides
`password` and `json`, field selectors are `username`, `url`, `notes`, `totp`
(raw value), `public_key`, `private_key`, and `env:<KEY>` (case-sensitive).
Passkey reads expose metadata only. Treat decrypted output as sensitive.

## API-key cache

`list`, `search`, `tree`, `get`, `bearer`, `totp`, and `run` with secret
injection use the cache in API-key mode. A full hit makes no HTTP requests.
Index refreshes retain cached secrets whose ID and entry type still match.
Missing targets get one live index refresh before the command reports that
they do not exist. `run` resolves all targets against the same index
before fetching secrets. Account-session commands do not access this cache.

- `--cache-ttl <DURATION>` or `PSONO_CACHE_TTL` controls the lifetime of the
  index and each secret, measured from the time each was fetched. The
  default is `24h`. Use a whole number of seconds or a whole number
  followed by `s`, `m`, `h`, or `d`. In online mode, a timestamp more
  than 60 seconds ahead of the local clock is treated as expired.
- `--no-cache`, `PSONO_NO_CACHE=1` or `true`, or a TTL of zero disables
  automatic cached reads and population. Explicit cache commands still
  operate, and vault mutations still attempt to invalidate the current
  key's cache. A failed invalidation is reported even if the server
  mutation succeeded.
- `--offline` requires API key credentials and uses only cached data,
  ignoring expiry. It errors if the requested index, entry, or secret is
  missing or the cache cannot be decrypted. It cannot be used with
  disabled caching, `sync`, exports, vault mutations, or other live
  commands.
- `sync [--full] [--json]` refreshes the index, prunes deleted secrets,
  and re-fetches retained secrets. `--full` fetches every indexed secret.
- `cache status [--json]` shows cache metadata without contacting the server.
  An invalid or undecryptable cache, including a file larger than 64 MiB,
  produces an error; an online read or `sync` can rebuild it.
- `cache clear [--all]` removes the current key's cache file or, with
  `--all`, all psono-cli cache files without requiring credentials.
  `--all` recognizes only cache and lock names with a 32-character
  lowercase hexadecimal stem. Lock files remain so concurrent readers
  and writers keep using the same lock.

Set `PSONO_CACHE_DIR` to change the cache directory. By default it is
`psono-cli` in the platform user cache directory (`$XDG_CACHE_HOME` or
`~/.cache` on Linux, `~/Library/Caches` on macOS). Files are scoped by
canonical server URL and API key ID; the two key credentials are needed
to decrypt each file. On Unix, the directory and files must be private to
the owner. Do not put copies of the cache and its credentials together in
backups.

## Change entries and folders

| Command | Action |
|---|---|
| `create <type> --name <name> [--folder <path>] [--json]` | Create an entry in the given folder or at `/`. |
| `edit <target> [--name <name>] [--json]` | Update an entry's supplied fields. |
| `move <target> --to <path>` | Move an active entry. |
| `delete <target> [--permanent]` | Trash an entry or permanently remove its link. |
| `restore <target>` | Restore a trashed entry. |
| `folder create <path>` | Create missing path segments. |
| `folder rename <path> <new-name>` | Rename a folder. |
| `folder move <path> --to <path>` | Move a folder within the same datastore or share. |
| `folder delete <path> [--recursive]` | Remove an empty folder or hide a non-empty subtree without removing its entry links. |

Entry types are `website_password`, `application_password`, `note`, `totp`,
`environment_variables`, `ssh_key`, and `credit_card`. Passkeys cannot be
created, edited, or deleted, but can be moved between folders.
`create` and `edit` accept type-specific fields via `--username`, `--password`,
`--url`, `--urlfilter`, `--notes`, `--totp`, repeated `--env KEY=VALUE`,
`--public-key`, and `--private-key`. `--generate` supplies a password and
conflicts with `--password`. Prefer `--from-json <path>` or `--from-json -`
(stdin) to passing field values in arguments. `--from-json -` and
`--credentials-stdin` cannot share stdin. An `env` JSON field contains an array
of `{"key": "...", "value": "..."}` pairs. Credit card fields `number`, `name`
(cardholder), `cvc`, `valid_through`, and `pin` are JSON strings.

## Share and delegate access

| Command | Action |
|---|---|
| `share list [--pending] [--json]` | List shares and pending invitations, or only pending invitations. |
| `share create <path>` | Convert a folder or entry into a share. |
| `share grant <share-id> --user <user> [--read[=true\|false]] [--write] [--grant] [--expires <timestamp>]` | Invite a user with the selected rights and optional RFC 3339 expiry. |
| `share accept <share-right-id> [--mount <name>]` | Accept and mount an invitation. |
| `share decline <share-right-id>` | Decline an invitation. |
| `share revoke <share-right-id>` | Revoke a right. |
| `api-key list [--json]` | List API keys without their credentials. |
| `api-key create --title <title> [--read[=true\|false]] [--write] [--restrict-to-secrets] [--allow-insecure] [--json]` | Create an API key and print its credentials once. |
| `api-key delete <api-key-id>` | Delete an API key. |
| `api-key secret list <api-key-id> [--json]` | List an API key's secret bindings. |
| `api-key secret add <api-key-id> <secret-target>` | Bind an entry to an API key. |
| `api-key secret remove <api-key-secret-id>` | Remove a binding. |

Vault writes require write access to the affected datastore or share. If a
share migration or save fails, inspect the share and links before retrying.
Treat created API key credentials as secrets.

## Account and server commands

| Command | Action |
|---|---|
| `login [--username <user>] [--password-stdin] [--totp <code>] [--yubikey-otp <code>]` | Sign in to an account and save a local encrypted session. Use terminal prompts to keep secrets out of arguments. |
| `logout` | Revoke the saved session and clear its local files. |
| `status [--json]`, `whoami [--json]` | Show local authentication state without validating credentials remotely. |
| `config show [--json]` | Show configuration. |
| `config set <key> <value>` | Set `server_url`, `username`, `no_proxy`, or `default_profile`. |
| `config profile list [--json]` | List configured profiles and identify the active one. |
| `config profile use <name>` | Set an existing profile as the default. |
| `config profile remove <name>` | Remove a profile that has no saved session. |
| `server info [--json]` | Show server information. |
| `server healthcheck [--json]` | Show the diagnostic body and indicate HTTP failure with a nonzero exit code. |

## Automation and transfer

- `generate [--length <n>] [--count <n>] [--no-upper] [--no-lower]
  [--no-digits] [--symbols] [--no-ambiguous]` prints one random password per
  line. The defaults are one password and 24 characters.
- `completions <bash|zsh|fish>` prints a completion script for the selected
  shell.
- `run [--env-secret <target>]... [--map VAR=<target>[:<field>]]...
  -- <command> [args...]` launches a child with inherited streams and
  environment. `--env-secret` loads every pair from an `environment_variables`
  entry. `--map` accepts the `get` field selectors except `json` and defaults
  to `password`. Use a secret ID if a target name contains `:`. Later
  environment entries override earlier ones; explicit mappings override all
  `--env-secret` values, and later mappings override earlier mappings. No
  `.env` file is written. Only run commands you trust with the injected
  values. With `--credentials-stdin`, credentials consume stdin before the
  child starts.
- `export --format psono-json [--folder <prefix>] [--output <file>]`
  exports active entries and folders whose paths match the same prefix as
  `list`, preserving their hierarchy. It writes **plaintext** JSON to
  stdout, or atomically creates a new file (`0600` on Unix) and prints a count
  to stderr. An existing file is not overwritten. The top-level object
  contains `folders` and `items`; each folder has `name`, nested `folders`,
  and `items`. Items contain `name`, `type`, and decrypted Psono fields.
  Passkeys contain metadata only and are not restorable.
- `import --format <bitwarden-json|psono-json> <file> [--folder <dest>]
  [--dry-run] [--skip-duplicates]` imports plaintext JSON under `/` by
  default. A destination path prefixes source paths. Bitwarden logins and
  secure notes become website passwords and notes. The first URI becomes
  the URL; additional URIs appear in notes. Unsupported types, passkeys, and
  custom fields are counted in the summary. `--skip-duplicates` compares
  trimmed, lowercased names and a SHA-256 digest of the username and password
  against active entries in the accessible vault and earlier input items.
  Missing credentials compare as empty strings. `--dry-run` calculates
  counts using vault reads only. Writes are not transactional; inspect the
  destination after an import error before retrying.

## JSON output and exit status

When supported, `--json` writes a single JSON value followed by a newline,
with no success or error envelope. Diagnostics go to stderr. Do not assume a
complete value on write failure. `get --field json`, stdout exports, and
import summaries emit JSON without a `--json` flag.

| Command | Top-level JSON shape |
|---|---|
| `list`, `search` | Array of entries: `name`, `secret_id`, `type`, `path`, `urlfilter`, optional `metadata`. |
| `tree` | Array of nodes: `name`, `path`, `share`, `item_count`, `children`. |
| `sync` | Object with `entries`, `secrets_cached`, `full`, `synced_at` (RFC 3339), and `elapsed_ms`. |
| `cache status` | Object with `exists`, `path`, `size_bytes`, `synced_at` (RFC 3339 or `null`), `entries`, `secrets_cached`, `ttl_seconds`, and `fresh`. |
| `create`, `edit` | Object with `secret_id`. |
| `share list` | Array of share-right objects. |
| `api-key list`, `api-key secret list` | Arrays of keys and bindings, respectively. |
| `api-key create` | Credential object using the API key input keys. |
| `status`, `whoami` | Object with `profile`, `auth_mode`, `server_url`, `username`, `expires_at`, `active`. Unavailable optional values are `null`; expiry is RFC 3339. |
| `config show`, `config profile list` | Configuration object and array of profile summaries, respectively. |
| `server info`, `server healthcheck` | Server information or diagnostic JSON, as applicable. An unhealthy check can emit a body before failing. |
| `import` | Object with `dry_run`, `folders_to_create`, `items_to_create`, `folders_created`, `items_created`, `skipped_duplicates`, `skipped_unsupported_types`, and `skipped_unsupported_fields`. The last two are count objects keyed by category. |

Exit status is `0` for success (including a closed stdout pipe, without a
diagnostic), `1` for an operational error, and `2` for invalid CLI syntax.
After launch, `run` returns the child exit code or, on Unix, terminates with
the child's signal. The child controls its own output and pipe behavior.
