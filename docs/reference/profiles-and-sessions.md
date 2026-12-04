# Profiles and sessions

## Configuration

The configuration directory is `$XDG_CONFIG_HOME/psono-cli` on Linux
(`~/.config/psono-cli` by default) and `~/Library/Application Support/psono-cli`
on macOS. Set `PSONO_CONFIG_DIR` to use a different directory.

`config.toml` holds non-secret profile settings. `default_profile` is optional;
each entry under `profiles` has a `server_url` and may have a `username` and
`no_proxy` Boolean. Profile names use lowercase ASCII letters, digits,
hyphens, and underscores. They start with a letter or digit and have at most
64 characters.

- `config show [--json]` prints the configuration.
- `config set server_url <url>` sets the active profile's URL, creating the
  profile if needed. Set `username` or `no_proxy` after setting the URL.
- `config profile list [--json]` lists configured profiles and marks the active
  one. `config profile use <name>` and `config set default_profile <name>` set
  the default to an existing profile.
- `config profile remove <name>` removes a profile and clears the default if
  it points to that profile. Log out of the profile first if it has a session.

Profile selection uses `--profile`, then `PSONO_PROFILE`, then `default_profile`,
then `default`. `login` resolves the URL from `--server-url`, `PSONO_SERVER_URL`,
or the selected profile and resolves the username from `--username` or the
profile. Use HTTPS for real accounts. `--no-proxy`, `PSONO_NO_PROXY=1`, or
`no_proxy = true` disables proxies for account commands. For credential-free
diagnostics, `server info` and `server healthcheck` use the active profile when
no URL is supplied by flag or environment. An explicit URL lets diagnostics
run without accessing local configuration. An unhealthy check prints the
server's diagnostic response and exits unsuccessfully.

## Authentication

Vault commands use explicit API key inputs if any are provided, including
partial or invalid inputs. They do not fall back to a saved session or read
profile settings in that case. `--server-url` alone does not select API key
authentication. Without API key inputs, vault commands use the unexpired
session for the active profile. The session stays bound to the URL where you
signed in; changing profile settings does not move its token to another server.

`status` and `whoami` support `--json` and report profile, auth mode, server URL,
username, expiry, and active state. They describe local state and do not verify
the credentials remotely. Username and expiry are unavailable for API keys.

`logout` attempts to revoke the token on the server and removes the local
session and key. If server revocation fails, use the web client to revoke the
session if it remains active.

## Session files

The encrypted session is in `sessions/<profile>.session` next to its random
encryption key in `sessions/<profile>.key`. On Unix both files are accessible
only to their owner (`0600`) and the session directory is private (`0700`).
The master password is not stored.

This is file-based protection, not an OS keyring. Anyone who can read both
files can decrypt the session and access its credentials. Exclude `sessions/`
from backups and synchronization, and log out on shared machines.
