# Interactive Authentication, Session Management, and Multi-Profile Support
Accepted: 2026-12-04

## Problem

`psono-cli` currently authenticates exclusively through stateless API key credentials supplied via CLI flags, environment variables, or `--credentials-stdin`. While stateless API key auth fits non-interactive pipelines, interactive CLI users cannot log in with a standard Psono username and master password, complete MFA challenges, manage multiple servers/accounts via named profiles, or inspect server metadata and health before authenticating. Requiring an API key for every operation also prevents users from bootstrapping or administering a server where no API key has been created yet.

## Proposal

Add first-class interactive authentication, encrypted local session persistence, named profiles, and server diagnostics while keeping stateless API key authentication intact and zero-disk-footprint when used.

1. **Named profiles and configuration (`config`)**:
   - Store non-secret profile metadata (`server_url`, `username`, `no_proxy`, default profile) in the platform config directory (`$XDG_CONFIG_HOME/psono-cli/config.toml` on Linux, `~/Library/Application Support/psono-cli/config.toml` on macOS).
   - Support global `--profile <name>` (and `PSONO_PROFILE`) across all commands.
   - Subcommands: `config show`, `config set <key> <value>`, `config profile list|use|remove`.
2. **Standard user login and MFA (`login`, `logout`, `whoami`, `status`)**:
   - Implement Psono's full user authentication flow: `POST /authentication/prelogin/` (scrypt parameter discovery) -> client-side scrypt `authkey` derivation -> NaCl `SalsaBox` `POST /authentication/login/` -> optional MFA verification (`ga-verify` for TOTP, `yubikey-otp-verify` for YubiKey OTP, with clear error messaging for unsupported browser-only WebAuthn flows) -> `POST /authentication/activate-token/`.
   - Persist active session material (`token`, `session_secret_key`, `user_secret_key`, `user_private_key`, expiry) in an encrypted session file (`0600`) or OS keyring when available, never writing the master password to disk.
   - `logout` revokes the server token (`POST /authentication/logout/`) and wipes local session state.
   - `whoami` and `status` display the active profile, auth mode (API key vs. user session), server URL, and session validity.
3. **Server inspection (`server info`, `server healthcheck`)**:
   - Query `GET /info/` (version, public key, auth methods, web client URL) and `GET /healthcheck/` without requiring credentials, supporting `--json`.
4. **Precedence contract**:
   - Explicit stateless API key inputs (`--credentials-stdin`, CLI flags, `PSONO_CREDENTIALS_JSON`, `PSONO_API_KEY_*`) always take precedence over saved user sessions so automation scripts are never affected by interactive login state.

## Alternatives

- **API-key-only CLI**: Simpler, but forces users to log into the web client first to mint an API key and blocks interactive workflows like bootstrapping, rotating keys, or using MFA-protected personal accounts.
- **Plaintext session file under `~/.config`**: Avoids keyring/encryption complexity, but leaves live session keys and `user_secret_key` readable in plaintext on disk, violating password-manager security expectations.
- **Background daemon (like `rbw-agent`)**: Keeps keys in memory across invocations without touching disk, but adds significant cross-platform IPC/socket lifecycle complexity in v1; can be revisited later as a separate optimization proposal if session unlock latency becomes an issue.

## Acceptance criteria

- `psono-cli server info --server-url <url>` and `psono-cli server healthcheck --server-url <url>` succeed without credentials and support `--json`.
- `psono-cli login` completes prelogin, scrypt authkey derivation, login, optional TOTP MFA, and token activation against both a mock HTTP server test suite and a live Psono server.
- `psono-cli status` and `psono-cli whoami` report the active profile and expiry; `psono-cli logout` revokes the token and removes local session state.
- Stateless API key authentication (`--credentials-stdin` / env vars) continues to pass all existing tests without reading or creating any config/session file.
- `just fmt-check`, `just lint`, and `cargo test` pass with zero warnings.

## Risks

- **Local session key protection**: Storing encrypted session state requires a clear security boundary (OS keyring with explicit fallback warning or user-prompted unlock); mishandling fallback could degrade to weak obfuscation.
- **WebAuthn/FIDO2-only accounts**: Native terminal CLI cannot easily perform browser WebAuthn ceremonies without platform CTAP2/HID bindings; those accounts must receive a clear, actionable message rather than a cryptic error.

## Checklist

- [x] Wave 1: Add `config` module, profile schema, `--profile` flag, and `server info` / `server healthcheck` commands.
- [x] Wave 1: Implement scrypt key derivation (`authkey` and `encrypt_secret` key derivation) and unit tests matching Psono server vectors.
- [x] Wave 2: Implement `login`, MFA (`ga-verify`, `yubikey-otp-verify`), `activate-token`, `logout`, `status`, and `whoami`.
- [x] Wave 2: Implement secure session storage (OS keyring + explicit encrypted fallback) with zero-secret logging guarantees.
- [x] Wave 3: Add mock HTTP integration tests for user login, TOTP MFA, multi-profile precedence, and update `README.md` / `docs/reference/`.

## Result

Shipped in commit `666b4fe`. Implemented named profiles (`src/profiles.rs`), interactive scrypt + NaCl user login with TOTP/YubiKey MFA (`src/auth.rs`), encrypted local session storage (`src/session.rs`), `server info` / `server healthcheck`, and `docs/reference/profiles-and-sessions.md`. Verified with `just fmt-check`, `just lint`, and `cargo test` (27 passed: 20 unit + 7 mock HTTP integration tests). Local session storage uses a pure-Rust encrypted session + `0600` key file rather than a native OS keyring crate to keep cross-compilation zero-C-dependency.
