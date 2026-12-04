# Process Env Injection, Vault Import/Export, and CLI Ergonomics
Accepted: 2026-12-04

## Problem

Several quality-of-life and automation capabilities expected from a modern password manager CLI are missing or rough in the initial baseline:
1. Users cannot inject secrets directly into a child process environment (`run -- <cmd>`) without intermediate shell variables.
2. There is no CLI-native `export` or `import` workflow for backups or migrating from Bitwarden/Psono JSON exports.
3. Piping `list` or `search` into tools like `head` currently emits `Error: Broken pipe (os error 32)` instead of exiting cleanly.
4. Shell completions (`bash`, `zsh`, `fish`) are not generated, and `just test` fails inside seccomp-restricted containers where `blaze test` hits `os error 22` on build scripts.

## Proposal

Polish CLI ergonomics and add process-level secret injection and vault import/export.

1. **Process secret injection (`run`)**:
   - `psono-cli run [--env-secret <target>] [--map VAR=<target>[:<field>]] -- <command> [args...]`: load key-value pairs from Psono `environment_variables` entries or mapped secret fields directly into the child process environment (never writing `.env` files to disk) and forward the child's exit code.
2. **Import and export (`export`, `import`)**:
   - `export --format psono-json [--folder <path>] [--output <file>]`: export decrypted vault entries (with explicit warning about plaintext output and `0600` file creation when `--output` is used).
   - `import --format bitwarden-json|psono-json <file> [--folder <dest>] [--dry-run]`: import entries into a target folder with `--dry-run` preview and duplicate detection.
3. **CLI polish and shell completions**:
   - Handle `std::io::ErrorKind::BrokenPipe` cleanly across all stdout writers (exit `0` silently).
   - Add `psono-cli completions <bash|zsh|fish>` using `clap_complete`.
   - Standardize `--json` output envelopes and exit codes (document in `docs/reference/cli.md`).
4. **Resilient `just test` gate**:
   - Update `justfile` so `just test` runs `blaze test` when available and healthy, with a clean fallback or explicit `just test-blaze` / `just test-cargo` split so seccomp-restricted containers do not block `just check`.

## Alternatives

- **Require shell command substitution (`FOO=$(psono-cli get ...)`) instead of `run`**: Works for single secrets, but scales poorly when injecting 10+ environment variables and risks leaking secrets into parent shell state.
- **Drop `blaze` from `justfile` entirely**: Loses fast incremental testing on native workstations where `blaze` runs without seccomp restrictions; keeping `blaze` supported while handling container fallback preserves speed everywhere.

## Acceptance criteria

- `psono-cli run --env-secret <target> -- env` injects all key-value pairs into the child process and preserves child exit status.
- `psono-cli list | head -n 1` exits with status `0` and zero stderr output.
- `psono-cli completions bash|zsh|fish` emits valid completion scripts.
- `psono-cli export` and `psono-cli import --dry-run` pass round-trip tests for Psono JSON and Bitwarden JSON fixtures.
- `just check` passes cleanly both natively and inside seccomp-restricted containers.

## Risks

- **Plaintext exposure in `export`**: Exporting plaintext credentials to stdout or disk is inherently sensitive; require explicit user invocation and create output files with `0600` permissions on Unix.
- **Bitwarden JSON schema drift**: Bitwarden export schemas evolve (e.g., passkey/custom fields); log skipped unsupported fields clearly during `--dry-run` and actual import.

## Checklist

- [x] Wave 1: Fix `BrokenPipe` handling globally, add `clap_complete` `completions` subcommand, and make `just test` resilient in seccomp containers.
- [x] Wave 2: Implement `run` subcommand (`--env-secret` and `--map`) with integration tests.
- [x] Wave 2: Implement `export` and `import` (`psono-json` and `bitwarden-json`, including `--dry-run`) with fixture tests.
- [x] Wave 3: Document CLI reference (`docs/reference/cli.md`) and update `README.md`.

## Result

Shipped in commit `e56a200`. Added `run` child-process env injection (`src/automation.rs`), Psono/Bitwarden JSON export & import (`src/transfer.rs`), shell completions (`bash`/`zsh`/`fish`), silent `BrokenPipe` handling, resilient `just test` fallback, and `docs/reference/cli.md`. Verified with `just check` (46 passed: 30 unit + 16 integration).
