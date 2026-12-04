# AGENTS.md

Documentation follows the `docs-engineering` skill; `docs/README.md` maps where each kind of document lives.

## Commands

- Format check: `just fmt-check`
- Lint: `just lint`
- Test: `just test` (or `just test-cargo`)
- Full gate: `just check`
- Release build: `just build`
- Local install: `just install`

## Constraints

- Keep the toolchain pinned to `rust-toolchain.toml` (`1.100.0`) and Rust edition `2024`.
- Keep cryptography and TLS pure-Rust (no system OpenSSL or libsodium runtime dependency).
- Never print secrets, API keys, passwords, or decrypted payloads in logs, error messages, or test output.
- Implement non-trivial changes only after the corresponding proposal in `docs/proposals/proposed/` has an `Accepted: YYYY-MM-DD` line.
