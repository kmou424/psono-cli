# Share and API Key Lifecycle Management
Accepted: 2026-12-04

## Problem

Managing Psono shares (converting folders or items into shares, granting read/write/grant rights to other users, accepting incoming shares, revoking access) and managing API keys (listing, creating restricted or scoped keys, binding secrets, deleting keys) currently requires the web UI or ad-hoc API scripts. A full-featured CLI needs native, auditable commands for both access-control workflows.

## Proposal

Add complete `share` and `api-key` subcommand families implementing Psono's end-to-end encrypted sharing and API key management protocols.

1. **Share management (`share`)**:
   - `share list [--pending] [--json]`: list shares (`GET /share/`) including pending invitations, accepted status, and permission bits (`read`, `write`, `grant`).
   - `share create <folder-or-item>`: convert a datastore folder or item into a Share (`POST /share/`), migrate all descendant `secret_link` entries (`POST /secret/link/`), and replace the datastore node with a share pointer.
   - `share grant <share-id> --user <username> [--read] [--write] [--grant] [--expires <rfc3339>]`: look up recipient public key, asymmetrically encrypt `share_secret_key` with `SalsaBox`, and call `PUT /share/right/`.
   - `share accept <share-right-id> [--mount <folder-name>]`: decrypt incoming share key, re-encrypt symmetrically with `user_secret_key`, call `POST /share/right/accept/`, and mount the share into the user's password datastore.
   - `share decline <share-right-id>` and `share revoke <share-right-id>`: decline pending invitations or revoke granted rights (`DELETE /share/right/`).
2. **API key management (`api-key`)**:
   - `api-key list [--json]`: list existing API keys with titles and permission flags (`read`, `write`, `restrict_to_secrets`, `allow_insecure_access`, etc.).
   - `api-key create --title <name> [--read] [--write] [--restrict-to-secrets] [--json]`: generate Ed25519 + X25519 + symmetric key material locally, encrypt user keys under the API secret key, call `PUT /api-key/`, and output the created credential bundle once (supporting `--json` for direct piping into `age` / `sops` without touching disk).
   - `api-key delete <api-key-id>`: revoke and delete an API key (`DELETE /api-key/`).
   - `api-key secret add|remove|list <api-key-id> [<secret-id>]`: manage secret bindings for `restrict_to_secrets` API keys.

## Alternatives

- **Keep share/API-key administration web-only**: Avoids implementing asymmetric share-right handshakes in the CLI, but leaves teams and power users unable to automate or script least-privilege provisioning cleanly.
- **Direct server-side database manipulation**: Bypasses client-side NaCl encryption and breaks Psono's zero-knowledge trust model; all share and API key operations must remain strictly client-side encrypted over the REST API.

## Acceptance criteria

- `share create` converts a folder into a Share, migrates all nested `secret_link` records, and updates the owner datastore cleanly.
- `share grant` + `share accept` completes an end-to-end two-user encrypted share handshake in mock HTTP integration tests, verifying recipient read-only isolation.
- `api-key create --json` emits a valid credential JSON bundle that immediately works with `psono-cli --credentials-stdin list`, and `api-key delete` revokes it.
- `just fmt-check`, `just lint`, and `cargo test` pass with zero warnings.

## Risks

- **Partial link migration on large shares**: Converting a folder with hundreds of items requires migrating every `secret_link`; failures mid-way must be reported clearly and be safely retryable without duplicating links.
- **Accidental secret exposure on `api-key create`**: The newly created `api_key_private_key` and `api_key_secret_key` are sensitive; document piping directly to an encryption tool and avoid printing them when `--quiet` or file output is used.

## Checklist

- [x] Wave 1: Add Psono `share` and `share/right` client methods and asymmetric share-key encryption/decryption helpers.
- [x] Wave 1: Add `api-key` and `api-key-secret` client methods and local keypair generation.
- [x] Wave 2: Implement `share` (`list`, `create`, `grant`, `accept`, `decline`, `revoke`) and `api-key` (`list`, `create`, `delete`, `secret`) subcommands.
- [x] Wave 3: Add two-user mock HTTP integration tests for full share grant/accept and API key lifecycle, and update docs.

## Result

Shipped in commit `66626a8`. Implemented full end-to-end encrypted share management (`src/share.rs`, including link migration and partial-failure reporting) and API key + secret binding lifecycle (`src/api_key.rs`). Verified with `just fmt-check`, `just lint`, and `cargo test` (41 passed: 30 unit + 11 integration).
