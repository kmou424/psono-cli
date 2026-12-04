# Full Vault Write Support: Secret CRUD, All Entry Types, Folders, and Password Generation
Accepted: 2026-12-04

## Problem

`psono-cli` currently supports read-only traversal and retrieval (`list`, `search`, `get`, `bearer`, `totp`). Users cannot create, edit, move, or delete secrets, cannot manage folders or view the vault hierarchy as a tree, cannot generate strong passwords from the CLI, and have limited typed support for Psono entry types beyond `website_password`, `application_password`, `note`, and `totp`.

## Proposal

Extend `psono-cli` into a full read/write vault client supporting all Psono entry types, folder management, safe datastore/share updates, and built-in password generation.

1. **Full entry type coverage**:
   - Model and support `website_password`, `application_password`, `note`, `totp`, `environment_variables`, `ssh_key`, `credit_card`, and read-only metadata for `passkey`.
   - Extend `get` to inspect all relevant fields per type (including individual keys inside `environment_variables` via `-f env:<KEY>` or `--key <KEY>`).
2. **Secret CRUD (`create`, `edit`, `move`, `delete`, `restore`)**:
   - `create <type> --name <name> [--folder <path>] [...]`: create encrypted secret (`PUT /secret/`) linked to either the target datastore or parent share (`parent_datastore_id` / `parent_share_id`), then update the containing datastore/share tree.
   - `edit <target> [...]`: fetch, decrypt, patch specified fields, re-encrypt, and `POST /secret/` (updating datastore/share item metadata if title or `urlfilter` changes).
   - `move <target> --to <folder>`: relocate an item across folders, automatically calling `POST /secret/link/` when crossing datastore/share boundaries.
   - `delete <target> [--permanent]` and `restore <target>`: mark items deleted in the tree (trash) by default, with explicit `--permanent` confirmation flag for hard removal.
3. **Folder management and hierarchy (`folder`, `tree`)**:
   - `tree [--folder <path>] [--depth <n>] [--json]`: render a clean tree view of folders, share boundaries, and item counts.
   - `folder create <path>`, `folder rename <path> <new-name>`, `folder move <path> --to <dest>`, `folder delete <path> [--recursive]`.
4. **Password generator (`generate`)**:
   - Cryptographically secure offline generator (`rand_core::OsRng`) with configurable length, character classes (upper/lower/digits/symbols, ambiguous-char exclusion), and optional `--save` integration with `create`/`edit`.
5. **Write safety**:
   - Respect read-only API keys cleanly (fail fast with a clear permission error before mutating local state).
   - Refuse ambiguous targets by name; require exact `secret_id` when multiple items share a name.

## Alternatives

- **Raw JSON editing only (`edit --json`)**: Reduces CLI flag surface, but makes everyday operations (creating a login, rotating a password, adding an env var) tedious and error-prone. Supporting structured flags alongside `--from-json` gives both ergonomics and full power.
- **In-place mutation without link migration**: Moving an item between a datastore folder and a shared folder without calling `POST /secret/link/` silently breaks share permissions for recipients; handling link migration in `move` prevents corrupting share ACLs.

## Acceptance criteria

- All supported Psono entry types can be created, read back, edited, moved across folders (including across datastore <-> share boundaries), soft-deleted, and restored in integration tests.
- `psono-cli tree` renders nested folders and share nodes accurately and supports `--json`.
- `psono-cli generate` produces cryptographically random passwords honoring all length and character-class flags, covered by unit tests.
- Write commands return a clear non-zero error when executed with a read-only API key without corrupting datastore state.
- `just fmt-check`, `just lint`, and `cargo test` pass with zero warnings.

## Risks

- **Concurrent datastore edits**: Psono datastores are encrypted JSON blobs replaced wholesale on `POST /datastore/` or `PUT /share/`. Always fetch-modify-write immediately before saving to minimize lost-update windows.
- **Partial failure between `/secret/` and `/datastore/`**: Creating a secret succeeds before updating the datastore blob; handle errors cleanly and report the created `secret_id` if the subsequent tree write fails.

## Checklist

- [x] Wave 1: Expand entry type schemas (`environment_variables`, `ssh_key`, `credit_card`, `passkey` metadata) and `get` field extraction.
- [x] Wave 1: Implement `generate` subcommand and `tree` view with unit tests.
- [x] Wave 2: Implement `POST /datastore/`, `PUT /share/`, `PUT/POST /secret/`, and `POST /secret/link/` client write primitives.
- [x] Wave 2: Implement `create`, `edit`, `move`, `delete`, `restore`, and `folder` subcommands.
- [x] Wave 3: Add mock HTTP end-to-end tests covering full CRUD, cross-share moves, read-only rejection, and update docs.

## Result

Shipped in commit `7b4b7d5`. Added typed support for all 7 writable Psono entry types plus read-only `passkey` metadata (`src/entry.rs`), offline password generator (`src/generate.rs`), `tree` view and full secret/folder CRUD with cross-container `POST /secret/link/` migration (`src/vault.rs`, `src/client.rs`). Verified with `just fmt-check`, `just lint`, and `cargo test` (37 passed: 30 unit + 7 integration).
