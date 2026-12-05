# Encrypted API-Key Sync Cache
Accepted: 2026-12-06

## Problem

Independent API-key invocations repeatedly authenticate and load the vault index. Automation cannot use an already-fetched secret when the server is unreachable.

## Proposal

Cache the vault index and fetched secrets on disk only in API-key mode. Derive the encryption key from both API key credentials and scope the cache to the canonical server URL and API key ID. Do not store server session material. Serialize refreshes and invalidations per key using a file lock and publish encrypted files atomically.

Use a default 24-hour TTL with independent index and secret timestamps. Provide `--offline`, `--no-cache`, `--cache-ttl`, `sync [--full]`, and `cache status|clear`. Keep writes and exports live and invalidate the current key's cache after successful mutations.

## Alternatives

- A background process would add service lifecycle and IPC requirements to stateless automation.
- Caching server sessions would retain live authentication material on disk without making offline secret reads possible.
- A single TTL timestamp would either prematurely expire individual secrets or extend the lifetime of values that have not been refreshed.

## Acceptance criteria

- Warm reads make no HTTP requests; concurrent cold reads share one index load.
- Online reads recover from corrupt cache content; offline reads use only cached data and report missing or invalid data.
- Tests cover key isolation, permissions, freshness, target retry, synchronization, invalidation, user-session isolation, and cache management.
- The implementation adds no Cargo dependencies and passes formatting, lint, and tests.

## Risks

Offline reads can return stale values, including values deleted or revoked remotely. The cache protects data at rest against an observer without the API key credentials; an observer who gains both credentials can decrypt a copy.

## Result

Implemented the API-key-only cache, local status and clearing, offline reads, and hot-only or full synchronization. Enabled the existing `serde_json` depth feature for authenticated snapshots that contain deep vault trees; the dependency set is unchanged. Local mock HTTP tests verify freshness, recovery, invalidation, and singleflight across five concurrent processes.
