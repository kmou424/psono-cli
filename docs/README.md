# Documentation Map

This project uses the `docs-engineering` two-layer layout (current documents vs. dated frozen records).

| Path | Role | Layer |
|---|---|---|
| `README.md` | One-screen project overview, installation, and quick start | current |
| `AGENTS.md` | Repository entry commands and binding contributor/agent constraints | current |
| `docs/design/` | Architecture and protocol design documents | current |
| `docs/reference/` | CLI command contract, configuration schema, and exit codes | current |
| `docs/guides/` | Step-by-step usage, troubleshooting, and release procedures | current |
| `docs/adr/` | Numbered Architecture Decision Records (`NNNN-slug.md`) | current |
| `docs/proposals/proposed/` | Open change proposals awaiting acceptance or implementation | record |
| `docs/proposals/implemented/` | Shipped proposals (frozen, ending with `## Result`) | record |
| `docs/proposals/archived/` | Declined or superseded proposals (`Rejected:` or `Replaced by:`) | record |
| `docs/research/` | Dated protocol or dependency investigations | record |

- Language: English across all tracked documentation.
- Workspace scratch: `.scratch/` (gitignored; never cited from tracked documents).
