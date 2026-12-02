# ADR 0021 — Canonicalize web.endpoint URLs at the PIK boundary

## Status

Accepted

## Decision

`canonicalize_url` normalizes `web.endpoint` URLs at the Primary Identity Key (PIK) boundary before hashing:

- Lowercases scheme and host, and strips default scheme ports (`:80` for `http`, `:443` for `https`).
- Normalizes an empty root path (`""`) to `"/"` so `http://host` and `http://host/` share a single canonical PIK.
- Collapses consecutive path slashes (`//` → `/`) so trailing-slash concatenation in adapters does not mint duplicate `web.endpoint` nodes.

Normalizing inside `canonicalize_url` (Tier 1 Frozen Core) rather than patching individual Tool Adapters guarantees that every adapter (`http_probe`, `ffuf`, `nuclei`, `nikto`) converges on one `web.endpoint` node per endpoint.

The trade-off is that existing SQLite Entity Graphs containing un-normalized `""` or `//` `web.endpoint` PIKs will not retroactively deduplicate against newly computed PIKs without a separate migration.

## Consequences

- `canonicalize_url` remains idempotent and is covered by Hypothesis property tests.
- Adapters no longer need bespoke root-slash or double-slash deduplication logic to avoid duplicate `web.endpoint` findings.
- Any future schema migration for legacy graphs is tracked separately from this canonicalization contract.
