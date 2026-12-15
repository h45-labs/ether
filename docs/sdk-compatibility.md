# Ether 0.1.5 Public SDK Reference

Reference for embedding Ether programmatically in consumer applications (issue #164).

## Public Entrypoints

Top-level exports from `ether`:

- `Ether`: Asynchronous high-level facade (`Ether.open()`, `search_tools()`, `run()`, `pipeline()`, `query()`, `graph()`, `diff()`, `snapshot()`, `blast_radius()`).
- `GraphStore`: Event-sourced SQLite graph storage (`create_workspace()`, `create_session()`, `upsert_finding()`, `get_all_nodes()`, `get_graph()`, `export_session()`, `import_session()`, `is_session_closed()`, `search_findings()`).
- `GatePolicy`: Execution policy (`GatePolicy.SAFE` default; `GatePolicy.UNRESTRICTED` for authorized workstations).
- `EtherSettings`: Configuration loader (`EtherSettings.load(data_dir=...)`).
- `SessionSealer`: Two-phase atomic session sealing with Ed25519 receipt signing (`seal_session()`, `verify_seal()`).
- `BaseFinding` and `ether.schemas.*`: Normalized finding schemas (`NetworkHost`, `NetworkService`, `CredentialFound`, etc.).
- `ToolRegistry`: Bundled and plugin tool metadata registry.

## In-Process Trust & Policy Model

- `Ether.open(...)` defaults `caller` to `CallerIdentity.local_sdk()` (`InterfaceType.SDK`, `PrincipalType.INTEGRATION`, `is_verified=True`).
- `GatePolicy.SAFE` enforces destination/SSRF blocking (such as `169.254.169.254`) and CIDR scope checks before any subprocess is launched.
- Metadata discovery (`sdk.search_tools()`) reads the bundled/registered tool metadata without spawning external binaries.

## Session Isolation & Persistence

- Workspaces and sessions are isolated by `session_id` in SQLite (`nodes`, `edges`, `event_log`).
- Passing `session_id` to `Ether.open(..., session_id=...)` or per-call (`sdk.query(session_id=...)`, `sdk.graph(session_id=...)`, `sdk.blast_radius(..., session_id=...)`, `sdk.diff(session_id=...)`, `sdk.snapshot(session_id=...)`) scopes reads to that session.
- Closing `Ether.open()` flushes and closes the store; reopening `Ether.open()` against the same `db_path` and `data_dir` recovers all persisted nodes, edges, and timeline state.

## Forensic Sealing & Safe Export

- `SessionSealer(store=..., data_dir=...).seal_session(session_id)` marks the session `CLOSED` and writes a signed Ed25519 receipt verifiable via `SessionSealer.verify_seal(session_id, data_dir=...)`.
- Subsequent writes to a sealed session raise `ether.graph.store.SessionSealedError` (a `PermissionError` subclass), while unsealed sessions remain writable.
- `GraphStore.export_session(session_id, dest_db_path, redact_credentials=True)` writes a credential-redacted SQLite copy to a new destination path and raises `FileExistsError` if `dest_db_path` already exists.

## Optional Index Degradation

- `sqlite-vec` (`vector_index.sqlite_vec_available`) and SQLite FTS5 (`fts_index.fts5_available`) are optional.
- When inactive, `semantic_search()` and `keyword_search()` return `[]`, `search_findings()` reports `degraded=True` with `unavailable_indexes`, and exact/structured reads (`sdk.query()`, `sdk.graph()`, `sdk.blast_radius()`) continue to operate normally.

## Offline Verification

Run the hermetic integration tests and offline synthetic wheel acceptance script:

```bash
.venv/bin/pytest -q tests/integration/test_sdk_compatibility.py
.venv/bin/python -I scripts/smoke_sdk_compatibility.py
```
