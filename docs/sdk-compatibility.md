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

## Downstream consumer contract

[Issue #204](https://github.com/h45-labs/ether/issues/204) covers the embedding behavior below. The restart contract was tested with the 0.1.5 source at [ae56ad1](https://github.com/h45-labs/ether/commit/ae56ad150cab948fe4388608a901af17fe6ac5d6) on Python 3.12. Earlier builds labeled 0.1.5 can lack this method. The call inventory uses consumer revision `713c457`. The SDK tests run independently of the application.

Pin the tested wheel for integration. Record its digest, Python version, imported package location and consumer revision. An editable installation can retain stale distribution metadata. A lower bound such as `ether-core>=0.1.2` gives no compatibility guarantee. Recheck this contract on each upgrade, especially across changes to [session internals](https://github.com/h45-labs/ether/issues/159) or [preflight](https://github.com/h45-labs/ether/issues/160). [#205](https://github.com/h45-labs/ether/issues/205) requires a separate clean-install check with the actual application.

Use `from ether import Ether, EtherSettings, GatePolicy, SupervisedExecutionService` and `from ether.schemas.power import CallerIdentity, InterfaceType`. The other exports listed above are available for composition. An export alone does not guarantee constructor compatibility, mutable attributes, database layout or every method on that class.

### Mapping existing callers

| Current call or expectation | Supported path and limits | Owner of remaining work |
| --- | --- | --- |
| LearningSession and PowerWorkspaceFacade discover tools and read registry entries | Pass `tools_dir` to `Ether.open`. Each tool needs a manifest and adapter. Use `sdk.search_tools()` for summaries. Discovery alone grants no execution permission. | Consumer owns course recipes, tool order and fallback when learning metadata is absent. Avoid registry entry keys such as `path`. |
| Both construct a verifier and resolve remedies | `sdk.gateway.preflight_verify(name, target, flags)` returns a diagnostic report. Execution repeats validation and authorization. | Consumer owns recipe selection, target suggestions and confirmation of remedies. No stable SDK promise covers direct verifier imports or automatic fixes. |
| Both submit an action with `raw_flags` and a user source label | Use `await sdk.run(name, target, flags=tokens, session_id=sid, caller=identity)`. Preserve token boundaries, repeats and Unicode. A profile precedes explicit flags. Supply a trusted identity at the embedding boundary. | Consumer must replace the legacy key and authorize the actual caller. A source label cannot authenticate one. The supervised service rejects `raw_flags` as `INVALID_ARGUMENT`. |
| LearningSession drains callbacks and awaits a running task. PowerWorkspaceFacade subscribes tabs to output and status. | For plain text, use the shared service below. For background work, retain the returned action ID. Live output is bounded. | Consumer owns its event queue, tab state and rendering. Separate channel callbacks, terminal suspension, task handles, registering jobs and appending buffers are outside this contract. |
| Both cancel work. PowerWorkspaceFacade stops the runner and replaces live stores. | Use `await sdk.abort(action_id)` on the owning instance. A second abort can return `aborted=False`. Exit the async context to stop outstanding work and close the store. | Consumer must open a new context when switching stores. Avoid runner access, mutating live jobs and swapping store references. |
| Session graphs, workspace summaries, event history, notes and checkpoints | Use `sdk.query`, `sdk.graph` and the store operations below. `get_event_log(sid)` includes lifecycle events and excludes closed entries. | Consumer owns aggregation and presentation. `GraphStore.connection()` is unavailable. Database handles, row layout, direct SQL reset and internal change listeners are outside this contract. Create a new session for a fresh attempt. |
| PowerWorkspaceFacade reads a display buffer or log file for evidence | Use the phase results and action evidence checks below. Persist the session and action IDs. | Consumer owns retention and submission. Use `sdk.recover_action_evidence` after reopening. Live job and manifest caches do not survive restart. |

### Streaming and terminal results

Use one supervised session for submission and cancellation. Supply a synchronous, non-blocking callback. Forward chunks into an application queue if rendering is asynchronous.

```python
service = SupervisedExecutionService(
    sdk.gateway, sdk.store, execution_session=sdk.exec_session, default_caller=sdk.caller
)
result = await service.execute_tool(
    tool_name,
    target,
    arguments={"flags": tokens},
    session_id=sdk.session_id,
    chunk_callback=chunks.append,
    wait_timeout_seconds=2,
)
```

- A wait timeout returns `status="running"` with an action ID. The process continues. This is not a terminal result. Use `sdk.exec_session.get_outcome_report(UUID(action_id))` for its terminal phases on the same instance. A missing report is not success.
- Check `is_error` and the phase results before using the count. Unknown tools return `BINARY_MISSING`, unverified callers return `SCOPE_BLOCKED`, and neither launches. Structured service failures carry `code`, `phase`, `correlation_id` and `next_step`. Pre-dispatch failures can lack an action ID.
- A completed formatter can have `findings_count=0` with phase outcomes `completed / complete / none / persisted` for process, capture, interpretation and persistence respectively. Here `none` means zero parsed findings. It cannot distinguish an empty parser from a valid empty result or prove the absence of a condition.
- Read errors and parse errors can also yield zero findings. Check `CAPTURE_FAILED` and `INTERPRETATION_FAILED` respectively. Cancellation can leave capture incomplete. Display history and `include_raw=True` do not guarantee a complete transcript.
- Separate evidence retention defaults off. When permitted, set `settings.storage.capture_evidence = True` before opening. While the instance is live, check both `sdk.exec_session.get_action_evidence_manifest(UUID(action_id))` for completeness and `verify_action_evidence(UUID(action_id))` on the same session for integrity. Missing, truncated or unverified artifacts must remain distinguishable from complete records.

### Recovering retained evidence after restart

Save the action ID string from the result together with the session ID used for execution. Authorize the caller for that session in the host before opening it. Use the original database and data directory. Capture is opt-in at execution time. Reading a retained manifest does not enable further capture.

```python
async with Ether.open(db_path=db_path, data_dir=data_dir, session_id=sid, caller=identity) as sdk:
    manifest = await sdk.recover_action_evidence(action_id, session_id=sid)
    if manifest is None:
        state = "unavailable"
    elif manifest.completeness.complete:
        state = "complete"
    else:
        state = "incomplete"
```

The SDK requires the session used to open this instance and checks the caller's READ permission before lookup. Pass `session_grant` or `request_grant` to narrow access. A different session raises `PermissionError`. Gateway denial raises `ether.ActionValidationError`. Session IDs alone do not establish authority.

The returned `ether.common.evidence.EvidenceManifest` has passed identity, digest and frame checks. A valid manifest can still describe interrupted or partial capture. Missing or expired evidence returns `None`. Invalid identifiers, damaged evidence and unsafe paths raise `ValueError`. Treat read failures as unavailable. Verification checks consistency and cannot authenticate a replacement of both files. Recovery never launches a tool, resumes a job or reconstructs missing output.

## In-Process Trust & Policy Model

- `Ether.open(...)` defaults `caller` to `CallerIdentity.local_sdk()` (`InterfaceType.SDK`, `PrincipalType.INTEGRATION`, `is_verified=True`).
- `GatePolicy.SAFE` enforces destination/SSRF blocking (such as `169.254.169.254`) and CIDR scope checks before any subprocess is launched.
- Metadata discovery (`sdk.search_tools()`) reads the bundled/registered tool metadata without spawning external binaries.

## Session Isolation & Persistence

- Use `sdk.store.create_workspace(name)` and `create_session(workspace_id, name)` to obtain durable identifiers. A session ID selects data. The host must authorize access independently. Direct store methods are trusted in-process operations.
- Passing `session_id` to `Ether.open(..., session_id=...)` or per-call (`sdk.query(session_id=...)`, `sdk.graph(session_id=...)`, `sdk.blast_radius(..., session_id=...)`, `sdk.diff(session_id=...)`, `sdk.snapshot(session_id=...)`) scopes reads to that session.
- Closing `Ether.open()` flushes and closes the store; reopening `Ether.open()` against the same `db_path` and `data_dir` recovers persisted graph data and event history. Use the same session ID for `save_notes(scope, sid, text)` and `get_notes(scope, sid)`. Live jobs and stream subscriptions end with the SDK context.

## Forensic Sealing & Safe Export

- `SessionSealer(store=..., data_dir=...).seal_session(session_id)` marks the session `CLOSED` and writes a signed Ed25519 receipt verifiable via `SessionSealer.verify_seal(session_id, data_dir=...)`.
- Subsequent writes to a sealed session raise `ether.graph.store.SessionSealedError` (a `PermissionError` subclass), while unsealed sessions remain writable.
- `GraphStore.export_session(session_id, dest_db_path, redact_credentials=True)` writes a credential-redacted SQLite copy to a new destination path and raises `FileExistsError` if `dest_db_path` already exists.

## Optional Index Degradation

- `sqlite-vec` (`vector_index.sqlite_vec_available`) and SQLite FTS5 (`fts_index.fts5_available`) are optional.
- When inactive, `semantic_search()` and `keyword_search()` return `[]`, `search_findings()` reports `degraded=True` with `unavailable_indexes`, and exact/structured reads (`sdk.query()`, `sdk.graph()`, `sdk.blast_radius()`) continue to operate normally.

## Offline Verification

Run the contract tests from the checkout. For the wheel check, copy both test files and the smoke script into an isolated directory with the built wheel, pytest and pytest-asyncio installed. Run them there with Python isolated mode to avoid checkout imports.

```bash
.venv/bin/pytest -q tests/integration/test_sdk_compatibility.py tests/integration/test_consumer_contract.py

# From the isolated directory with the wheel environment active
python -I -m pytest -q test_sdk_compatibility.py test_consumer_contract.py
python -I smoke_sdk_compatibility.py
```
