# Ether — Agent Directives & Repo Standards

Inherits the Workspace Baseline ([`~/workspace/AGENTS.md`](file:///home/harsh/workspace/AGENTS.md)). This file specifies only **Ether-specific** invariants, seams, and verification gates.

## 1. Identity & Core Invariants
**Ether** is a headless, reactive process supervisor, AST validator, and deterministic graph telemetry engine for cybersecurity tooling and autonomous agents.
- **Strict Headless Invariant:** Ether contains zero UI code, zero Textual imports, and zero presentation widgets.
- **Smart Adapter / Simple Core:** Pluggable tool adapters (`tools/<name>/`) encapsulate CLI argument construction, binary discovery, and stream parsing into normalized Pydantic `BaseFinding` schemas.
- **Deterministic State Machine:** Discovered entities are indexed via deterministic SHA-256 Primary Identity Keys (PIK) into an immutable, event-sourced SQLite graph.

## 2. Context & Knowledge Pointers
- **What next?** Read live [#133](https://github.com/h45-labs/ether/issues/133) and the issue workflow below. Check open P0s and release blockers, then the index’s ordered ready leaves. Verify native blockers, recent comments, assignees, linked changes and local work before recommending one issue. Separate outstanding verification from implementation. Skip deferred #64 work unless scheduled. Give the issue link, reason, first action and completion evidence. Flag stale or inaccessible status.
- **Downstream compatibility.** Follow [#204](https://github.com/h45-labs/ether/issues/204) for the consumer contract and [#205](https://github.com/h45-labs/ether/issues/205) for the wheel proof. Check the candidate and linked dependencies before recommending the handoff.
- **Issue work:** Use [.agents/skills/ether-implement/SKILL.md](.agents/skills/ether-implement/SKILL.md) for a specific issue. Read [.agents/knowledge/issue-workflow.md](.agents/knowledge/issue-workflow.md) for dependencies, recovery and closure. Start at [#133](https://github.com/h45-labs/ether/issues/133).
- **Accepted design vs current behavior:** Read [the decision map](docs/planning-decisions.md) for target contracts. Verify the integrated code before claiming support. Old public syntax may change with its consumers. Preserve frozen contracts, evidence and identity.
- **Disclosed Knowledge Pointers:**
  - For caller identity, authorization or termination read [.agents/knowledge/execution.md](.agents/knowledge/execution.md).
  - For capture, interpretation, provenance or retention read [.agents/knowledge/evidence.md](.agents/knowledge/evidence.md).
  - For CLI, SDK, MCP or response budgets read [.agents/knowledge/interfaces.md](.agents/knowledge/interfaces.md).
  - For acceptance evidence, measurements and milestone exits read [.agents/knowledge/verification.md](.agents/knowledge/verification.md).
  - *For quantitative latency, CI variance, and OIDC release thresholds:* read `.agents/knowledge/invariants.md`.
  - *For SSRF blocklists, env scrubbing, and sandboxing:* read `.agents/knowledge/security.md`.
  - *For GraphStore, write queue, and SQLite PRAGMAs:* read `.agents/knowledge/storage.md`.
  - *For known pitfalls to avoid:* read `.agents/knowledge/anti-patterns.md`.

## 3. Layer DAG & Deep Modules
Dependencies flow strictly downward:
```
Headless Interfaces (SDK / CLI / MCP Server: ether/__init__.py, ether/sdk.py, ether/cli/, ether/mcp/)
  ↓
Gateways & Policy (ether/gateway/gate.py, scope.py, preflight.py)
  ↓
Core Process Supervision & Execution (ether/core/session.py, executor.py, sandbox.py)
  ↓
State & Graph Storage (ether/graph/store.py, write_queue.py, vector_index.py, timeline.py)
  ↓
Pluggable Tool Adapters & Registry (ether/registry/registry.py, assets.py, wordlists.py, tools/*)
  ↓
Normalized Schemas & Primitives (ether/schemas/*, ether/common/forensic_log.py, secure_memory.py)
```
Keep `ExecutionSession`, `ActionGateway`, `GraphStore`, and `ToolRegistry` as deep modules with private internals (`_active_processes`, `_sessions`, connection pools) encapsulated.

## 4. Concurrency, Streaming & Security Seams
- **High-Throughput Spooling:** Stream raw tool output to `data/logs/{action_id}.log` via `LogSpooler` (64KB buffering) and bound in-memory session logs to `collections.deque(maxlen=5000)` (<10MB RAM/job). Yield with `await asyncio.sleep(0.01)` in tight stream reader loops.
- **Env Scrubbing:** Run `sanitize_subprocess_env()` on all child processes to strip `ETHER_*`, LLM keys, `AWS_*`, `GITHUB_*`, `VAULT_TOKEN`, and SSH keys.
- **Policy Seam (`GatePolicy`):**
  - `GatePolicy.SAFE` (default for public/educational consumers): blocks cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`), enforces CIDR scope, and restricts `!` shell commands to manual users.
  - `GatePolicy.UNRESTRICTED`: bypasses destination firewall and allows raw PTY pass-through for authorized red-team workstations.
- **Prompt & File Boundaries:** Wrap untrusted scanner output via `sanitize_untrusted_output()` (`<untrusted_scan_output>...</untrusted_scan_output>` with closing-tag escaping), create sensitive state atomically via `atomic_create_file()` (`0o600` files, `0o700` dirs), and enforce `PermissionError` on mutations to `closed = 1` sessions.

## 5. Data Modeling & SQLite Hardening
- Inherit findings from `BaseFinding` (`ether.schemas.base`); compute deterministic SHA-256 node IDs from `(schema_type + sorted_pik)`.
- Upsert idempotently (merge attributes, auto-wire `parent_id` and `associations`) and append all actions/results to `event_log`.
- Use 100% parameterized SQL (`?`) with `PRAGMA foreign_keys = ON;`, `PRAGMA journal_mode = WAL;`, and `busy_timeout = 5000`.

## 6. Verification Gates & Hermetic Tests
Run from `oss/ether` using `.venv/bin/` before every push (matches CI):
- **Lint, Format & Types:** `.venv/bin/ruff check .`, `.venv/bin/ruff format --check .`, `.venv/bin/mypy src/ether`
- **Tiered Pytest Matrix:**
  - `.venv/bin/pytest -m tier0`: AST invariants & Hypothesis properties (`tests/unit/test_properties.py`, <2s).
  - `.venv/bin/pytest -m fast`: Fast in-memory process, graph, and gateway tests (<5s).
  - `.venv/bin/pytest -m fuzz`: Universal adapter fuzzing (`tests/unit/test_parsers/test_fuzz_all_adapters.py`).
- **Hermetic Isolation:** Use `GraphStore(":memory:")` and temp fixture dirs; never touch `~/.ether` or any personal data directory in tests.

## 7. Tiered File Protection Policy
| Tier | Category | Files | Policy |
| :--- | :--- | :--- | :--- |
| **Tier 1** | **Frozen Core** | `ether/schemas/base.py`, `ether/graph/{store,write_queue,vector_index}.py`, `ether/common/{canonicalize,forensic_log}.py`, `ether/registry/registry.py`, `ether/paths.py` | Foundational infrastructure. Zero breaking contract changes without architectural review. |
| **Tier 2** | **Review Required** | `tools/*/adapter.py`, `ether/schemas/*.py`, `ether/core/{executor,session}.py`, `ether/gateway/{gate,scope,preflight}.py` | Core runtime and normalization. Require full regression testing for backward compatibility. |
| **Tier 3** | **Free to Change** | `docs/`, `scripts/`, `tests/`, `ROADMAP.md` | Developer guides, tests, and operational scripts. |
