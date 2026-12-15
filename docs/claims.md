# Claim Ledger

Every public number in `README.md`, `ROADMAP.md`, and `docs/` must appear here with a source and a verdict. If a claim is not measured, it is a **target**, not a claim.

The original audit used `dev@f48aa87` on 2026-11-29. Line references below are historical. Some README examples now live in the [user manual](USER_MANUAL.md).

Verdicts:

- **PROVEN** — measured in the repo, reproducible.
- **UNPROVEN** — no measurement exists.
- **FALSE** — contradicted by a measurement.
- **OVERCLAIM** — true in a narrow sense, misleading as stated.
- **STALE** — docs disagree with the current state.
- **TARGET** — aspirational, explicitly not a claim.

---

## Retired or qualified

| # | Claim | Where it appeared | Evidence | Verdict | Action taken |
|---|---|---|---|---|---|
| 1 | "98%" / ">98.4%" token reduction | `README.md` 50, 76, 116, 329, 350, 359; `docs/README.md` 18; `docs/explanation/architecture.md` 83; `docs/tutorials/quickstart.md` 193; `src/ether/mcp/server.py` 91; `docs/benchmarks/README.md` 67 | Historical S7 scorecards passed while reporting **0.0%**. The [archived action measurements](benchmarks/README.md#archived-action-payload-measurements) show that token counts vary by action. | **UNPROVEN** | The general claim remains retired. The archived comparison provides partial evidence for #31. |
| 2 | "Sub-millisecond" vector search | `README.md` 49, 101; `docs/explanation/architecture.md` 80; `docs/benchmarks/README.md` 11 | `docs/benchmarks/README.md` 17 measures **4.40 ms** for 384-dim k-NN. | **FALSE** | Replaced with "low-millisecond". |
| 3 | "100% feature and schema parity" CLI ↔ MCP | `README.md` 345 | The [CLI and MCP inventory](#cli-and-mcp-inventory) verifies differences in exposed operations and response formats. | **FALSE** | README describes shared finding schemas and links to the verified inventory (#58). |
| 4 | "100% containment" of SSRF/IMDS | `README.md` 347, 360 | `SAFE` inspects argv tokens (`gateway/gate.py`); network namespaces are opt-in (`config.py:privilege_use_netns`). DNS rebinding, redirects, proxies, and tool-internal resolution are out of scope. | **OVERCLAIM** | Qualified as a guardrail; tracked in #27 and #50. |
| 5 | "100% test coverage" | `ROADMAP.md` 53 | Actual: **77.0%** branch coverage (543 tests: unit + integration + security, 2026-11-29). | **FALSE** | Removed with the roadmap rewrite. |
| 6 | "Full regression suite under 10 seconds" | `ROADMAP.md` 886 | Actual: **64 s** for 551 tests (`pytest tests/ -q`, 2026-11-29). | **FALSE** | Removed with the roadmap rewrite. |
| 7 | "2,266.4 upserts/sec" | `README.md` 352 | Runs 4–6 measured 1,787–1,912/s; the 2026-11-29 probe measured 4,032/s @ 1k and 4,317/s @ 10k. Throughput is hardware- and batch-dependent. | **STALE** | Replaced with "1,800+ measured". |
| 8 | "10,000+ coroutines under 150 MB" | `ROADMAP.md` 93, 874 | No reproducible benchmark in the repo. | **UNPROVEN** | Moved to a target; tracked in #43. |
| 9 | "50,000+ tokens per scan" | `README.md` 27; `docs/benchmarks/README.md` 66; `docs/how-to/agent-telemetry-mcp.md` 10 | Illustrative order of magnitude; no cited run. | **UNPROVEN** | Removed the number; raw output is no longer quantified. |
| 10 | "20x write throughput" from batching | `docs/explanation/database.md` 363 | No benchmark in the repo. | **UNPROVEN** | Removed the multiplier. |
| 11 | ">90% compression ratio" on ANSI logs | `ROADMAP.md` 315 | No measurement. | **UNPROVEN** | Removed with the roadmap rewrite. |
| 12 | "630 hostile stream invocations" | `README.md` 361 | The fuzz matrix is 36 adapters × 18 streams = **648**. | **STALE** | Corrected to 648. |
| 12a | "Zero-Token Diffs" | `README.md`; `docs/`; `src/ether/` docstrings | The measured diff was **1,801–1,877 B** against **36 B** of raw output, so it is neither zero-token nor smaller. | **FALSE** | Renamed to "graph delta" / "set-theoretic diff"; tracked in #44. |

## Proven, with scope

| # | Claim | Where it appears | Evidence | Verdict | Scope |
|---|---|---|---|---|---|
| 13 | 36 registered adapters | `README.md` 166, 370; `docs/benchmarks/README.md` 85 | 36 `tools/*/manifest.toml` files. | **PROVEN** | Count only; per-adapter quality varies. |
| 14 | 18 MCP tools | `README.md`; `docs/benchmarks/README.md` 85 | The [CLI and MCP inventory](#cli-and-mcp-inventory) records the runtime tool list. | **PROVEN** | Count only. |
| 15 | 648 hostile streams, 0% crash | `docs/benchmarks/README.md` 55; `README.md` 361 | `tests/unit/test_parsers/test_fuzz_all_adapters.py` (36 × 18). | **PROVEN** | Parser crash resilience only. |
| 16 | 0.366 MB RSS delta under a 15 MB flood | `README.md` 352; `docs/benchmarks/README.md` 40 | Benchmark suite. | **PROVEN** | Log buffer only. |
| 17 | "<10 MB per active job" | `README.md` 44, 71, 92, 326; `docs/explanation/architecture.md` 71, 147 | Ring buffer is byte-bounded (2 MB / 5,000 chunks); benchmark 40. | **PROVEN** | Log buffer only. Projected graph queries (`query_nodes_projected`) are bounded and indexed (1.41 ms p95 at 100k nodes); full-session exports assemble paginated results in memory. |
| 18 | 100% headless | `README.md` 321; `AGENTS.md` | Tier 0 AST gate; no Textual/curses imports. | **PROVEN** | No UI code. |
| 19 | 100% idempotent graph ingestion | `README.md` 364 | PIK property tests; `WriteQueue` ownership test. | **PROVEN** | PIK merge semantics. |
| 20 | 100% verifiable audit chain | `README.md` 363 | Ed25519 seal + tamper tests (`tests/security/test_adversarial_boundaries.py`). | **PROVEN** | Hash-chain integrity. |
| 21 | CLI p50 under 2 s | `docs/benchmarks/README.md` 15 | p50 1,300 ms, p95 1,904 ms. | **PROVEN** | Local, warm cache. |

## M1 evidence review

| Claim | Verdict | Evidence and limits |
|---|---|---|
| 15 top-level CLI commands and 18 MCP tools | PROVEN | Counted the parser choices and the in-memory server inventory. The client protocol method `list_tools()` enumerates operations. The Ether operation for discovery is `search_tools`. |
| S7 saves at least 80% of graph snapshot bytes | PROVEN for the synthetic fixture | [S7](../tests/benchmarks/test_s7_diff_payload.py) compares the same graph fields. The gate rejects a full snapshot and the historical regressions. It does not measure tokenizer output. |
| Three-way token reduction on real actions | UNPROVEN | A read-only review of five local report databases found 14 Nmap and 21 Nuclei action rows. None retained both separate stdout and populated findings JSON. The [archived comparison](benchmarks/README.md#archived-action-payload-measurements) uses stored output and graph delta only. [#31](https://github.com/h45-labs/ether/issues/31) stays open. |
| Latency, throughput, memory and import figures in the [benchmark tables](benchmarks/README.md) and graph scaling figures in the [roadmap](../ROADMAP.md) | UNPROVEN as current guarantees | Historical observations for the workloads shown. Thresholds are targets. Compare repeated runs under equivalent conditions before generalizing. |
| Historical security case counts and field observations | UNPROVEN outside the recorded fixtures | The [security verification matrix](SECURITY.md#verification) defines the current controls. Independent containment review remains open. |

## CLI and MCP inventory

The inventory comes from walking the `argparse` command tree returned by `build_parser()` in `src/ether/cli/router.py` and calling `list_tools()` on the server returned by `create_mcp_server()` in `src/ether/mcp/server.py` with an in-memory `GraphStore`. This checks command and tool registration. The table groups operations by purpose.

| Purpose | CLI | Registered MCP tools |
|---|---|---|
| Adapter discovery | `tool list`, `tool search`, `tool info` | `search_tools`, `get_tool_info` |
| Action lifecycle | `run`, `pipeline`, `kill`, `ps` | `execute_tool`, `execute_pipeline`, `abort_action` |
| Sessions and audit | `session list`, `session create`, `session verify-audit`, `session close`, `session use` | `manage_session` (list, create, info), `verify_session_audit` |
| Graph queries | `graph list-nodes`, `graph tree`, `graph search` | `query_graph`, `inspect_entity`, `search_findings_semantic` |
| Graph storage | `graph prune`, `graph export`, `graph import` | — |
| Graph analytics | `graph belief`, `graph attack-path`, `graph blast-radius`, `graph crown-jewels` | `get_deception_report`, `get_attack_path`, `get_blast_radius`, `get_crown_jewels` |
| Telemetry | `telemetry snapshot`, `telemetry diff`, `telemetry health` | `get_telemetry_snapshot`, `get_diff` |
| Drift | `drift export-baseline`, `drift audit` | `audit_drift` |
| Logs and reports | `logs`, `report` | `read_action_log` |
| Local administration | `doctor`, `config show`, `config path`, `config init`, `status`, `mcp` | — |

Finding schemas are shared across the interfaces. Each interface defines its own inputs and output envelope. For example, `graph list-nodes --json` returns a list, while `query_graph` returns an object containing `session_id` and `nodes`. Session pinning, sealing, and graph archive management are CLI operations. MCP includes dedicated entity inspection and supports session inspection through `manage_session`.

## Targets (not claims)

| # | Target | Milestone | Status |
|---|---|---|---|
| 22 | 100k nodes; p95 query < 100 ms; diff < 250 ms; snapshot < 1 s; RSS Δ < 50 MB | M2 ([#25](https://github.com/h45-labs/ether/issues/25)) | Measured on `dev@1374be6` (`--enforce --gate target`, paired tempfile, 1 warmup, 3 samples): baseline 100k ingest p50 2,085.4/s, RSS Δ 9.66 MiB, query p95 1.41 ms, diff p95 94.13 ms, snapshot p95 734.15 ms (constrained 100k: 4,198.1/s, RSS Δ 0.03 MiB, query 1.39 ms, diff 97.43 ms, snapshot 683.93 ms). Calibrated CI gate (`--gate ci`) enforced in `.github/workflows/graph-scale.yml`. |
| 23 | ≥ 60% measured token reduction on `nmap -sV` | M3 ([#26](https://github.com/h45-labs/ether/issues/26)) | One [archived action](benchmarks/README.md#archived-action-payload-measurements) used 4.3% more tokens for the diff than for stored output. The target remains unverified with standalone stdout and findings. |
| 24 | 0 cross-tenant leaks under the adversarial escape suite | M4 ([#27](https://github.com/h45-labs/ether/issues/27)) | Not measured. `SAFE` is currently a guardrail. |

---

## How to update this ledger

1. Add the claim with its exact file and line.
2. Link the measurement (benchmark, test, or report).
3. Assign one verdict.
4. If the verdict is not **PROVEN**, either qualify the public wording or remove the claim.

The docs gate (`scripts/check_docs_claims.py`) fails CI when retired phrases reappear in public docs. Remediation work is tracked in GitHub Issues; the milestone epics are [#24](https://github.com/h45-labs/ether/issues/24) through [#29](https://github.com/h45-labs/ether/issues/29).
