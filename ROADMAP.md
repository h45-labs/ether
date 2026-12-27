# Ether Roadmap

> **Last updated:** 2026-12-15 · **Current milestone:** M1 · **Review cadence:** weekly
> **Vision:** [The Substrate Beneath Security Tools](docs/blog/the-substrate.md)
> **Claims:** [docs/claims.md](docs/claims.md) · **Archive:** [docs/archive/roadmap-2026-11.md](docs/archive/roadmap-2026-11.md)

[Start at #133](https://github.com/h45-labs/ether/issues/133) for assignments, dependencies and clusters. This roadmap defines outcomes and evidence for completion. Read the [accepted decisions](docs/planning-decisions.md) and [delivery ADR](docs/adr/0022-issue-driven-delivery.md) for rationale. The [engineering health track](https://github.com/h45-labs/ether/issues/135) handles ongoing maintenance. [Recovery](https://github.com/h45-labs/ether/issues/136) blocks only overlapping changes.

[Integration ownership](docs/adr/0023-integration-ownership.md) defines the scope of official and independently maintained tools. All executable tools require registration. Structured extraction is optional.

| Milestone | Epic | Status |
|---|---|---|
| M1 Truth | [#24](https://github.com/h45-labs/ether/issues/24) | Active |
| M1.5 Execution Contracts | [#134](https://github.com/h45-labs/ether/issues/134) | Parallel with M2 after prerequisites |
| M2 Scale | [#25](https://github.com/h45-labs/ether/issues/25) | Parallel with M1.5 |
| M3 Signal | [#26](https://github.com/h45-labs/ether/issues/26) | Planned |
| M4 Boundary | [#27](https://github.com/h45-labs/ether/issues/27) | Planned |
| M5 Interactive | [#28](https://github.com/h45-labs/ether/issues/28) | Planned |
| M6 Mesh | [#29](https://github.com/h45-labs/ether/issues/29) | Unscheduled |

Unscheduled work mined from the archived roadmap lives in the
[backlog epic #64](https://github.com/h45-labs/ether/issues/64). It is not ordered
and has no milestone until it is scheduled.

---

## What Ether is

Ether is a headless process supervisor and deterministic graph telemetry engine
for security tooling. It spawns tools as pure argument vectors, normalizes their
output into typed findings, indexes them by SHA-256 Primary Identity Keys, and
exposes the result over CLI, Python SDK, and MCP. It contains no UI.

## Historical baseline

Measured **2026-11-29** on `dev@f48aa87`. Reproduce with
`scripts/bench_graph_scale.py`.

| Capability | Result | Verdict |
|---|---|---|
| Test suite | 551 passed, coverage above the 75% gate, 64 s | Meets the gate |
| Adapters | 36 with manifests; fuzz matrix 0 crashes | True |
| MCP surface | 18 tools | True |
| Graph @ 1k nodes | +9.8 MB RSS, load 13 ms, diff 41 ms, snapshot 574 ms | OK |
| Graph @ 10k nodes | +52.0 MB RSS, load 139 ms, diff 425 ms, snapshot 17.4 s | Snapshot is O(N²) |
| Graph @ 50k nodes | Did not finish in 180 s | Unusable |
| Historical payload comparison | 36 B raw vs 1,877 B diff | No token savings established |

The graph numbers are the load-bearing fact in this roadmap. At 10k nodes the
engine already spends 52 MB to answer a query and 17 seconds to produce a
snapshot; at 50k it does not complete. Until that changes, "data-intensive" and
"token-saving" are targets, not descriptions.

---

## M1 — Truth

**Goal:** every public claim is measured or removed, and the benchmark can fail.
**Why now:** the roadmap cannot be trusted while it repeats unmeasured numbers.

**Exit criteria:**
- Every public number has a verdict in [`docs/claims.md`](docs/claims.md).
- The S7 benchmark fails on a deliberate regression.
- Token ROI is measured on real `nmap -sV` and `nuclei` runs.
- The wheel installs beside a conflicting `tools` package.
- The runtime in `src/ether` is independent of host applications.

**Track:** [#24](https://github.com/h45-labs/ether/issues/24)

## M1.5 — Execution Contracts

**Goal** — A request has an attributable caller, predictable outcomes and a discoverable registered interface. [Epic #134](https://github.com/h45-labs/ether/issues/134) owns the work.

**Stage A** covers trusted identity, bounded termination, authorization and exact argument boundaries. A denied request cannot launch. A completed request reports execution, capture, interpretation and persistence separately.

**Stage B** covers registered shorthand, explicit collision handling, side-effect-free help and preview, structured errors and cross-interface verification. Update repository consumers with breaking changes. Preserve evidence, deterministic identity and frozen contracts. General process execution stays deferred.

**Downstream compatibility.** [#204](https://github.com/h45-labs/ether/issues/204) verifies the public operations consumers rely on. Record that evidence in the M1.5 exit review. Then [#205](https://github.com/h45-labs/ether/issues/205) checks a built wheel against a downstream candidate before the consumer completes its migration. The candidate can be tested before it merges.

M2 can proceed alongside this work. M3 can start on available capabilities. Existing security defects take priority independently of the M4 schedule.

## M2 — Scale

**Goal:** the graph is the system of record at 100k nodes.
**Why now:** 10k nodes already costs +52 MB and a 17.4 s snapshot; 50k does not
complete.

**Exit criteria:**
- p95 query < 100 ms, diff < 250 ms, snapshot < 1 s at 100k nodes.
- Ingest >= 2k/s and RSS delta < 50 MB at 100k nodes.
- No full-session loads remain in hot paths.
- Replay reproduces byte-identical canonical logical state, independent of SQLite file layout.
- 10 concurrent sessions show no leakage.

**Track:** [#25](https://github.com/h45-labs/ether/issues/25)

## M3 — Signal

**Goal:** agent diffs are measurably smaller than raw output.
**Why now** — The historical baseline did not establish savings. Measure serialized bytes and tokens separately, including follow-up calls. Preserve correctness and attribution.

**Exit criteria:**
- >= 60% measured reduction on `nmap -sV`.
- <= 8 KB for a 1k-finding session.
- MCP annotations cover every registered operation (18 at baseline).
- No bare exceptions over MCP.
- The agent eval blocks regressions.

**Track:** [#26](https://github.com/h45-labs/ether/issues/26)

## M4 — Boundary

**Goal** — Demonstrate containment independently of input validation. Current `SAFE` checks alone do not establish isolation.

The accepted design uses `restricted` for default validation, `operator` for explicitly authorized local use and `isolated` only with independently verified containment. These are planned names. Until verified, required isolation must fail closed. Address authorization and transport defects immediately.
**Why now:** argv inspection cannot stop DNS rebinding, redirects, proxies, or
tool-internal resolution.

**Exit criteria:**
- Egress is blocked without an explicit allow.
- Quota exhaustion is contained.
- A missing dependency uses an authorized, pinned fallback or fails closed.
- 0 cross-tenant leaks in the escape suite.

**Security note:** this milestone describes controls only. Exploit reproduction
and bypass details belong in a private security advisory, not public issues.

**Track:** [#27](https://github.com/h45-labs/ether/issues/27)

## M5 — Interactive

**Goal:** interactive tools are supervised too.

**Exit criteria:**
- `msfconsole`, `gdb`, and `ssh` work headlessly.
- `.cast` replay is deterministic.
- `kill -9` mid-write recovers via WAL replay.

**Track:** [#28](https://github.com/h45-labs/ether/issues/28)

## M6 — Mesh

**Goal:** many engines, one graph. **Not scheduled.**

**Exit criteria:**
- An ADR is accepted before any M6 work starts.

**Track:** [#29](https://github.com/h45-labs/ether/issues/29)

---

## Delivery and verification

W0 reconciles existing work. [Wave 0.5](https://github.com/h45-labs/ether/issues/190) prioritizes security stabilization across milestones. Start defensive regression coverage and urgent defect reviews in parallel. Enforce the prerequisites of each affected capability before expanding execution. Independent documentation, graph and measurement work can continue. M4 retains ownership of containment evidence.

W1 establishes truth and release integrity. W2–3 cover execution correctness, graph foundations, interfaces and evidence. W4 measures agent outcomes. W5 verifies containment. W6 covers interactive supervision after the lifecycle and containment gates. Native blockers take precedence over waves.

Review [M1](https://github.com/h45-labs/ether/issues/184), [M1.5](https://github.com/h45-labs/ether/issues/185), [M2](https://github.com/h45-labs/ether/issues/186), [M3](https://github.com/h45-labs/ether/issues/187), [M4](https://github.com/h45-labs/ether/issues/188) and [M5](https://github.com/h45-labs/ether/issues/189) against integrated evidence. Record a verdict per outcome and disposition for outstanding work. A target becomes an enforced gate only after its methodology, variance and negative controls are established.

## Non-goals

- No UI, TUI, or presentation code (headless invariant).
- No bundled scanner engines; adapters wrap, never reimplement.
- No new adapters until M2 and M3 exit.
- No pre-written ADRs for unscheduled work.
- No public number that is not in `docs/claims.md`.

## Risks

| Risk | Trigger | Impact | Mitigation |
|---|---|---|---|
| Claim unsupported | External review | Credibility | Claim ledger + falsifiable benchmark |
| `SAFE` mistaken for a sandbox | Multi-tenant use | Security incident | Rename to "guardrail"; M4 egress work |
| Adapter treadmill | Tool releases | Maintenance debt | Core/extended/community tiers |
| Benchmark self-grading | Green score, red reality | False confidence | Negative controls |
| Bus factor | Single maintainer | Stall | ADRs + mechanical gates |
| Scope explosion | New milestone enthusiasm | M2 never ships | Non-goals + milestone gate |

## Claims

Every public number lives in [`docs/claims.md`](docs/claims.md). Open items:
token reduction (unproven; M3), `SAFE` containment (overclaim; M4), documented CLI/MCP
differences (#58), and the retired vector-latency and coverage claims.

## Decisions

ADR 0022 records the active delivery workflow. Mark superseded decisions in their ADR. Record new architecture decisions when the corresponding milestone starts.

## Archive

The pre-2026-12 roadmap is frozen at
[`docs/archive/roadmap-2026-11.md`](docs/archive/roadmap-2026-11.md). Delivered
work lives in [`CHANGELOG.md`](CHANGELOG.md).
