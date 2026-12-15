# Ether Mechanical Performance Benchmarks & Operational Limits

> **Environment:** Linux 7.2.15-1-omarchy (x86_64) | **Python:** 3.12.12 | **Storage:** SQLite 3.45+ WAL mode with `sqlite-vec`

These tables record historical runs. The environment, sample sizes and comparison baselines matter when interpreting them. See the [claims ledger](../claims.md) for the limits of the evidence.

Run `.venv/bin/python tests/benchmarks/runner.py --check` to evaluate local thresholds without modifying this record. Add `--output-dir` with a temporary directory to save a separate report. Running the generator without either option replaces the report in this directory.

---

## 1. Execution & Query Latencies

Measures end-to-end command latency, database query overhead, and low-millisecond vector similarity search in production-configured sessions.

| Benchmark / Operation | Metric / Percentile | Target / Ceiling | Status |
| :--- | :--- | :--- | :---: |
| **CLI Command Execution (`ether run`)** | **p50: 1,300.34 ms** \| **p95: 1,903.75 ms** | Sub-2s responsive execution | **PASS** |
| **GraphStore Bulk Finding Query** | **16.45 ms** (2,000 nodes queried) | $\le$ 500 ms | **PASS** |
| **Vector k-NN Search (`sqlite-vec`)** | **4.40 ms** (384-dim cosine distance, top-5) | $\le$ 50 ms (Zero network egress) | **PASS** |

---

## 2. High-Concurrency Storage & Write Throughput

Measures SQLite WAL ingestion throughput, exact-ownership transactional batch coalescing via `WriteQueue`, and schema normalization under load.

| Benchmark / Subsystem | Measured Rate | Operational Guarantee | Status |
| :--- | :--- | :--- | :---: |
| **Concurrent WAL Ingestion** | **1,800–2,300 upserts/sec** (run-dependent; 2,266.4/s on 2026-11-23, 1,787–1,912/s on runs 4–6) | $\ge$ 1,200 entities/sec hard floor | **PASS** |
| **Batch Ingestion Throughput** | **3,171.5 entities/sec** (2,000 nodes in 0.63s) | $\ge$ 2,000 entities/sec | **PASS** |
| **Streaming Output Spooling** | **206,169 lines/sec** (10,000 lines in 0.048s) | $\ge$ 50,000 lines/sec (64KB chunks) | **PASS** |
| **Schema Normalization & PIK Hashing** | **47,159 findings/sec** (10,000 models in 0.21s) | Deterministic SHA-256 generation | **PASS** |

---

## 3. Memory Boundedness & Resource Limits

Validates process isolation, ring buffer caps, and strict heap boundedness under high-volume streaming scans.

| Benchmark / Load Condition | Traced RAM Delta | Hard Enforcement Cap | Status |
| :--- | :--- | :--- | :---: |
| **Chaos Stream Flood (15MB noisy stream)** | **0.366 MB RSS Delta** (prior baseline 0.368 MB) | Strict ceiling: < 10.0 MB per active job | **PASS** |
| **High-Throughput Spooler Buffer** | **1.497 MB** ring buffer across 100,000 lines (26.49 MB disk spool) | Bounded ring buffer (`maxlen=5000`) | **PASS** |
| **SQLite In-Memory Engine State** | **Passes `PRAGMA integrity_check`** | Zero database corruption or lock timeouts | **PASS** |

---

## 4. Security Boundary & Isolation Invariants

Evaluates engine-level security guardrails, policy enforcement, and tamper-evident audit logging.

| Security Seam / Invariant | Verified Capability | Test Verification Method | Status |
| :--- | :--- | :--- | :---: |
| **SSRF & IMDS Blocking (`SAFE` Policy)** | 14/14 adversarial cases blocked: HTTP 302 redirects to `169.254.169.254`, IPv6 equivalents, and hex/octal evasion. DNS rebinding and tool-internal resolution are out of scope; `SAFE` is a guardrail, not a sandbox | Automated adversarial bypass suite | **PASS** |
| **Child Subprocess Secret Scrubbing** | Zero leaked environment secrets (`ETHER_*`, `AWS_*`, `OPENAI_*`, `SSH_*`, lowercase variants) | Inspect active child process `/proc` environment | **PASS** |
| **Prompt Injection Boundary** | Neutralizes unescaped closing tags (`</untrusted_scan_output>` $\to$ `<\/untrusted_scan_output>`) | Structural XML sandbox fuzzing | **PASS** |
| **Adversarial Stream Crash Resilience** | 0.00% crash rate across 648 hostile input streams (36 adapters $\times$ 18 streams: broken ANSI, null bytes, truncated JSON, 20K floods) | Universal parser fuzzing matrix | **PASS** |
| **Forensic Audit Integrity** | 100% detection of 1-byte log tampering; sealed sessions enforce `PermissionError` immutability | SHA-256 block hash chaining & gzip compaction | **PASS** |

---

## 5. AI Telemetry & Token Economics

Measures LLM context efficiency and data volume reduction achieved by Ether's differential telemetry.

| Telemetry Stream | Data Volume / Payload | Context Efficiency Impact |
| :--- | :--- | :--- |
| **Raw Terminal Stream** | Uncapped raw text | Context window saturation, prompt injection vulnerability |
| **Ether Set-Theoretic Diff ($\Delta = S_{t+1} \setminus S_t$)** | Unchanged state is not resent | Diff payload is measured per run; token savings are a target, not a claim (see [claims](../claims.md)) |

### S7 graph delta payload gate

Run `uv run pytest -q -rP tests/benchmarks/test_s7_diff_payload.py` from the repository root.
CI runs this benchmark on pull requests to `dev` and `main`.

The fixture loads 32 synthetic finding nodes into an in-memory graph, updates one node, and adds
another. It compares the UTF-8 byte size of the complete action diff with a compact JSON snapshot
of all 33 nodes using the same finding fields. The diff must contain both changes and be at least
80% smaller than the snapshot. The negative control sends the full snapshot and must fail the
same threshold at 0% reduction.

This measures incremental graph payload size on a fixed workload. The archived Run 4 and Run 6
S7 scorecards measured against tool output and awarded full credit while reporting 0.0% reduction.
The original scorecard generator is absent from the available checkout. The tracked test above is
the current CI gate. Its 80% threshold applies to the full graph snapshot comparison. The same
gate also rejects the byte counts from both archived scorecards and a 79.9% reduction.

### Archived action payload measurements

These counts come from four completed actions in the same archived AWS evaluation. The database
retains the captured action output and the saved action JSON contains its graph delta. The stored
output comes from the session's output history, which lacks a standalone stdout stream. The event
rows also lack a standalone findings JSON payload, including for actions with a nonzero findings
count. The table therefore covers two payloads. It excludes MCP transport framing and prompt text.

| Saved action | Reported findings | Stored output (bytes / tokens) | Graph delta (bytes / tokens) | Token change |
|---|---:|---:|---:|---:|
| Nmap service detection | 5 | 1,853 / 667 | 1,732 / 696 | 4.3% more |
| Nuclei exposure sample A | 7 | 127,941 / 46,561 | 2,787 / 1,004 | 97.8% fewer |
| Nuclei exposure sample B | 8 | 163,266 / 56,071 | 3,341 / 1,242 | 97.8% fewer |
| Nuclei fast sample | 0 | 0 / 0 | 309 / 107 | — |

An empty output has no percentage baseline. These results apply to the saved actions and the
`cl100k_base` tokenizer. See the [claims ledger](../claims.md) for the status of the general
token-reduction claim.

Run the following with the original archive mounted locally. It opens SQLite in read-only mode
and prints aggregate counts. The measurement used Linux, Python 3.12.12, and `tiktoken` 0.12.0.

```bash
REPORTS="$PWD/reports/live/aws/run_6agents" \
  uv run --isolated --no-project --python 3.12.12 --with 'tiktoken==0.12.0' python - <<'PY'
import json
import os
import sqlite3
from pathlib import Path

import tiktoken

root = Path(os.environ["REPORTS"]).resolve()
encoder = tiktoken.get_encoding("cl100k_base")
names = ("nmap_sv.json", "nuclei_80_exposure.json", "nuclei_8080_exposure.json", "nuclei_80_fast.json")

with sqlite3.connect((root / "ether.db").as_uri() + "?mode=ro", uri=True) as db:
    for name in names:
        (path,) = root.rglob(name)
        action = json.loads(path.read_bytes())
        assert action["status"] == "completed"
        (row,) = db.execute(
            "SELECT action_payload, result_payload, finding_json FROM event_log "
            "WHERE json_valid(action_payload) AND json_extract(action_payload,'$.action_id')=?",
            (action["action_id"],),
        ).fetchall()
        request, result, findings = map(json.loads, row)
        if name == "nmap_sv.json":
            assert "-sV" in str(request["params"])
        output = result["output"]
        assert "[Log truncated for database storage" not in output
        delta = json.dumps(action["diff"], separators=(",", ":"))
        counts = [(len(s.encode("utf-8")), len(encoder.encode_ordinary(s))) for s in (output, delta)]
        before, after = (pair[1] for pair in counts)
        savings = round(100 * (before - after) / before, 1) if before else None
        print(name, action["findings_count"], type(findings).__name__, len(findings), counts, savings)
PY
```

---

## 6. Cold-Start Import Speeds & Packaging

Measures isolated subprocess cold-start latency across core modules and standalone wheel verification. Target ceiling: < 1,200 ms per module.

| Module | Description | Cold-Start Latency | Status |
| :--- | :--- | :---: | :---: |
| `ether` | Core Package Top-Level | 281.5 ms | **PASS** |
| `ether.core.executor` | Process Supervisor & Spooler | 292.4 ms | **PASS** |
| `ether.core.session` | Execution Session Manager | 291.3 ms | **PASS** |
| `ether.graph.store` | Deterministic GraphStore Engine | 287.1 ms | **PASS** |
| `ether.gateway.gate` | ActionGateway & Policy Engine | 284.4 ms | **PASS** |
| `ether.schemas.base` | Base Finding & PIK Substrate | 290.4 ms | **PASS** |
| `ether.mcp.server` | Native MCP Server (Stdio/SSE) | 1,012.8 ms | **PASS** |

**Packaging Isolation:** Standalone wheel build (`ether_core-0.1.3-py3-none-any.whl`) installs cleanly and executes outside the git checkout (`CWD=/tmp`), exposing 36 registered tool adapters, bundled fallback wordlists, and an 18-tool / 1-resource / 2-prompt MCP `stdio` surface (`ether mcp`).

---

## 7. Historical field observations (AWS and VPN)

These observations apply only to the archived environment. They do not establish current support or typical performance.

Verified across live AWS EC2 dual-posture targets (`GatePolicy.SAFE` and `GatePolicy.UNRESTRICTED`) and a live TryHackMe target (`10.48.157.67` over `tun0` in `GatePolicy.UNRESTRICTED`):
- **Live AWS Dual-Posture (`SAFE` & `UNRESTRICTED`):**
  - **Blind `GatePolicy.SAFE` (`16.179.220.153` vs `13.211.171.71`):** Discovered exposed vs. hardened postures using `nmap --profile fast`, `http_probe`, `ffuf --profile fast`, and `nuclei --profile deep`, persisting 14 nodes / 30 edges on the vulnerable target (OWASP Juice Shop `:80` + `gunicorn/19.9.0` `:8080`) vs. 5 nodes / 4 edges on the hardened `nginx` baseline.
  - **`GatePolicy.UNRESTRICTED` (`16.178.229.204` vs `32.236.190.178`):** Executed `nmap --script` NSE probes, `ffuf`, `http_probe`, `nuclei`, `ether report -s <SESSION_ID>`, and `ether session verify-audit` with deterministic graph deduplication and same-origin `anchored_identity` disambiguation (ADR 0018).
- **Live VPN Cyber Range (`10.48.157.67` over `tun0`, `GatePolicy.UNRESTRICTED`):**
  - `nmap` top-1000 connect sweep (`--min-rate 500 -Pn`) completed in `1.20s` over `tun0`, discovering 5 open TCP ports (`22`, `53`, `7777`, `7778`, `8443`) and persisting `network.host` and `network.service` nodes.
  - `http_probe` fingerprinted HTTP services (`nginx/1.28.2` CyberChef on `:7777`, `nginx/1.29.5` Reverse Shell Generator on `:7778` with SHA-256 favicon hash), wrapped HTML body previews in `<untrusted_scan_output>` tags, and enforced `verify_tls=True` against self-signed TLS on `:8443`.
  - `ffuf` executed 136 directory probes in `<1s` using bundled fallback wordlists; `GraphStore` deduplicated all findings into 12 PIK nodes, 9 edges, and 36 event-log rows.
- **Observed Operational Constraints (tracked in `ROADMAP.md`):**
  - The historical bundle verification issue was resolved. First-party adapters now use `tools/bundle_lock.json` in strict mode.
  - `nmap -sV --top-ports 1000` over VPN exceeded the default `120.0s` timeout and returned `status="running", findings_count=0` until split into fast port discovery + targeted `-sV -p ...`.
  - `tls_probe` connected to port `443` regardless of `--flags "-p 8443"`.
  - `http_probe` rejected self-signed TLS on `:8443` even when `--policy unrestricted` and `--flags "-k"` were passed.
