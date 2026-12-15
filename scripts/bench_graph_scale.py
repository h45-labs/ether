#!/usr/bin/env python3
"""Graph scale and low-resource benchmark harness for Ether (#40, #177).

Measures deterministic ingest throughput, resident/peak memory growth, exact
query latency, full-table load latency, action-scoped diff latency/payload,
telemetry snapshot latency/payload, and timeline replay latency across
standardized graph sizes (1k, 10k, 100k; 1M is exploratory only).

Supports paired baseline vs constrained-resource profiles (limited SQLite
memory PRAGMAs and optional FTS5 and vector indexes disabled), advisory vs enforced
threshold evaluation, and negative-control self-checks.

Usage:
    PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py
    PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py --sizes 1000,10000,100000 --profile paired --json
    PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py --negative-control --json
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import platform
import random
import resource
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import ether.graph.search as search_mod  # noqa: E402
import ether.graph.vector_index as vector_index_mod  # noqa: E402
from ether.core.executor import sanitize_subprocess_env  # noqa: E402
from ether.graph.store import GraphStore  # noqa: E402
from ether.graph.telemetry import GraphTelemetryCompiler  # noqa: E402
from ether.schemas.base import BaseFinding  # noqa: E402
from ether.schemas.network import NetworkService  # noqa: E402

STANDARD_SIZES = (1000, 10000, 100000)
EXPLORATORY_SIZES = (1000000,)

# Declared reference baseline (from docs/claims.md and docs/benchmarks/README.md),
# M2 targets (#40), and calibrated CI gates accounting for shared runner variance
# (.agents/knowledge/invariants.md and docs/benchmarks/graph-scale.md).
DECLARED_BASELINE: Dict[str, Any] = {
    "source": "docs/claims.md#targets-not-claims",
    "10k_rss_delta_mb": 52.0,
    "10k_snapshot_seconds": 17.4,
    "ingest_floor_per_sec": 1200.0,
}

M2_TARGETS: Dict[str, Any] = {
    "ingest_per_sec_min": 2000.0,
    "rss_delta_100k_mb_max": 50.0,
    "query_p95_ms_max": 100.0,
    "diff_p95_ms_max": 250.0,
    "snapshot_p95_ms_max": 1000.0,
}

CI_TARGETS: Dict[str, Any] = {
    "ingest_per_sec_min": 1200.0,
    "rss_delta_100k_mb_max": 50.0,
    "query_p95_ms_max": 250.0,
    "diff_p95_ms_max": 500.0,
    "snapshot_p95_ms_max": 1500.0,
}

GATE_PROFILES: Dict[str, Dict[str, Any]] = {
    "target": M2_TARGETS,
    "ci": CI_TARGETS,
}

CONSTRAINED_PRAGMAS = (
    "PRAGMA cache_size = -512",
    "PRAGMA temp_store = FILE",
    "PRAGMA mmap_size = 0",
    "PRAGMA threads = 1",
)


def rss_mb() -> float:
    """Return the current process RSS in MiB (Linux)."""
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def peak_rss_mb() -> float:
    """Return process high-water mark RSS in MiB."""
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    # ru_maxrss is KiB on Linux
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            text=True,
            stderr=subprocess.DEVNULL,
            env=sanitize_subprocess_env(),
        )
        return out.strip()
    except Exception:
        return "unknown"


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="ascii", errors="ignore") as handle:
            for line in handle:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _ram_total_mb() -> Optional[float]:
    try:
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return round(int(line.split()[1]) / 1024.0, 1)
    except OSError:
        pass
    return None


def collect_provenance(
    *,
    seed: int,
    storage: str,
    warmup: int,
    samples: int,
    budget: int,
    profile: str,
) -> Dict[str, Any]:
    """Collect hardware, software, and workload configuration provenance."""
    return {
        "git_commit": _git_commit(),
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version,
        "sqlite_vec_installed": vector_index_mod.sqlite_vec is not None,
        "hardware": {
            "platform": platform.platform(),
            "address_space_limit_bytes": resource.getrlimit(resource.RLIMIT_AS)[0],
            "kernel": platform.release(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "cpu_model": _cpu_model(),
            "ram_total_mb": _ram_total_mb(),
        },
        "workload": {
            "seed": seed,
            "storage": storage,
            "warmup": warmup,
            "samples": samples,
            "budget_tokens": budget,
            "profile": profile,
        },
    }


def _findings(count: int, seed: int) -> List[BaseFinding]:
    """Build `count` deterministic findings with unique PIKs using a fixed seed."""
    rng = random.Random(seed)
    services = ("http", "https", "ssh", "dns", "smtp")
    return [
        NetworkService.create(
            host_ip=f"10.{(i // 60000) % 256}.{(i // 250) % 256}.{(i % 250) + 1}",
            port=(i % 60000) + 1,
            protocol="tcp",
            service_name=services[rng.randrange(len(services))],
        )
        for i in range(count)
    ]


def _summarize_samples(values: List[float]) -> Dict[str, float]:
    """Compute descriptive statistics and variability for repeated samples."""
    ordered = sorted(values)
    n = len(ordered)
    p95_idx = min(n - 1, int(0.95 * (n - 1) + 0.999999)) if n > 1 else 0
    mean_val = statistics.mean(ordered)
    stdev_val = statistics.stdev(ordered) if n > 1 else 0.0
    cv_pct = (stdev_val / mean_val * 100.0) if mean_val > 0 else 0.0
    return {
        "min": round(ordered[0], 3),
        "p50": round(statistics.median(ordered), 3),
        "p95": round(ordered[p95_idx], 3),
        "max": round(ordered[-1], 3),
        "mean": round(mean_val, 3),
        "stdev": round(stdev_val, 3),
        "cv_percent": round(cv_pct, 2),
    }


@contextlib.contextmanager
def _constrained_index_context(enabled: bool) -> Iterator[None]:
    """Disable optional FTS5 and sqlite-vec indexing when running constrained profile."""
    if not enabled:
        yield
        return
    with (
        mock.patch.object(vector_index_mod, "sqlite_vec", None),
        mock.patch.object(search_mod, "FTS5_ENABLED", False),
    ):
        yield


async def _apply_constrained_pragmas(store: GraphStore) -> None:
    """Apply low-memory SQLite PRAGMAs to write and read connections."""
    async with store._get_conn() as write_conn:
        for pragma in CONSTRAINED_PRAGMAS:
            await write_conn.execute(pragma)
    async with store.get_read_conn() as read_conn:
        for pragma in CONSTRAINED_PRAGMAS:
            await read_conn.execute(pragma)


async def _measure_once(
    nodes: int,
    *,
    seed: int,
    budget: int,
    snapshot_timeout: float,
    storage: str,
    constrained: bool,
) -> Dict[str, Any]:
    """Run one isolated measurement pass for a given node count and profile."""
    temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
    db_path = ":memory:"
    if storage == "tempfile":
        temp_dir = tempfile.TemporaryDirectory(prefix="ether-scale-")
        db_path = str(Path(temp_dir.name) / "graph_scale.db")

    store = GraphStore(db_path)
    try:
        with _constrained_index_context(constrained):
            await store.initialize()
            if constrained:
                await _apply_constrained_pragmas(store)

            _, session_id = await store.get_or_create_default_session()
            ws_id = (await store.get_session(session_id) or {}).get("workspace_id")
            if not ws_id:
                ws_id = await store.create_workspace("bench-isolation-ws")
            isolated_session_id = await store.create_session(ws_id, "bench-isolation-check")

            # Each service creates its own deterministic host. Reserve the last pair
            # for the action-scoped diff so the graph contains exactly nodes rows.
            if nodes < 4 or nodes % 2:
                raise ValueError("Graph sizes must be even integers >= 4")
            findings = _findings(nodes // 2 - 1, seed=seed)
            rss_before = rss_mb()
            hwm_before = peak_rss_mb()

            started = time.perf_counter()
            for offset in range(0, len(findings), 1000):
                await store.upsert_findings_batch(
                    session_id, findings[offset : offset + 1000], action_id="bench-ingest"
                )
            ingest_seconds = time.perf_counter() - started
            rss_after_ingest = rss_mb()

            # Extra finding for action-scoped diff
            extra = NetworkService.create(
                host_ip="192.0.2.10", port=443, protocol="tcp", service_name="https"
            )
            node_ids = await store.upsert_findings_batch(
                session_id, [extra], action_id="bench-diff-action"
            )
            action_id = "bench-diff-action"

            # Exact query (indexed schema_type + session_id)
            started = time.perf_counter()
            queried = await store.query_nodes(
                session_id=session_id,
                where={"schema_type": "network.service"},
                projection=("id", "status"),
                limit=100,
                order_by=(("id", "ASC"),),
            )
            query_seconds = time.perf_counter() - started

            # Full-table session load
            started = time.perf_counter()
            loaded = await store.get_all_nodes(session_id)
            load_seconds = time.perf_counter() - started
            rss_after_load = rss_mb()

            # Action-scoped diff
            compiler = GraphTelemetryCompiler(store, session_id)
            started = time.perf_counter()
            diff = await compiler.compute_graph_diff(action_id=action_id)
            diff_seconds = time.perf_counter() - started
            diff_bytes = len(json.dumps(diff).encode("utf-8"))
            # An empty or overly broad result must not win the latency benchmark.
            expected_ids = {row["id"] for row in loaded if row["action_id"] == action_id}
            actual_ids = [row["id"] for row in diff["added_nodes"]]
            diff_matches = (
                diff["session_id"] == session_id
                and diff["action_id"] == action_id
                and node_ids[0] in expected_ids
                and len(actual_ids) == len(expected_ids)
                and set(actual_ids) == expected_ids
                and not diff["updated_nodes"]
            )

            # Telemetry snapshot
            snapshot_seconds: Optional[float]
            snapshot_bytes: Optional[int]
            try:
                started = time.perf_counter()
                snapshot = await asyncio.wait_for(
                    compiler.compile_telemetry_snapshot(max_tokens=budget),
                    timeout=snapshot_timeout,
                )
                snapshot_seconds = time.perf_counter() - started
                snapshot_bytes = len(json.dumps(snapshot).encode("utf-8"))
            except asyncio.TimeoutError:
                snapshot_seconds = None
                snapshot_bytes = None

            # Timeline replay
            await store.log_audit_event(
                session_id, "bench_action", f"Scale benchmark ({nodes} nodes)", "completed"
            )
            started = time.perf_counter()
            replayed = await store.timeline.replay_session_history(session_id)
            replay_seconds = time.perf_counter() - started

            # Explicit degradation check for optional vector index in constrained mode
            semantic_results = await store.semantic_search(session_id, "https service", limit=5)

            exact_fallback = False
            if constrained and queried:
                row_id = queried[0]["id"]
                search = await store.search_findings(session_id, node_id=row_id, limit=1)
                exact_fallback = (
                    search["degraded"]
                    and set(search["unavailable_indexes"]) == {"fts5", "sqlite_vec"}
                    and [r["id"] for r in search["results"]] == [row_id]
                )

            # Equivalence & session isolation checks
            isolated_nodes = await store.get_all_nodes(isolated_session_id)
            integrity_status, _ = await store.check_integrity()
            hwm_after = peak_rss_mb()

            loaded_service_count = sum(
                1 for item in loaded if item.get("schema_type") == "network.service"
            )

            return {
                "nodes": nodes,
                "expected_service_nodes": nodes // 2,
                "loaded_nodes": len(loaded),
                "loaded_service_nodes": loaded_service_count,
                "queried_ids_match": [row["id"] for row in queried]
                == sorted(
                    item["id"] for item in loaded if item["schema_type"] == "network.service"
                )[:100],
                "replay_events": len(replayed),
                "isolated_session_nodes": len(isolated_nodes),
                "integrity": integrity_status,
                "optional_vector_index_enabled": not constrained
                and vector_index_mod.sqlite_vec is not None,
                "semantic_search_count": len(semantic_results),
                "exact_fallback": exact_fallback,
                "ingest_seconds": ingest_seconds,
                "ingest_per_sec": len(findings) / max(ingest_seconds, 1e-9),
                "query_ms": query_seconds * 1000.0,
                "load_ms": load_seconds * 1000.0,
                "diff_matches": diff_matches,
                "diff_ms": diff_seconds * 1000.0,
                "diff_bytes": diff_bytes,
                "snapshot_ms": None if snapshot_seconds is None else snapshot_seconds * 1000.0,
                "snapshot_bytes": snapshot_bytes,
                "replay_ms": replay_seconds * 1000.0,
                "rss_baseline_mb": rss_before,
                "rss_ingest_delta_mb": rss_after_ingest - rss_before,
                "rss_load_delta_mb": rss_after_load - rss_before,
                "peak_rss_delta_mb": max(0.0, hwm_after - hwm_before),
            }
    finally:
        await store.close()
        if temp_dir is not None:
            temp_dir.cleanup()


async def measure_workload(
    nodes: int,
    *,
    seed: int,
    warmup: int,
    samples: int,
    budget: int,
    snapshot_timeout: float,
    storage: str,
    constrained: bool,
) -> Dict[str, Any]:
    """Run warmup + repeated samples and aggregate statistics."""
    for _ in range(max(0, warmup)):
        await _measure_once(
            nodes,
            seed=seed,
            budget=budget,
            snapshot_timeout=snapshot_timeout,
            storage=storage,
            constrained=constrained,
        )

    runs = [
        await _measure_once(
            nodes,
            seed=seed,
            budget=budget,
            snapshot_timeout=snapshot_timeout,
            storage=storage,
            constrained=constrained,
        )
        for _ in range(max(1, samples))
    ]

    snapshot_samples = [r["snapshot_ms"] for r in runs if r["snapshot_ms"] is not None]
    last = runs[-1]
    return {
        "nodes": nodes,
        "profile": "constrained" if constrained else "baseline",
        "exploratory": nodes in EXPLORATORY_SIZES or nodes > max(STANDARD_SIZES),
        "samples": len(runs),
        "equivalence": {
            "expected_service_nodes": last["expected_service_nodes"],
            "loaded_total_nodes": last["loaded_nodes"],
            "loaded_nodes_match": all(
                r["loaded_nodes"] == nodes
                and r["loaded_service_nodes"] == r["expected_service_nodes"]
                for r in runs
            ),
            "diff_matches": all(r["diff_matches"] for r in runs),
            "queried_nodes_match": all(r["queried_ids_match"] for r in runs),
            "session_isolated": all(r["isolated_session_nodes"] == 0 for r in runs),
            "integrity_ok": all(r["integrity"] == "ok" for r in runs),
            "replay_non_empty": all(r["replay_events"] >= 1 for r in runs),
            "exact_without_indexes": all(r["exact_fallback"] for r in runs)
            if constrained
            else None,
            "optional_vector_index_enabled": last["optional_vector_index_enabled"],
            "semantic_search_degraded_empty": (
                all(r["semantic_search_count"] == 0 for r in runs) if constrained else None
            ),
        },
        "ingest_per_sec": _summarize_samples([r["ingest_per_sec"] for r in runs]),
        "query_ms": _summarize_samples([r["query_ms"] for r in runs]),
        "load_ms": _summarize_samples([r["load_ms"] for r in runs]),
        "diff_ms": _summarize_samples([r["diff_ms"] for r in runs]),
        "diff_bytes": last["diff_bytes"],
        "snapshot_ms": (
            _summarize_samples(snapshot_samples) if len(snapshot_samples) == len(runs) else None
        ),
        "snapshot_timed_out": len(snapshot_samples) < len(runs),
        "snapshot_bytes": last["snapshot_bytes"],
        "replay_ms": _summarize_samples([r["replay_ms"] for r in runs]),
        "memory_mb": {
            "rss_baseline": _summarize_samples([r["rss_baseline_mb"] for r in runs]),
            "rss_ingest_delta": _summarize_samples([r["rss_ingest_delta_mb"] for r in runs]),
            "rss_load_delta": _summarize_samples([r["rss_load_delta_mb"] for r in runs]),
            "peak_rss_delta": _summarize_samples([r["peak_rss_delta_mb"] for r in runs]),
        },
    }


def evaluate_thresholds(
    entries: List[Dict[str, Any]], *, enforce: bool = False, gate: str = "target"
) -> Dict[str, Any]:
    """Evaluate benchmark entries against declared M2 targets or calibrated CI gates.

    Exploratory workloads (e.g. 1M nodes) are excluded from standard gate failures.
    """
    if gate not in GATE_PROFILES:
        raise ValueError(f"Unknown gate profile {gate!r}; expected one of {tuple(GATE_PROFILES)}")
    targets = GATE_PROFILES[gate]

    checks: List[Dict[str, Any]] = []
    for entry in entries:
        if entry.get("exploratory"):
            continue
        nodes = entry["nodes"]
        profile = entry.get("profile", "baseline")
        eq = entry.get("equivalence", {})

        # Correctness invariants always checked
        eq_ok = bool(
            eq.get("loaded_nodes_match")
            and eq.get("queried_nodes_match")
            and eq.get("diff_matches")
            and eq.get("session_isolated")
            and eq.get("integrity_ok")
            and eq.get("replay_non_empty")
            and (
                profile != "constrained"
                or (eq.get("exact_without_indexes") and eq.get("semantic_search_degraded_empty"))
            )
        )
        checks.append(
            {
                "nodes": nodes,
                "profile": profile,
                "metric": "equivalence_and_isolation",
                "observed": eq_ok,
                "target": True,
                "passed": eq_ok,
            }
        )

        ingest_p50 = entry["ingest_per_sec"]["p50"]
        checks.append(
            {
                "nodes": nodes,
                "profile": profile,
                "metric": "ingest_per_sec_p50",
                "observed": ingest_p50,
                "target": f">= {targets['ingest_per_sec_min']}",
                "passed": ingest_p50 >= targets["ingest_per_sec_min"],
            }
        )

        query_p95 = entry["query_ms"]["p95"]
        checks.append(
            {
                "nodes": nodes,
                "profile": profile,
                "metric": "query_p95_ms",
                "observed": query_p95,
                "target": f"< {targets['query_p95_ms_max']}",
                "passed": query_p95 < targets["query_p95_ms_max"],
            }
        )

        diff_p95 = entry["diff_ms"]["p95"]
        checks.append(
            {
                "nodes": nodes,
                "profile": profile,
                "metric": "diff_p95_ms",
                "observed": diff_p95,
                "target": f"< {targets['diff_p95_ms_max']}",
                "passed": diff_p95 < targets["diff_p95_ms_max"],
            }
        )

        snap = entry.get("snapshot_ms")
        snap_p95 = snap["p95"] if isinstance(snap, dict) else None
        checks.append(
            {
                "nodes": nodes,
                "profile": profile,
                "metric": "snapshot_p95_ms",
                "observed": snap_p95,
                "target": f"< {targets['snapshot_p95_ms_max']}",
                "passed": snap_p95 is not None and snap_p95 < targets["snapshot_p95_ms_max"],
            }
        )

        if nodes >= 100000:
            rss_delta = entry["memory_mb"]["rss_ingest_delta"]["max"]
            checks.append(
                {
                    "nodes": nodes,
                    "profile": profile,
                    "metric": "rss_delta_100k_mb",
                    "observed": rss_delta,
                    "target": f"< {targets['rss_delta_100k_mb_max']}",
                    "passed": rss_delta < targets["rss_delta_100k_mb_max"],
                }
            )

    failed = [c for c in checks if not c["passed"]]
    return {
        "mode": "enforced" if enforce else "advisory",
        "gate": gate,
        "baseline": DECLARED_BASELINE,
        "targets": targets,
        "m2_targets": M2_TARGETS,
        "all_passed": len(failed) == 0,
        "failed_count": len(failed),
        "checks": checks,
    }


def run_negative_controls(gate: str = "target") -> Dict[str, Any]:
    """Verify threshold evaluation catches synthetic regressions (negative controls)."""
    base_eq: Dict[str, bool] = {
        "loaded_nodes_match": True,
        "queried_nodes_match": True,
        "diff_matches": True,
        "session_isolated": True,
        "integrity_ok": True,
        "replay_non_empty": True,
    }
    base_entry: Dict[str, Any] = {
        "nodes": 100000,
        "profile": "baseline",
        "exploratory": False,
        "equivalence": base_eq,
        "ingest_per_sec": {"p50": 3500.0},
        "query_ms": {"p95": 25.0},
        "diff_ms": {"p95": 40.0},
        "snapshot_ms": {"p95": 200.0},
        "memory_mb": {"rss_ingest_delta": {"max": 12.0}},
    }

    cases: List[tuple[str, Dict[str, Any], str]] = [
        ("slow_ingest", {**base_entry, "ingest_per_sec": {"p50": 500.0}}, "ingest_per_sec_p50"),
        (
            "excessive_rss",
            {**base_entry, "memory_mb": {"rss_ingest_delta": {"max": 75.0}}},
            "rss_delta_100k_mb",
        ),
        ("slow_diff", {**base_entry, "diff_ms": {"p95": 600.0}}, "diff_p95_ms"),
        (
            "wrong_diff",
            {**base_entry, "equivalence": {**base_eq, "diff_matches": False}},
            "equivalence_and_isolation",
        ),
        ("slow_query", {**base_entry, "query_ms": {"p95": 300.0}}, "query_p95_ms"),
        ("slow_snapshot", {**base_entry, "snapshot_ms": {"p95": 2000.0}}, "snapshot_p95_ms"),
        ("snapshot_timeout", {**base_entry, "snapshot_ms": None}, "snapshot_p95_ms"),
        (
            "broken_isolation",
            {
                **base_entry,
                "equivalence": {**base_eq, "session_isolated": False},
            },
            "equivalence_and_isolation",
        ),
    ]

    results = []
    all_caught = True
    for name, mutated, expected_metric in cases:
        ev = evaluate_thresholds([mutated], enforce=True, gate=gate)
        failed_metrics = [c["metric"] for c in ev["checks"] if not c["passed"]]
        caught = (not ev["all_passed"]) and (expected_metric in failed_metrics)
        all_caught = all_caught and caught
        results.append(
            {
                "case": name,
                "expected_failed_metric": expected_metric,
                "failed_metrics": failed_metrics,
                "caught": caught,
            }
        )
    return {"gate": gate, "all_caught": all_caught, "cases": results}


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="1000,10000", help="Comma-separated node counts")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic fixture seed")
    parser.add_argument("--warmup", type=int, default=1, help="Warm-up iterations per size")
    parser.add_argument("--samples", type=int, default=3, help="Measured samples per size")
    parser.add_argument("--budget", type=int, default=2000, help="Snapshot token budget")
    parser.add_argument(
        "--snapshot-timeout",
        type=float,
        default=60.0,
        help="Per-size snapshot timeout in seconds",
    )
    parser.add_argument(
        "--storage",
        choices=("memory", "tempfile"),
        default="memory",
        help="SQLite backing store (in-memory or temp directory)",
    )
    parser.add_argument(
        "--profile",
        choices=("baseline", "constrained", "paired"),
        default="baseline",
        help="Execution profile: baseline, constrained (low-memory, no FTS5 or vec), or paired",
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="Exit non-zero if any non-exploratory threshold fails",
    )
    parser.add_argument(
        "--gate",
        choices=("target", "ci"),
        default="target",
        help="Threshold profile: 'target' (strict M2 targets) or 'ci' (calibrated for CI runner variance)",
    )
    parser.add_argument(
        "--negative-control",
        action="store_true",
        help="Run negative-control self-checks on threshold evaluation",
    )
    parser.add_argument("--output", help="Optional path to write JSON report")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of a table")
    args = parser.parse_args()

    if args.negative_control:
        nc_report = run_negative_controls(gate=args.gate)
        payload = json.dumps(nc_report, indent=2)
        if args.output:
            Path(args.output).write_text(payload + "\n", encoding="utf-8")
        print(payload)
        return 0 if nc_report["all_caught"] else 1

    sizes = [int(value) for value in args.sizes.split(",") if value.strip()]
    profiles = [False, True] if args.profile == "paired" else [args.profile == "constrained"]

    results: List[Dict[str, Any]] = []
    for size in sizes:
        for constrained in profiles:
            result = await measure_workload(
                size,
                seed=args.seed,
                warmup=args.warmup,
                samples=args.samples,
                budget=args.budget,
                snapshot_timeout=args.snapshot_timeout,
                storage=args.storage,
                constrained=constrained,
            )
            results.append(result)
            if not args.json:
                snap = result["snapshot_ms"]
                snapshot_str = "timeout" if snap is None else f"{snap['p95']:.1f}ms"
                print(
                    f"[{result['profile']:<11}] "
                    f"{result['nodes']:>7} "
                    f"{result['ingest_per_sec']['p50']:>8.0f}/s "
                    f"{result['memory_mb']['rss_ingest_delta']['max']:>6.1f}MB "
                    f"q_p95={result['query_ms']['p95']:>6.1f}ms "
                    f"diff_p95={result['diff_ms']['p95']:>6.1f}ms "
                    f"snap_p95={snapshot_str:>9} "
                    f"replay_p95={result['replay_ms']['p95']:>6.1f}ms"
                )
                sys.stdout.flush()

    evaluation = evaluate_thresholds(results, enforce=args.enforce, gate=args.gate)
    report = {
        "provenance": collect_provenance(
            seed=args.seed,
            storage=args.storage,
            warmup=args.warmup,
            samples=args.samples,
            budget=args.budget,
            profile=args.profile,
        ),
        "results": results,
        "evaluation": evaluation,
    }

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))

    if any(
        c["metric"] == "equivalence_and_isolation" and not c["passed"] for c in evaluation["checks"]
    ):
        return 1
    if args.enforce and not evaluation["all_passed"]:
        return 1
    return 0


if __name__ == "__main__":
    os.environ.setdefault("ETHER_LOG_LEVEL", "ERROR")
    raise SystemExit(asyncio.run(main()))
