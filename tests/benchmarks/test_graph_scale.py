"""Hermetic tests for graph scale benchmarking (#40) and low-resource operation (#177)."""

from __future__ import annotations

from unittest import mock

import pytest

from ether.graph.store import GraphStore
from scripts import bench_graph_scale as bench


@pytest.mark.benchmark
def test_findings_fixture_is_deterministic() -> None:
    first = bench._findings(25, seed=42)
    second = bench._findings(25, seed=42)
    assert [f.pik for f in first] == [f.pik for f in second]
    assert [f.data for f in first] == [f.data for f in second]


@pytest.mark.benchmark
@pytest.mark.asyncio
async def test_paired_baseline_and_constrained_profiles_preserve_exact_reads() -> None:
    baseline = await bench.measure_workload(
        100,
        seed=42,
        warmup=0,
        samples=1,
        budget=1000,
        snapshot_timeout=10.0,
        storage="tempfile",
        constrained=False,
    )
    constrained = await bench.measure_workload(
        100,
        seed=42,
        warmup=0,
        samples=1,
        budget=1000,
        snapshot_timeout=10.0,
        storage="tempfile",
        constrained=True,
    )

    for entry in (baseline, constrained):
        eq = entry["equivalence"]
        assert eq["loaded_total_nodes"] == 100
        assert eq["loaded_nodes_match"] is True
        assert eq["diff_matches"] is True
        assert eq["queried_nodes_match"] is True
        assert eq["session_isolated"] is True
        assert eq["integrity_ok"] is True
        assert eq["replay_non_empty"] is True
        assert entry["diff_bytes"] > 0
        assert entry["replay_ms"]["p95"] >= 0.0
        assert entry["query_ms"]["p95"] >= 0.0
        assert entry["memory_mb"]["peak_rss_delta"]["max"] >= 0.0

    assert (
        baseline["equivalence"]["loaded_total_nodes"]
        == (constrained["equivalence"]["loaded_total_nodes"])
    )
    assert constrained["equivalence"]["optional_vector_index_enabled"] is False
    assert constrained["equivalence"]["semantic_search_degraded_empty"] is True
    assert constrained["equivalence"]["exact_without_indexes"] is True
    constrained["equivalence"]["exact_without_indexes"] = False
    checks = bench.evaluate_thresholds([constrained], enforce=False)["checks"]
    assert any(c["metric"] == "equivalence_and_isolation" and not c["passed"] for c in checks)


@pytest.mark.benchmark
def test_negative_controls_catch_all_synthetic_regressions() -> None:
    nc = bench.run_negative_controls()
    assert nc["all_caught"] is True
    assert len(nc["cases"]) == 7


@pytest.mark.benchmark
def test_exploratory_1m_workload_excluded_from_standard_gate() -> None:
    exploratory_entry = {
        "nodes": 1_000_000,
        "profile": "baseline",
        "exploratory": True,
        "equivalence": {
            "loaded_nodes_match": False,
            "queried_nodes_match": False,
            "session_isolated": False,
            "integrity_ok": False,
            "replay_non_empty": False,
        },
        "ingest_per_sec": {"p50": 100.0},
        "query_ms": {"p95": 5000.0},
        "diff_ms": {"p95": 5000.0},
        "snapshot_ms": None,
        "memory_mb": {"rss_ingest_delta": {"max": 500.0}},
    }
    advisory = bench.evaluate_thresholds([exploratory_entry], enforce=False)
    assert advisory["mode"] == "advisory"
    assert advisory["checks"] == []
    assert advisory["all_passed"] is True


@pytest.mark.benchmark
@pytest.mark.asyncio
async def test_startup_without_sqlite_vec_preserves_exact_reads() -> None:
    with mock.patch("ether.graph.vector_index.sqlite_vec", None):
        store = GraphStore(":memory:")
        try:
            await store.initialize()
            assert not store.vector_index.sqlite_vec_available
            _, sid = await store.get_or_create_default_session()
            ids = await store.upsert_findings_batch(sid, bench._findings(3, seed=42))
            rows = await store.query_nodes(
                session_id=sid, where={"id": ids}, projection=["id"], limit=2
            )
            assert len(rows) == 2
            assert all(row["id"] in ids for row in rows)
            assert await store.semantic_search(sid, "fixture") == []
        finally:
            await store.close()
