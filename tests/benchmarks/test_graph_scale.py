"""Hermetic tests for graph scale benchmarking (#40) and low-resource operation (#177)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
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
    for gate in ("target", "ci"):
        nc = bench.run_negative_controls(gate=gate)
        assert nc["gate"] == gate
        assert nc["all_caught"] is True
        assert len(nc["cases"]) == 8


def _synthetic_entry(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "nodes": 100000,
        "profile": "baseline",
        "exploratory": False,
        "equivalence": {
            "loaded_nodes_match": True,
            "queried_nodes_match": True,
            "diff_matches": True,
            "session_isolated": True,
            "integrity_ok": True,
            "replay_non_empty": True,
        },
        "ingest_per_sec": {"p50": 3500.0},
        "query_ms": {"p95": 25.0},
        "diff_ms": {"p95": 40.0},
        "snapshot_ms": {"p95": 200.0},
        "memory_mb": {"rss_ingest_delta": {"max": 12.0}},
    }
    base.update(overrides)
    return base


@pytest.mark.benchmark
def test_calibrated_ci_gate_vs_strict_target_gate() -> None:
    passing = _synthetic_entry()
    assert bench.evaluate_thresholds([passing], enforce=True, gate="target")["all_passed"] is True
    assert bench.evaluate_thresholds([passing], enforce=True, gate="ci")["all_passed"] is True

    # Within shared CI runner variance (.agents/knowledge/invariants.md), but outside strict M2 targets
    ci_jitter = _synthetic_entry(
        ingest_per_sec={"p50": 1500.0},
        query_ms={"p95": 150.0},
        diff_ms={"p95": 350.0},
        snapshot_ms={"p95": 1200.0},
        memory_mb={"rss_ingest_delta": {"max": 35.0}},
    )
    strict_eval = bench.evaluate_thresholds([ci_jitter], enforce=True, gate="target")
    ci_eval = bench.evaluate_thresholds([ci_jitter], enforce=True, gate="ci")
    assert strict_eval["all_passed"] is False
    assert strict_eval["failed_count"] == 4
    assert ci_eval["all_passed"] is True
    assert ci_eval["failed_count"] == 0


@pytest.mark.benchmark
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("breach_overrides", "expected_metric"),
    [
        ({"ingest_per_sec": {"p50": 1199.0}}, "ingest_per_sec_p50"),
        ({"memory_mb": {"rss_ingest_delta": {"max": 50.0}}}, "rss_delta_100k_mb"),
        ({"query_ms": {"p95": 250.0}}, "query_p95_ms"),
        ({"diff_ms": {"p95": 500.0}}, "diff_p95_ms"),
        ({"snapshot_ms": {"p95": 1500.0}}, "snapshot_p95_ms"),
        ({"snapshot_ms": None}, "snapshot_p95_ms"),
    ],
)
async def test_cli_enforce_exits_nonzero_on_threshold_breach_and_zero_on_pass(
    tmp_path: Path,
    breach_overrides: dict[str, object],
    expected_metric: str,
) -> None:
    report_pass = tmp_path / "pass.json"
    report_fail = tmp_path / "fail.json"
    report_advisory = tmp_path / "advisory.json"

    passing_entry = _synthetic_entry()
    failing_entry = _synthetic_entry(**breach_overrides)

    with (
        mock.patch.object(bench, "measure_workload", return_value=passing_entry),
        mock.patch.object(
            sys,
            "argv",
            [
                "bench_graph_scale.py",
                "--sizes",
                "100000",
                "--enforce",
                "--gate",
                "ci",
                "--json",
                "--output",
                str(report_pass),
            ],
        ),
    ):
        assert await bench.main() == 0

    pass_payload = json.loads(report_pass.read_text(encoding="utf-8"))
    assert pass_payload["evaluation"]["mode"] == "enforced"
    assert pass_payload["evaluation"]["gate"] == "ci"
    assert pass_payload["evaluation"]["all_passed"] is True

    with (
        mock.patch.object(bench, "measure_workload", return_value=failing_entry),
        mock.patch.object(
            sys,
            "argv",
            [
                "bench_graph_scale.py",
                "--sizes",
                "100000",
                "--enforce",
                "--gate",
                "ci",
                "--json",
                "--output",
                str(report_fail),
            ],
        ),
    ):
        assert await bench.main() == 1

    fail_payload = json.loads(report_fail.read_text(encoding="utf-8"))
    assert fail_payload["evaluation"]["all_passed"] is False
    failed_metrics = [c["metric"] for c in fail_payload["evaluation"]["checks"] if not c["passed"]]
    assert expected_metric in failed_metrics

    # Advisory mode still reports the failure in JSON but exits 0 for timing/RSS breaches
    with (
        mock.patch.object(bench, "measure_workload", return_value=failing_entry),
        mock.patch.object(
            sys,
            "argv",
            [
                "bench_graph_scale.py",
                "--sizes",
                "100000",
                "--gate",
                "ci",
                "--json",
                "--output",
                str(report_advisory),
            ],
        ),
    ):
        assert await bench.main() == 0


@pytest.mark.benchmark
@pytest.mark.asyncio
async def test_cli_negative_control_exit_codes(tmp_path: Path) -> None:
    nc_out = tmp_path / "nc.json"
    with mock.patch.object(
        sys,
        "argv",
        [
            "bench_graph_scale.py",
            "--negative-control",
            "--gate",
            "ci",
            "--output",
            str(nc_out),
        ],
    ):
        assert await bench.main() == 0

    nc_payload = json.loads(nc_out.read_text(encoding="utf-8"))
    assert nc_payload["all_caught"] is True

    with (
        mock.patch.object(
            bench,
            "run_negative_controls",
            return_value={"gate": "ci", "all_caught": False, "cases": []},
        ),
        mock.patch.object(
            sys,
            "argv",
            ["bench_graph_scale.py", "--negative-control", "--gate", "ci"],
        ),
    ):
        assert await bench.main() == 1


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
