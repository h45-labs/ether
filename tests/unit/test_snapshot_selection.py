"""Unit tests for top-k snapshot selection, tie-breaking, deduplication, and isolation (#36)."""

import random

import pytest

from ether.common.algorithms import knapsack_01
from ether.graph.analytics import GraphAnalyticsEngine
from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.base import BaseFinding
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.vulnerability import VulnerabilityFound


@pytest.mark.fast
def test_budget_findings_deterministic_tie_break_and_permutation_invariance():
    """Equal-utility findings tie-break deterministically by stable SHA-256 PIK identity."""
    services = [
        NetworkService.create(host_ip="10.0.0.1", port=8000 + i, service_name="http")
        for i in range(12)
    ]
    baseline = GraphTelemetryCompiler.budget_findings(services, max_tokens=400)
    assert len(baseline) > 0

    rng = random.Random(42)
    for _ in range(5):
        shuffled = list(services)
        rng.shuffle(shuffled)
        result = GraphTelemetryCompiler.budget_findings(shuffled, max_tokens=400)
        assert [f.pik for f in result] == [f.pik for f in baseline]

    # Verify ordering matches ascending SHA-256 identity
    identities = [GraphTelemetryCompiler._finding_identity(f) for f in baseline]
    assert identities == sorted(identities)


@pytest.mark.fast
def test_budget_findings_deduplicates_repeated_entries():
    """Repeated findings with the same PIK do not consume budget twice."""
    svc = NetworkService.create(host_ip="10.0.0.2", port=443, service_name="https")
    other = NetworkService.create(host_ip="10.0.0.3", port=80, service_name="http")
    repeated = [svc, svc, svc, other]

    # Budget enough for 2 findings (~210-220 tokens), not 3
    selected = GraphTelemetryCompiler.budget_findings(repeated, max_tokens=240)
    selected_piks = [f.pik for f in selected]
    assert selected_piks.count(svc.pik) == 1
    assert other.pik in selected_piks


@pytest.mark.fast
def test_budget_findings_resolves_contradictions_by_confidence_and_utility():
    """Contradictory entries for the same identity prefer confirmed / higher-utility state."""
    flapping_low = VulnerabilityFound.create(
        host_ip="10.0.0.5",
        vuln_id="CVE-2025-1111",
        title="Auth Bypass",
        severity="low",
        status="flapping",
    )
    confirmed_crit = VulnerabilityFound.create(
        host_ip="10.0.0.5",
        vuln_id="CVE-2025-1111",
        title="Auth Bypass",
        severity="critical",
        status="confirmed",
    )
    selected = GraphTelemetryCompiler.budget_findings(
        [flapping_low, confirmed_crit], max_tokens=500
    )
    assert len(selected) == 1
    assert selected[0].status == "confirmed"
    assert selected[0].data["severity"] == "critical"

    # Also test same severity, confirmed vs flapping
    confirmed_same = VulnerabilityFound.create(
        host_ip="10.0.0.6",
        vuln_id="CVE-2025-2222",
        title="XSS",
        severity="medium",
        status="confirmed",
    )
    flapping_same = VulnerabilityFound.create(
        host_ip="10.0.0.6",
        vuln_id="CVE-2025-2222",
        title="XSS",
        severity="medium",
        status="flapping",
    )
    selected_same = GraphTelemetryCompiler.budget_findings(
        [flapping_same, confirmed_same], max_tokens=500
    )
    assert len(selected_same) == 1
    assert selected_same[0].status == "confirmed"


@pytest.mark.fast
def test_budget_findings_objective_relevance_boost():
    """Objective terms boost matching findings over unrelated equal-tier findings."""
    http_svc = NetworkService.create(host_ip="10.0.0.10", port=80, service_name="http")
    pg_svc = NetworkService.create(host_ip="10.0.0.10", port=5432, service_name="postgresql")
    ssh_svc = NetworkService.create(host_ip="10.0.0.10", port=22, service_name="ssh")

    # Tight budget fits only 1 service (~105 tokens)
    selected = GraphTelemetryCompiler.budget_findings(
        [http_svc, ssh_svc, pg_svc],
        max_tokens=130,
        objective="enumerate postgresql database",
    )
    assert len(selected) == 1
    assert selected[0].data["service_name"] == "postgresql"


@pytest.mark.fast
def test_budget_findings_oversized_item_does_not_block_smaller_items():
    """Findings exceeding max_tokens are skipped without blocking smaller valid findings."""
    huge_host = NetworkHost.create(ip="10.0.0.99", os="A" * 2000)
    small_vuln = VulnerabilityFound.create(
        host_ip="10.0.0.1",
        vuln_id="CVE-2024-0002",
        title="SQLi",
        severity="high",
    )
    selected = GraphTelemetryCompiler.budget_findings([huge_host, small_vuln], max_tokens=150)
    assert [f.pik for f in selected] == [small_vuln.pik]
    assert GraphTelemetryCompiler.budget_findings([small_vuln], max_tokens=0) == []


@pytest.mark.fast
def test_top_k_quality_vs_knapsack_reference():
    """Compare top-k selection utility against exact 0/1 knapsack on a small reference set."""
    findings = (
        [NetworkHost.create(ip=f"10.0.1.{i}") for i in range(6)]
        + [
            NetworkService.create(host_ip="10.0.1.1", port=80 + i, service_name="http")
            for i in range(6)
        ]
        + [
            VulnerabilityFound.create(
                host_ip="10.0.1.1",
                vuln_id=f"CVE-2024-{1000 + i}",
                title="Medium",
                severity="medium",
            )
            for i in range(3)
        ]
        + [
            VulnerabilityFound.create(
                host_ip="10.0.1.1",
                vuln_id="CVE-2024-9999",
                title="Critical RCE",
                severity="critical",
            ),
            BaseFinding(
                schema_type="credential.found",
                pik={"username": "admin", "target": "10.0.1.1"},
                data={"secret_type": "password"},
            ),
        ]
    )

    def _w(f: BaseFinding) -> int:
        return max(1, int(len(f.model_dump_json()) / 4.0))

    def _v(f: BaseFinding) -> float:
        return GraphTelemetryCompiler._score_finding_fields(
            f.schema_type, f.data, f.status, pik=f.pik
        )

    for budget in (300, 600, 1000):
        opt = knapsack_01(findings, budget, _w, _v)
        topk = GraphTelemetryCompiler.budget_findings(findings, max_tokens=budget)

        opt_val = sum(_v(f) for f in opt)
        topk_val = sum(_v(f) for f in topk)
        assert sum(_w(f) for f in topk) <= budget
        # Top-k retains >= 85% of exact knapsack utility (boundary slack <= 1 item)
        assert topk_val >= 0.85 * opt_val


@pytest.mark.fast
@pytest.mark.asyncio
async def test_snapshot_equivalence_critical_assets_and_session_isolation():
    """Verify snapshot equivalence with budget_findings, critical_assets parity, and session isolation."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("IsolationWS")
        sess_a = await store.create_session(ws_id, "SessionA")
        sess_b = await store.create_session(ws_id, "SessionB")

        # Session A: mix of creds, vulns, critical-port service, and a 105-port honeypot host
        sess_a_findings = [
            BaseFinding(
                schema_type="credential.found",
                pik={"username": "root", "target": "10.0.0.1"},
                data={"secret_type": "ssh_key"},
            ),
            VulnerabilityFound.create(
                host_ip="10.0.0.1",
                vuln_id="CVE-2024-5000",
                title="RCE",
                severity="critical",
            ),
            VulnerabilityFound.create(
                host_ip="10.0.0.1",
                vuln_id="CVE-2024-5001",
                title="Info",
                severity="low",
            ),
            NetworkService.create(host_ip="10.0.0.2", port=22, service_name="ssh"),
        ] + [
            NetworkService.create(host_ip="10.0.0.99", port=1000 + i, service_name="http")
            for i in range(105)
        ]
        # Add critical port 22 on honeypot host 10.0.0.99 (must be excluded from critical_assets)
        sess_a_findings.append(
            NetworkService.create(host_ip="10.0.0.99", port=22, service_name="ssh")
        )
        await store.upsert_findings_batch(sess_a, sess_a_findings)

        # Session B: completely separate finding
        sess_b_finding = NetworkHost.create(ip="198.51.100.42", os="FreeBSD")
        await store.upsert_findings_batch(sess_b, [sess_b_finding])

        compiler_a = GraphTelemetryCompiler(store, sess_a)
        snap_a = await compiler_a.compile_telemetry_snapshot(max_tokens=400)

        # Compare critical_assets with GraphAnalyticsEngine reference
        all_nodes_a, all_edges_a = await store.get_graph(sess_a, include_stale=False)
        ref_critical = len(
            GraphAnalyticsEngine(all_nodes_a, all_edges_a).identify_critical_assets()
        )
        assert snap_a["graph_summary"]["critical_assets"] == ref_critical
        assert ref_critical == 3  # 1 cred + 1 critical vuln + 1 non-honeypot ssh service

        # Compare budgeted_findings with direct budget_findings call
        reconstructed = [
            BaseFinding(
                schema_type=n["schema_type"],
                pik=eval_pik,
                data=eval_data,
                status=n.get("status", "confirmed"),
            )
            for n in all_nodes_a
            for eval_pik, eval_data in [
                (__import__("json").loads(n["pik_json"]), __import__("json").loads(n["data_json"]))
            ]
        ]
        direct_budgeted = GraphTelemetryCompiler.budget_findings(reconstructed, max_tokens=400)
        assert [f["pik"] for f in snap_a["budgeted_findings"]] == [f.pik for f in direct_budgeted]

        # Verify session B isolation
        compiler_b = GraphTelemetryCompiler(store, sess_b)
        snap_b = await compiler_b.compile_telemetry_snapshot(max_tokens=400)
        assert snap_b["session_id"] == sess_b
        assert snap_b["graph_summary"]["total_nodes"] == 1
        assert [f["pik"] for f in snap_b["budgeted_findings"]] == [{"ip": "198.51.100.42"}]
    finally:
        await store.close()
