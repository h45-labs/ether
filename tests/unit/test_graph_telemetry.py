"""Unit tests for GraphTelemetryCompiler (Agent Telemetry Protocol)."""

from datetime import UTC, datetime, timedelta

import pytest

from ether.config import EtherSettings, PathsSettings
from ether.graph import decay
from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.vulnerability import VulnerabilityFound


@pytest.mark.asyncio
async def test_budget_findings_knapsack_prioritization():
    """Verify that knapsack budgeting prioritizes critical vulnerabilities and credentials over hosts."""
    host = NetworkHost.create(ip="10.0.0.1")
    service = NetworkService.create(host_ip="10.0.0.1", port=80, service_name="http")
    vuln_crit = VulnerabilityFound.create(
        host_ip="10.0.0.1",
        vuln_id="CVE-2024-9999",
        title="Remote Code Execution",
        severity="critical",
    )
    vuln_low = VulnerabilityFound.create(
        host_ip="10.0.0.1",
        vuln_id="CVE-2024-0001",
        title="Info Leak",
        severity="low",
    )

    all_findings = [host, service, vuln_crit, vuln_low]

    # Constrain tokens so only high-utility findings fit
    budgeted = GraphTelemetryCompiler.budget_findings(all_findings, max_tokens=150)

    # Critical vuln must be selected
    schema_types = [f.schema_type for f in budgeted]
    assert any("vulnerability" in st for st in schema_types)
    # The critical vulnerability must be prioritized over low vulnerability
    crit_in_budget = any(
        getattr(f, "data", {}).get("severity") == "critical"
        for f in budgeted
        if "vulnerability" in f.schema_type
    )
    assert crit_in_budget is True


@pytest.mark.asyncio
@pytest.mark.parametrize("stale", [False, True])
async def test_compile_telemetry_snapshot_with_selected_entity(tmp_path, stale):
    """Verify point-in-time snapshot compilation with selected entity variables and stats."""
    db_file = str(tmp_path / "telemetry_test.db")
    store = GraphStore(db_file)
    await store.initialize()

    ws_id = await store.create_workspace("TeleWS")
    sess_id = await store.create_session(ws_id, "TeleSess")

    host = NetworkHost.create(ip="192.168.1.100", hostname="web.local")
    host.ttl_seconds = 60
    host_id = await store.upsert_finding(sess_id, host)

    service = NetworkService.create(host_ip="192.168.1.100", port=443, service_name="https")
    await store.upsert_finding(sess_id, service)
    if stale:
        await store.reconcile_state_decay(sess_id, now=datetime.now(UTC) + timedelta(minutes=5))

    compiler = GraphTelemetryCompiler(store, sess_id)
    snapshot = await compiler.compile_telemetry_snapshot(
        selected_entity_id=host_id, max_tokens=2000
    )

    assert snapshot["session_id"] == sess_id
    assert snapshot["session_name"] == "TeleSess"
    assert snapshot["selected_entity"] is not None
    assert snapshot["selected_entity"]["pik"]["ip"] == "192.168.1.100"
    assert snapshot["resolved_vars"]["TARGET"] == "192.168.1.100"
    assert snapshot["selected_entity"]["status"] == ("stale" if stale else "confirmed")
    assert snapshot["entity_counts"] == {"total": 2, "network.host": 1, "network.service": 1}
    assert snapshot["graph_summary"]["total_nodes"] == (1 if stale else 2)
    assert snapshot["graph_summary"]["total_edges"] == 1
    assert len(snapshot["budgeted_findings"]) > 0
    if stale:
        assert all(
            finding["schema_type"] != "network.host" for finding in snapshot["budgeted_findings"]
        )

    await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("sealed", [False, True])
async def test_compute_graph_diff_zero_tokens(tmp_path, sealed):
    """Verify set-theoretic graph delta computation since baseline timestamp."""
    db_file = ":memory:" if sealed else str(tmp_path / "diff_test.db")
    store = GraphStore(db_file)
    await store.initialize()

    ws_id = await store.create_workspace("DiffWS")
    sess_id = await store.create_session(ws_id, "DiffSess")

    # Node added before baseline
    h1 = NetworkHost.create(ip="10.0.0.1")
    h1_id = await store.upsert_finding(sess_id, h1)
    async with store._get_conn() as db:
        await db.execute(
            "UPDATE nodes SET created_at = '2020-01-01 00:00:00', updated_at = '2020-01-01 00:00:00' WHERE id = ?",
            (h1_id,),
        )
        await db.commit()

    baseline = 1600000000.0  # Sept 2020, well after 2020-01-01 but before now

    # Node added after baseline
    h2 = NetworkHost.create(ip="10.0.0.2")
    await store.upsert_finding(sess_id, h2)

    # Edge added after baseline
    s2 = NetworkService.create(host_ip="10.0.0.2", port=22, service_name="ssh")
    await store.upsert_finding(sess_id, s2)

    if sealed:
        await store.close_session(sess_id)

    compiler = GraphTelemetryCompiler(store, sess_id)
    diff = await compiler.compute_graph_diff(baseline_timestamp=baseline)

    assert diff["baseline_timestamp"] == baseline
    assert diff["tokens_consumed"] == 0

    # Nodes updated after baseline
    affected_piks = [
        n["pik"]["ip"] for n in (diff["added_nodes"] + diff["updated_nodes"]) if "ip" in n["pik"]
    ]
    assert "10.0.0.2" in affected_piks
    assert "10.0.0.1" not in affected_piks

    await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("sealed", [False, True])
async def test_compute_graph_diff_by_action_id(tmp_path, sealed):
    """Verify deterministic set-theoretic graph delta computation by action_id."""
    db_file = ":memory:" if sealed else str(tmp_path / "action_diff_test.db")
    store = GraphStore(db_file)
    await store.initialize()

    ws_id = await store.create_workspace("ActDiffWS")
    sess_id = await store.create_session(ws_id, "ActDiffSess")

    # Action 1: Discovers Host 10.0.0.1 and Service 80
    h1 = NetworkHost.create(ip="10.0.0.1", hostname="initial.local")
    s1 = NetworkService.create(host_ip="10.0.0.1", port=80, service_name="http")
    await store.upsert_findings_batch(sess_id, [h1, s1], action_id="action-001")

    # Action 2: Adds Service 443 and updates Host 10.0.0.1 hostname
    h1_update = NetworkHost.create(ip="10.0.0.1", hostname="updated.local")
    s2 = NetworkService.create(host_ip="10.0.0.1", port=443, service_name="https")
    await store.upsert_findings_batch(sess_id, [h1_update, s2], action_id="action-002")

    if sealed:
        await store.close_session(sess_id)

    compiler = GraphTelemetryCompiler(store, sess_id)
    diff = await compiler.compute_graph_diff(action_id="action-002")

    assert diff["action_id"] == "action-002"
    assert diff["tokens_consumed"] == 0
    assert diff["total_delta_count"] >= 2

    # s2 (port 443) must be in added_nodes
    added_ports = [n["pik"]["port"] for n in diff["added_nodes"] if "port" in n["pik"]]
    assert 443 in added_ports
    assert 80 not in added_ports

    # h1 was updated in action-002, so it should be in updated_nodes
    updated_ips = [n["pik"]["ip"] for n in diff["updated_nodes"] if "ip" in n["pik"]]
    assert "10.0.0.1" in updated_ips

    # Edges added by action-002
    assert len(diff["added_edges"]) >= 1
    edge_types = [e["relation_type"] for e in diff["added_edges"]]
    assert "has_service" in edge_types

    await store.close()


@pytest.mark.asyncio
async def test_compute_graph_diff_with_temporal_decay_and_anchoring(tmp_path):
    """Verify that compute_graph_diff reconciles temporal decay and includes migrations and status breakdown."""
    db_file = str(tmp_path / "diff_decay_test.db")
    store = GraphStore(db_file)
    await store.initialize()

    ws_id = await store.create_workspace("DecayDiffWS")
    sess_id = await store.create_session(ws_id, "DecayDiffSess")

    # 1. Action 1: Discovers Service on IP 192.168.1.10 with TLS cert and 10s TTL
    svc1 = NetworkService.create(
        host_ip="192.168.1.10",
        port=443,
        service_name="https",
        tls_cert_sha256="cert_hash_12345",
        ttl_seconds=10,
    )
    ids1 = await store.upsert_findings_batch(sess_id, [svc1], action_id="act-001")
    node1_id = ids1[0]

    compiler = GraphTelemetryCompiler(store, sess_id)
    diff1 = await compiler.compute_graph_diff(action_id="act-001")

    assert diff1["status_breakdown"]["confirmed"] >= 1
    assert diff1["status_breakdown"]["stale"] == 0
    assert diff1["anchored_migrations"] == []

    # 2. Action 2: Asset migrates to IP 10.0.0.50 with same TLS cert
    svc2 = NetworkService.create(
        host_ip="10.0.0.50",
        port=443,
        service_name="https",
        tls_cert_sha256="cert_hash_12345",
        ttl_seconds=10,
    )
    ids2 = await store.upsert_findings_batch(sess_id, [svc2], action_id="act-002")
    node2_id = ids2[0]

    diff2 = await compiler.compute_graph_diff(action_id="act-002")

    # Must contain anchored migration
    assert len(diff2["anchored_migrations"]) == 1
    assert diff2["anchored_migrations"][0]["anchor_hash"] == "tls:cert_hash_12345"
    assert diff2["anchored_migrations"][0]["from_node_id"] == node1_id
    assert diff2["anchored_migrations"][0]["to_node_id"] == node2_id

    # Node 1 is now stale, Node 2 is confirmed
    assert diff2["status_breakdown"]["stale"] >= 1
    assert diff2["status_breakdown"]["confirmed"] >= 1

    await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("unrelated_error", [False, True])
async def test_graph_diff_permission_failure_when_sealing_wins(monkeypatch, unrelated_error):
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        workspace_id = await store.create_workspace("Race")
        session_id = await store.create_session(workspace_id, "Race")
        await store.upsert_findings_batch(
            session_id, [NetworkHost.create(ip="10.0.0.1")], action_id="scan"
        )
        reconcile = store.reconcile_state_decay
        failure = PermissionError("Decay access denied")

        async def seal_before_reconciliation(session_id):
            await store.close_session(session_id)
            if unrelated_error:
                raise failure
            return await reconcile(session_id)

        monkeypatch.setattr(store, "reconcile_state_decay", seal_before_reconciliation)
        compiler = GraphTelemetryCompiler(store, session_id)
        if unrelated_error:
            with pytest.raises(PermissionError) as exc:
                await compiler.compute_graph_diff(action_id="scan")
            assert exc.value is failure
        else:
            diff = await compiler.compute_graph_diff(action_id="scan")
            assert diff["status_breakdown"] == {"confirmed": 1, "flapping": 0, "stale": 0}
            assert diff["added_nodes"][0]["status"] == "confirmed"
        assert await store.is_session_closed(session_id)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_graph_diff_when_another_store_seals_during_reconciliation(tmp_path, monkeypatch):
    db_path = str(tmp_path / "graph.db")
    settings = EtherSettings(paths=PathsSettings(data_dir=str(tmp_path)))
    store = GraphStore(db_path, settings=settings)
    sealer = GraphStore(db_path, settings=settings)
    await store.initialize()
    await sealer.initialize()
    try:
        workspace_id = await store.create_workspace("Race")
        session_id = await store.create_session(workspace_id, "Race")
        host = NetworkHost.create(ip="192.0.2.1", ttl_seconds=60)
        await store.upsert_finding(session_id, host, action_id="observed")
        before = await store.get_all_nodes(session_id, include_stale=True)
        events = await store.get_event_log(session_id)
        reconcile = store.reconcile_state_decay

        async def seal_before_reconciliation(session_id):
            await sealer.close_session(session_id)
            return await reconcile(session_id, now=datetime.now(UTC) + timedelta(hours=1))

        monkeypatch.setattr(store, "reconcile_state_decay", seal_before_reconciliation)
        diff = await GraphTelemetryCompiler(store, session_id).compute_graph_diff(
            action_id="observed"
        )

        assert diff["status_breakdown"] == {"confirmed": 1, "flapping": 0, "stale": 0}
        assert await store.get_all_nodes(session_id, include_stale=True) == before
        sealed_events = await store.get_event_log(session_id)
        assert sealed_events[:-1] == events
        assert sealed_events[-1]["schema_type"] == "system.session.closed"
    finally:
        await sealer.close()
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("sealed", [False, True])
async def test_graph_diff_after_ttl_expiry(monkeypatch, sealed):
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        workspace_id = await store.create_workspace("Expiry")
        session_id = await store.create_session(workspace_id, "Expiry")
        host = NetworkHost.create(ip="10.0.0.1", ttl_seconds=60)
        await store.upsert_findings_batch(session_id, [host], action_id="scan")

        compiler = GraphTelemetryCompiler(store, session_id)
        before_expiry = await compiler.compute_graph_diff(action_id="scan")
        assert before_expiry["status_breakdown"] == {"confirmed": 1, "flapping": 0, "stale": 0}
        if sealed:
            await store.close_session(session_id)
        nodes_before = await store.get_all_nodes(session_id, include_stale=True)
        events_before = await store.get_event_log(session_id)
        after_expiry = datetime.now(UTC) + timedelta(hours=1)

        class ExpiredClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return after_expiry.astimezone(tz)

        monkeypatch.setattr(decay, "datetime", ExpiredClock)
        diff = await compiler.compute_graph_diff(action_id="scan")
        if sealed:
            assert diff == before_expiry
            assert await store.get_all_nodes(session_id, include_stale=True) == nodes_before
            assert await store.get_event_log(session_id) == events_before
        else:
            assert diff["status_breakdown"] == {"confirmed": 0, "flapping": 0, "stale": 1}
            assert diff["added_nodes"][0]["new_attributes"] == {"status": "stale"}
            assert diff["added_nodes"][0]["previous_attributes"] == {"status": "confirmed"}
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_graph_diff_omits_decay_transition_superseded_by_reobservation(monkeypatch):
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        workspace_id = await store.create_workspace("Reobservation")
        session_id = await store.create_session(workspace_id, "Reobservation")
        host = NetworkHost.create(ip="192.0.2.1", ttl_seconds=60)
        await store.upsert_finding(session_id, host, action_id="original")
        reconcile = store.reconcile_state_decay

        async def reconcile_then_observe(session_id):
            result = await reconcile(session_id, now=datetime.now(UTC) + timedelta(hours=1))
            assert any(transition["to"] == "stale" for transition in result["transitions"])
            await store.upsert_finding(session_id, host, action_id="reobserved")
            return result

        monkeypatch.setattr(store, "reconcile_state_decay", reconcile_then_observe)
        diff = await GraphTelemetryCompiler(store, session_id).compute_graph_diff(
            action_id="reobserved"
        )

        assert diff["status_breakdown"] == {"confirmed": 1, "flapping": 0, "stale": 0}
        assert [node["status"] for node in diff["updated_nodes"]] == ["confirmed"]
        assert "new_attributes" not in diff["updated_nodes"][0]
        assert "previous_attributes" not in diff["updated_nodes"][0]
    finally:
        await store.close()
