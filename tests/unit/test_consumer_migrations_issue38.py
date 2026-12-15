"""Synthetic equivalence, bound, and session-isolation tests for #38 consumer migrations."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import pytest_asyncio

from ether.cli.commands.graph import (
    handle_graph_attack_path,
    handle_graph_blast_radius,
    handle_graph_crown_jewels,
    handle_graph_list_nodes,
    handle_graph_tree,
)
from ether.cli.commands.ops import handle_report, handle_status
from ether.cli.context import EXIT_SUCCESS, CliContext
from ether.config import EtherSettings
from ether.drift.engine import audit_drift, export_baseline
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.graph.analytics import GraphAnalyticsEngine
from ether.graph.query import (
    compute_blast_radius_ids,
    count_nodes_by_schema_type,
    count_session_edges,
    count_session_nodes,
    find_shortest_path_cte,
    query_incident_edges,
    query_nodes_paginated,
    query_session_edges,
)
from ether.graph.store import GraphStore
from ether.mcp.security import _CURRENT_AUTH_CONTEXT, AuthContext, OperationType
from ether.mcp.server import create_mcp_server
from ether.registry.registry import ToolRegistry
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.vulnerability import VulnerabilityFound
from ether.sdk import Ether


@pytest_asyncio.fixture
async def seeded_store(tmp_path):
    store = GraphStore(str(tmp_path / "consumer_m2.db"))
    await store.initialize()
    try:
        ws_id = await store.create_workspace("M2WS")
        s1 = await store.create_session(ws_id, "Primary")
        s2 = await store.create_session(ws_id, "Isolated")

        h1 = await store.upsert_finding(s1, NetworkHost.create(ip="192.0.2.10", hostname="web"))
        svc1 = await store.upsert_finding(
            s1, NetworkService.create(host_ip="192.0.2.10", port=22, service_name="ssh")
        )
        svc2 = await store.upsert_finding(
            s1, NetworkService.create(host_ip="192.0.2.10", port=443, service_name="https")
        )
        vuln1 = await store.upsert_finding(
            s1,
            VulnerabilityFound.create(
                host_ip="192.0.2.10",
                vuln_id="CVE-2099-0001",
                port=443,
                title="Synthetic High Finding",
                severity="high",
            ),
        )
        # Add a directed cycle edge: vuln1 -> h1
        await store.add_edges(s1, [(vuln1, h1, "affects")])

        # Separate session s2 to verify strict session isolation
        h2 = await store.upsert_finding(s2, NetworkHost.create(ip="192.0.2.99", hostname="other"))
        await store.upsert_finding(
            s2, NetworkService.create(host_ip="192.0.2.99", port=80, service_name="http")
        )

        yield store, s1, s2, {"h1": h1, "svc1": svc1, "svc2": svc2, "vuln1": vuln1, "h2": h2}
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_query_helpers_isolation_bounds_and_paths(seeded_store):
    store, s1, s2, ids = seeded_store

    async with store.get_read_conn() as db:
        assert await count_session_nodes(db, session_id=s1) == 4
        assert await count_session_nodes(db, session_id=s2) == 2
        assert await count_nodes_by_schema_type(db, session_id=s1) == {
            "network.host": 1,
            "network.service": 2,
            "vulnerability.found": 1,
        }
        assert await count_session_edges(db, session_id=s1) == 4
        assert await count_session_edges(db, session_id=s2) == 1

        incident = await query_incident_edges(db, session_id=s1, entity_id=ids["h1"], limit=10)
        assert len(incident) == 3  # 2 has_service + 1 affects

        paged = await query_nodes_paginated(
            db, session_id=s1, projection=("id", "schema_type"), page_size=2
        )
        assert len(paged) == 4
        assert all(set(row.keys()) == {"id", "schema_type"} for row in paged)

        bounded_edges = await query_session_edges(db, session_id=s1, limit=2)
        assert len(bounded_edges) == 2

        path = await find_shortest_path_cte(
            db, session_id=s1, source_id=ids["h1"], target_id=ids["vuln1"]
        )
        assert path is not None
        assert [n["id"] for n in path] == [ids["h1"], ids["svc2"], ids["vuln1"]]

        # Cross-session path must not resolve
        assert (
            await find_shortest_path_cte(
                db, session_id=s1, source_id=ids["h1"], target_id=ids["h2"]
            )
            is None
        )

        radius = await compute_blast_radius_ids(db, session_id=s1, entity_id=ids["h1"], max_depth=3)
        assert radius == sorted([ids["svc1"], ids["svc2"], ids["vuln1"]])


@pytest.mark.asyncio
async def test_sdk_query_and_blast_radius_equivalence(seeded_store, tmp_path):
    store, s1, _, ids = seeded_store
    settings = EtherSettings()
    registry = ToolRegistry(str(tmp_path / "tools"))
    gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
    client = Ether(
        store=store, registry=registry, gateway=gateway, settings=settings, session_id=s1
    )

    bounded = await client.query(limit=2)
    assert len(bounded) == 2
    assert await client.query(limit=0) == []

    hosts = await client.query(schema_type="network.host", limit=10)
    assert [h["id"] for h in hosts] == [ids["h1"]]

    sdk_radius = await client.blast_radius(ids["h1"], max_depth=3)
    all_nodes = await store.get_all_nodes(s1)  # ether-allow-full-load: test equivalence oracle
    all_edges = await store.get_all_edges(s1)  # ether-allow-full-load: test equivalence oracle
    oracle = GraphAnalyticsEngine(all_nodes, all_edges).calculate_blast_radius(
        ids["h1"], max_depth=3
    )
    assert sdk_radius["reachable_ids"] == sorted(oracle)
    assert sdk_radius["count"] == len(oracle)


@pytest.mark.asyncio
async def test_mcp_graph_reads_and_authorization(seeded_store):
    store, s1, _, ids = seeded_store
    server = create_mcp_server(store, default_session_id=s1)

    # Verify authorization is still enforced
    token = _CURRENT_AUTH_CONTEXT.set(AuthContext(subject="test-client", scopes=frozenset()))
    try:
        denied = await server.call_tool("query_graph", {})
        assert denied.is_error or OperationType.GRAPH_QUERY.value in denied.content[0].text
    finally:
        _CURRENT_AUTH_CONTEXT.reset(token)

    q_res = json.loads(
        (await server.call_tool("query_graph", {"limit": 2, "include_edges": True})).content[0].text
    )
    assert q_res["total"] == 4
    assert q_res["returned"] == 2
    assert q_res["total_edges"] == 4
    assert len(q_res["edges"]) == 2

    insp_res = json.loads(
        (await server.call_tool("inspect_entity", {"entity_id": ids["h1"]})).content[0].text
    )
    assert insp_res["entity"]["id"] == ids["h1"]
    assert len(insp_res["edges"]) == 3

    path_res = json.loads(
        (
            await server.call_tool(
                "get_attack_path", {"source_id": ids["h1"], "target_id": ids["vuln1"]}
            )
        )
        .content[0]
        .text
    )
    assert path_res["found"] is True
    assert [n["id"] for n in path_res["path"]] == [ids["h1"], ids["svc2"], ids["vuln1"]]

    blast_res = json.loads(
        (
            await server.call_tool(
                "get_blast_radius", {"compromised_node_id": ids["h1"], "max_depth": 3}
            )
        )
        .content[0]
        .text
    )
    assert blast_res["affected_entity_ids"] == sorted([ids["svc1"], ids["svc2"], ids["vuln1"]])

    jewels_res = json.loads((await server.call_tool("get_crown_jewels", {})).content[0].text)
    assert jewels_res["total_critical"] >= 2

    info_res = json.loads(
        (await server.call_tool("manage_session", {"action": "info"})).content[0].text
    )
    assert info_res["total_nodes"] == 4


@pytest.mark.asyncio
async def test_cli_ops_and_graph_commands(seeded_store, tmp_path, capsys):
    store, s1, _, ids = seeded_store
    ctx = CliContext(
        data_dir=str(tmp_path),
        db_path=store.db_path,
        tools_dir=str(tmp_path / "tools"),
        policy=GatePolicy.SAFE,
        is_json=True,
        verbose=False,
    )

    assert await handle_status(SimpleNamespace(session_id=s1), ctx) == EXIT_SUCCESS
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["total_nodes"] == 4
    assert status_out["total_edges"] == 4
    assert status_out["vulnerabilities_by_severity"] == {"high": 1}

    assert await handle_report(SimpleNamespace(session_id=s1, format="json"), ctx) == EXIT_SUCCESS
    report_out = json.loads(capsys.readouterr().out)
    assert report_out["total_nodes"] == 4
    assert report_out["total_edges"] == 4

    assert (
        await handle_graph_list_nodes(SimpleNamespace(session_id=s1, limit=2), ctx) == EXIT_SUCCESS
    )
    assert len(json.loads(capsys.readouterr().out)["nodes"]) == 2

    assert (
        await handle_graph_attack_path(
            SimpleNamespace(session_id=s1, source_id=ids["h1"], target_id=ids["vuln1"]), ctx
        )
        == EXIT_SUCCESS
    )
    assert json.loads(capsys.readouterr().out)["found"] is True

    assert (
        await handle_graph_blast_radius(
            SimpleNamespace(session_id=s1, node_id=ids["h1"], max_depth=3), ctx
        )
        == EXIT_SUCCESS
    )
    assert json.loads(capsys.readouterr().out)["total_affected"] == 3

    assert await handle_graph_crown_jewels(SimpleNamespace(session_id=s1), ctx) == EXIT_SUCCESS
    assert json.loads(capsys.readouterr().out)["total_critical"] >= 2

    assert await handle_graph_tree(SimpleNamespace(session_id=s1), ctx) == EXIT_SUCCESS
    tree_out = json.loads(capsys.readouterr().out)
    assert tree_out["total_nodes"] == 4
    assert tree_out["total_edges"] == 4


@pytest.mark.asyncio
async def test_drift_export_and_audit_with_projected_queries(seeded_store):
    store, s1, s2, _ = seeded_store
    baseline = await export_baseline(store, s1)
    assert len(baseline["nodes"]) == 4

    same = await audit_drift(store, s1, baseline, mode="topology")
    assert same.drift_score == 0.0

    diverged = await audit_drift(store, s2, baseline, mode="topology")
    assert diverged.drift_score > 0.0
