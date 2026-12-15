"""Verify passive graph responses across a concurrent commit."""

import json

import aiosqlite
import pytest
import pytest_asyncio

from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.mcp.security import _CURRENT_AUTH_CONTEXT, AuthContext, OperationType
from ether.mcp.server import create_mcp_server
from ether.schemas.network import NetworkHost, NetworkService


@pytest_asyncio.fixture
async def graph_with_interleaved_commit(tmp_path):
    store = GraphStore(str(tmp_path / "graph.db"))
    await store.initialize()
    try:
        workspace_id = await store.create_workspace("Graph")
        session_id = await store.create_session(workspace_id, "Session")
        host_id = await store.upsert_finding(
            session_id, NetworkHost.create(ip="192.0.2.1"), action_id="observed"
        )
        yield store, session_id, host_id
    finally:
        await store.close()


@pytest.fixture
def commit_after_node_read(monkeypatch, graph_with_interleaved_commit):
    store, session_id, _ = graph_with_interleaved_commit
    committed = False
    fetchall = aiosqlite.Cursor.fetchall
    fetchone = aiosqlite.Cursor.fetchone

    async def commit_after_read(row):
        nonlocal committed
        if not committed and row and "pik_json" in row.keys():
            committed = True
            await store.upsert_finding(
                session_id,
                NetworkService.create(host_ip="192.0.2.1", port=443),
                action_id="observed",
            )

    async def fetchall_then_commit(cursor):
        rows = await fetchall(cursor)
        await commit_after_read(rows[0] if rows else None)
        return rows

    async def fetchone_then_commit(cursor):
        row = await fetchone(cursor)
        await commit_after_read(row)
        return row

    def arm():
        monkeypatch.setattr(aiosqlite.Cursor, "fetchall", fetchall_then_commit)
        monkeypatch.setattr(aiosqlite.Cursor, "fetchone", fetchone_then_commit)

    return arm


@pytest.mark.asyncio
async def test_snapshot_uses_one_committed_graph_view(
    graph_with_interleaved_commit, commit_after_node_read
):
    store, session_id, host_id = graph_with_interleaved_commit
    compiler = GraphTelemetryCompiler(store, session_id)
    before = await compiler.compile_telemetry_snapshot(selected_entity_id=host_id)

    commit_after_node_read()
    during = await compiler.compile_telemetry_snapshot(selected_entity_id=host_id)
    after = await compiler.compile_telemetry_snapshot(selected_entity_id=host_id)

    assert during["graph_summary"] == before["graph_summary"]
    assert during["entity_counts"] == {"total": 1, "network.host": 1}
    assert during["selected_entity"]["pik"] == {"ip": "192.0.2.1"}
    assert after["graph_summary"]["total_nodes"] == 2
    assert after["graph_summary"]["total_edges"] == 1


@pytest.mark.asyncio
async def test_diff_uses_one_committed_graph_view(
    graph_with_interleaved_commit, commit_after_node_read
):
    store, session_id, host_id = graph_with_interleaved_commit
    compiler = GraphTelemetryCompiler(store, session_id)
    before = await compiler.compute_graph_diff(action_id="observed")

    commit_after_node_read()
    during = await compiler.compute_graph_diff(action_id="observed")
    after = await compiler.compute_graph_diff(action_id="observed")

    assert during == before
    assert [node["id"] for node in during["added_nodes"]] == [host_id]
    assert after["total_delta_count"] == 3
    assert after["added_edges"][0]["source_id"] == host_id


@pytest.mark.asyncio
async def test_mcp_query_graph_filters_nodes_and_keeps_edges_in_one_view(
    graph_with_interleaved_commit, commit_after_node_read
):
    store, session_id, host_id = graph_with_interleaved_commit
    server = create_mcp_server(store, default_session_id=session_id)
    args = {"schema_type": "network.host", "include_edges": True, "limit": 1}
    before = await server.call_tool("query_graph", args)

    commit_after_node_read()
    during = await server.call_tool("query_graph", args)
    after = await server.call_tool("query_graph", args)

    assert not (before.is_error or during.is_error or after.is_error)
    assert json.loads(during.content[0].text) == json.loads(before.content[0].text)
    payload = json.loads(after.content[0].text)
    assert payload["session_id"] == session_id
    assert payload["returned"] == payload["total"] == 1
    assert [node["id"] for node in payload["nodes"]] == [host_id]
    assert payload["total_edges"] == 1
    assert payload["edges"][0]["source_id"] == host_id
    assert payload["edges"][0]["target_id"] != host_id


@pytest.mark.asyncio
async def test_mcp_schema_query_keeps_limited_node_selection_when_requesting_edges(
    graph_with_interleaved_commit,
):
    store, session_id, _ = graph_with_interleaved_commit
    await store.upsert_finding(session_id, NetworkHost.create(ip="192.0.2.2"))
    server = create_mcp_server(store, default_session_id=session_id)
    args = {"schema_type": "network.host", "limit": 1}

    node_result = await server.call_tool("query_graph", args)
    graph_result = await server.call_tool("query_graph", {**args, "include_edges": True})

    assert not (node_result.is_error or graph_result.is_error)
    node_payload = json.loads(node_result.content[0].text)
    graph_payload = json.loads(graph_result.content[0].text)
    assert graph_payload["total"] == node_payload["total"] == 2
    assert graph_payload["nodes"] == node_payload["nodes"]


@pytest.mark.asyncio
async def test_mcp_inspect_entity_uses_one_committed_graph_view(
    graph_with_interleaved_commit, commit_after_node_read
):
    store, session_id, host_id = graph_with_interleaved_commit
    server = create_mcp_server(store, default_session_id=session_id)
    args = {"entity_id": host_id}
    before = await server.call_tool("inspect_entity", args)

    commit_after_node_read()
    during = await server.call_tool("inspect_entity", args)
    after = await server.call_tool("inspect_entity", args)

    assert not (before.is_error or during.is_error or after.is_error)
    assert json.loads(during.content[0].text) == json.loads(before.content[0].text)
    payload = json.loads(after.content[0].text)
    assert payload["entity"]["id"] == host_id
    assert len(payload["edges"]) == 1
    assert payload["edges"][0]["source_id"] == host_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "arguments", "required_scope"),
    [
        ("query_graph", {"include_edges": True}, OperationType.GRAPH_QUERY),
        ("inspect_entity", {"entity_id": "missing"}, OperationType.GRAPH_QUERY),
        ("get_attack_path", {"source_id": "a", "target_id": "b"}, OperationType.GRAPH_QUERY),
        ("get_blast_radius", {"compromised_node_id": "a"}, OperationType.GRAPH_QUERY),
        ("get_crown_jewels", {}, OperationType.GRAPH_QUERY),
        ("get_telemetry_snapshot", {}, OperationType.TELEMETRY_READ),
        ("get_diff", {"action_id": "observed"}, OperationType.TELEMETRY_READ),
    ],
)
async def test_mcp_composite_reads_require_their_existing_scope(
    graph_with_interleaved_commit, tool_name, arguments, required_scope
):
    store, session_id, _ = graph_with_interleaved_commit
    server = create_mcp_server(store, default_session_id=session_id)
    other_scope = (
        OperationType.TELEMETRY_READ
        if required_scope == OperationType.GRAPH_QUERY
        else OperationType.GRAPH_QUERY
    )
    token = _CURRENT_AUTH_CONTEXT.set(AuthContext("other-reader", frozenset({other_scope.value})))
    try:
        result = await server.call_tool(tool_name, arguments)
        assert result.is_error
        denial = json.loads(result.content[0].text)
        assert denial["code"] == "SCOPE_BLOCKED"
        assert denial["phase"] == "authorization"
        assert "other-reader" not in result.content[0].text
    finally:
        _CURRENT_AUTH_CONTEXT.reset(token)

    token = _CURRENT_AUTH_CONTEXT.set(AuthContext("reader", frozenset({required_scope.value})))
    try:
        assert not (await server.call_tool(tool_name, arguments)).is_error
    finally:
        _CURRENT_AUTH_CONTEXT.reset(token)
