"""Hermetic unit tests for projected node queries and recursive CTE edge traversal (#37)."""

from __future__ import annotations

import aiosqlite
import pytest
import pytest_asyncio

from ether.graph.crypto import CryptoEngine
from ether.graph.query import MAX_QUERY_LIMIT, MAX_TRAVERSAL_DEPTH
from ether.graph.store import GraphStore
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.web import WebEndpoint

pytestmark = pytest.mark.fast


@pytest_asyncio.fixture
async def seeded_store(tmp_path):
    store = GraphStore(str(tmp_path / "projected_query.db"))
    await store.initialize()
    try:
        ws_id = await store.create_workspace("QueryWS")
        s1 = await store.create_session(ws_id, "Session1")
        s2 = await store.create_session(ws_id, "Session2")

        h1 = await store.upsert_finding(
            s1, NetworkHost.create(ip="10.0.0.1", hostname="alpha.local"), action_id="act-1"
        )
        h2 = await store.upsert_finding(
            s1, NetworkHost.create(ip="10.0.0.2", hostname="beta.local"), action_id="act-2"
        )
        svc1 = await store.upsert_finding(
            s1,
            NetworkService.create(
                host_ip="10.0.0.1", port=443, protocol="tcp", service_name="https"
            ),
            action_id="act-1",
        )
        ep1 = await store.upsert_finding(
            s1,
            WebEndpoint.create(url="https://alpha.local/login", method="GET", status_code=200),
            action_id="act-2",
        )
        # Re-observe h1 so observation_count becomes 2
        await store.upsert_finding(
            s1, NetworkHost.create(ip="10.0.0.1", hostname="alpha.local"), action_id="act-3"
        )

        # Mark h2 stale to verify stale filtering
        async def _mark_stale(db: aiosqlite.Connection) -> None:
            await db.execute(
                "UPDATE nodes SET status = 'stale' WHERE session_id = ? AND id = ?",
                (s1, h2),
            )

        await store._run_write(_mark_stale, session_id=s1)

        # Session 2 overlapping target + extra edge
        s2_h1 = await store.upsert_finding(
            s2, NetworkHost.create(ip="10.0.0.1", hostname="other.local"), action_id="act-s2"
        )
        s2_svc = await store.upsert_finding(
            s2,
            NetworkService.create(
                host_ip="10.0.0.1", port=8443, protocol="tcp", service_name="alt"
            ),
            action_id="act-s2",
        )

        # Graph edges in s1: h1 -> svc1 -> ep1, plus cycle ep1 -> h1 and self-loop h1 -> h1
        await store.add_edges(
            s1,
            [
                (h1, svc1, "EXPOSES"),
                (svc1, ep1, "SERVES"),
                (ep1, h1, "CALLBACKS"),
                (h1, h1, "SELF"),
                (h1, h2, "PEERS"),
            ],
            action_id="act-edges",
        )
        await store.add_edges(s2, [(s2_h1, s2_svc, "EXPOSES")], action_id="act-s2-edges")

        yield {
            "store": store,
            "s1": s1,
            "s2": s2,
            "h1": h1,
            "h2": h2,
            "svc1": svc1,
            "ep1": ep1,
            "s2_h1": s2_h1,
            "s2_svc": s2_svc,
        }
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_query_nodes_projection_and_no_full_materialization(seeded_store, monkeypatch):
    store: GraphStore = seeded_store["store"]
    s1 = seeded_store["s1"]

    executed_sql: list[str] = []
    orig_execute = aiosqlite.Connection.execute

    def spy_execute(conn, sql, parameters=None):
        executed_sql.append(sql)
        return orig_execute(conn, sql, parameters)

    monkeypatch.setattr(aiosqlite.Connection, "execute", spy_execute)

    rows = await store.query_nodes(
        where={"session_id": s1, "schema_type": "network.host"},
        projection=["id", "schema_type", "observation_count"],
        limit=10,
    )

    assert len(rows) == 1
    assert set(rows[0].keys()) == {"id", "schema_type", "observation_count"}
    assert rows[0]["id"] == seeded_store["h1"]
    assert rows[0]["observation_count"] == 2

    node_sql = [s for s in executed_sql if "FROM nodes" in s]
    assert len(node_sql) == 1
    assert "SELECT id, schema_type, observation_count FROM nodes" in node_sql[0]
    assert "data_json" not in node_sql[0]
    assert "pik_json" not in node_sql[0]
    assert "LIMIT ? OFFSET ?" in node_sql[0]


@pytest.mark.asyncio
async def test_query_nodes_filters_pagination_and_stale(seeded_store):
    store: GraphStore = seeded_store["store"]
    s1 = seeded_store["s1"]

    # Default excludes stale (h2)
    active = await store.query_nodes(
        session_id=s1,
        projection=["id", "status"],
        order_by=[("id", "ASC")],
        limit=10,
    )
    assert len(active) == 3
    assert seeded_store["h2"] not in [r["id"] for r in active]

    # include_stale=True includes h2
    all_nodes = await store.query_nodes(
        session_id=s1,
        projection=["id", "status"],
        order_by=[("id", "ASC")],
        include_stale=True,
        limit=10,
    )
    assert len(all_nodes) == 4

    # Pagination equivalence
    page1 = await store.query_nodes(
        session_id=s1, projection=["id"], order_by=[("id", "ASC")], limit=2, offset=0
    )
    page2 = await store.query_nodes(
        session_id=s1, projection=["id"], order_by=[("id", "ASC")], limit=2, offset=2
    )
    assert [r["id"] for r in page1 + page2] == [r["id"] for r in active]

    # Typed IN filter and int comparison filter
    filtered = await store.query_nodes(
        where={
            "session_id": s1,
            "schema_type": ["network.host", "network.service"],
            "observation_count": {"gte": 2},
        },
        projection=["id", "pik", "data"],
        limit=10,
    )
    assert len(filtered) == 1
    assert filtered[0]["id"] == seeded_store["h1"]
    assert filtered[0]["pik"] == {"ip": "10.0.0.1"}
    assert filtered[0]["data"]["hostname"] == "alpha.local"


@pytest.mark.asyncio
async def test_query_nodes_rejects_invalid_inputs(seeded_store):
    store: GraphStore = seeded_store["store"]
    s1 = seeded_store["s1"]

    with pytest.raises(ValueError, match="session_id is required"):
        await store.query_nodes(where={"schema_type": "network.host"}, limit=5)

    with pytest.raises(ValueError, match="Conflicting session_id"):
        await store.query_nodes(where={"session_id": s1}, session_id=seeded_store["s2"], limit=5)

    with pytest.raises(ValueError, match="Unsupported filter field"):
        await store.query_nodes(where={"session_id": s1, "unknown_col": "x"}, limit=5)

    with pytest.raises(ValueError, match="Unsupported projection field"):
        await store.query_nodes(where={"session_id": s1}, projection=["id", "secret_col"], limit=5)

    with pytest.raises(ValueError, match="projection must not be empty"):
        await store.query_nodes(where={"session_id": s1}, projection=[], limit=5)

    with pytest.raises(ValueError, match="Unsupported order_by field"):
        await store.query_nodes(where={"session_id": s1}, order_by=[("data", "ASC")], limit=5)

    with pytest.raises(ValueError, match="limit must be <="):
        await store.query_nodes(where={"session_id": s1}, limit=MAX_QUERY_LIMIT + 1)

    with pytest.raises(ValueError, match="limit must be >= 1"):
        await store.query_nodes(where={"session_id": s1}, limit=0)

    with pytest.raises(ValueError, match="offset must be >= 0"):
        await store.query_nodes(where={"session_id": s1}, limit=5, offset=-1)


@pytest.mark.asyncio
async def test_query_nodes_decrypts_data_when_crypto_active(tmp_path):
    crypto = CryptoEngine(b"0" * 32)
    store = GraphStore(str(tmp_path / "encrypted.db"), crypto_engine=crypto)
    await store.initialize()
    try:
        _, s1 = await store.get_or_create_workspace_session("EncWS", "EncSess")
        nid = await store.upsert_finding(
            s1, NetworkHost.create(ip="10.1.1.1", hostname="secret.internal")
        )
        # Project only id and data (schema_type fetched internally for decryption, stripped from output)
        rows = await store.query_nodes(
            where={"session_id": s1, "id": nid},
            projection=["id", "data"],
            limit=5,
        )
        assert len(rows) == 1
        assert set(rows[0].keys()) == {"id", "data"}
        assert rows[0]["data"]["hostname"] == "secret.internal"
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_traverse_edges_depth_cycles_directions_and_isolation(seeded_store):
    store: GraphStore = seeded_store["store"]
    s1 = seeded_store["s1"]
    s2 = seeded_store["s2"]
    h1 = seeded_store["h1"]
    h2 = seeded_store["h2"]
    svc1 = seeded_store["svc1"]
    ep1 = seeded_store["ep1"]

    # Outbound depth 1 from h1: auto-wired has_service + EXPOSES -> svc1, PEERS -> h2 (self-loop excluded)
    d1 = await store.traverse_edges(s1, h1, direction="outbound", max_depth=1)
    assert [(e["source_id"], e["target_id"], e["relation_type"], e["depth"]) for e in d1] == sorted(
        [
            (h1, svc1, "EXPOSES", 1),
            (h1, svc1, "has_service", 1),
            (h1, h2, "PEERS", 1),
        ],
        key=lambda x: (x[3], x[0], x[1], x[2]),
    )

    # Outbound depth 3 with cycle ep1 -> h1: terminates cleanly, does not loop back to h1
    d3 = await store.traverse_edges(s1, h1, direction="outbound", max_depth=3)
    assert all(e["depth"] <= 2 for e in d3)
    assert any(e["source_id"] == svc1 and e["target_id"] == ep1 and e["depth"] == 2 for e in d3)
    # ep1 -> h1 would revisit h1 (already in path), so cycle edge is not traversed
    assert not any(e["source_id"] == ep1 and e["target_id"] == h1 for e in d3)

    # Relation type filter
    rel_filtered = await store.traverse_edges(
        s1, h1, direction="outbound", relation_types=["EXPOSES", "SERVES"], max_depth=3
    )
    assert [(e["relation_type"], e["depth"]) for e in rel_filtered] == [
        ("EXPOSES", 1),
        ("SERVES", 2),
    ]

    # Inbound traversal from ep1
    inbound = await store.traverse_edges(s1, ep1, direction="inbound", max_depth=2)
    assert [
        (e["from_node_id"], e["to_node_id"], e["relation_type"], e["depth"]) for e in inbound
    ] == [
        (ep1, svc1, "SERVES", 1),
        (svc1, h1, "EXPOSES", 2),
        (svc1, h1, "has_service", 2),
    ]

    # Both directions from svc1
    both = await store.traverse_edges(
        s1, svc1, direction="both", relation_types=["EXPOSES", "SERVES"], max_depth=1
    )
    assert {e["to_node_id"] for e in both} == {h1, ep1}

    # Session isolation: traversing overlapping host ID in s2 yields only s2 edges, never s1 edges
    s2_res = await store.traverse_edges(s2, h1, direction="outbound", max_depth=3)
    assert all(e["session_id"] == s2 for e in s2_res)
    assert {e["target_id"] for e in s2_res} == {seeded_store["s2_svc"]}
    assert not any(e["target_id"] in {svc1, h2, ep1} for e in s2_res)
    assert await store.traverse_edges(s2, svc1, direction="outbound", max_depth=3) == []

    # Invalid parameters rejected
    with pytest.raises(ValueError, match="Unsupported traversal direction"):
        await store.traverse_edges(s1, h1, direction="sideways")

    with pytest.raises(ValueError, match="max_depth must be <="):
        await store.traverse_edges(s1, h1, max_depth=MAX_TRAVERSAL_DEPTH + 1)
