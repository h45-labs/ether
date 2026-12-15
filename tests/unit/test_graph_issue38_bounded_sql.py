"""Focused tests for Issue #38 bounded SQL in telemetry, analytics, and decay."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta

import pytest

from ether.graph.analytics import GraphAnalyticsEngine
from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.network import NetworkHost, NetworkService


def _forbid_full_load(*_args, **_kwargs):
    raise AssertionError("Full-session graph load must not be called on hot path")


@pytest.mark.asyncio
@pytest.mark.fast
async def test_compute_graph_diff_avoids_full_loads_and_preserves_isolation(monkeypatch):
    """Verify compute_graph_diff avoids get_graph/get_all_* and isolates sessions."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("IsoWS")
        sess_a = await store.create_session(ws_id, "SessionA")
        sess_b = await store.create_session(ws_id, "SessionB")

        h_old = NetworkHost.create(ip="10.0.0.1")
        h_old_id = await store.upsert_finding(sess_a, h_old, action_id="act_old")
        async with store._get_conn() as db:
            await db.execute(
                "UPDATE nodes SET created_at = '2020-01-01 00:00:00', updated_at = '2020-01-01 00:00:00' WHERE session_id = ? AND id = ?",
                (sess_a, h_old_id),
            )
            await db.commit()

        h_new = NetworkHost.create(ip="10.0.0.2")
        await store.upsert_finding(sess_a, h_new, action_id="act_new")
        svc_new = NetworkService.create(host_ip="10.0.0.2", port=443, service_name="https")
        await store.upsert_finding(sess_a, svc_new, action_id="act_new")

        # Noise in sess_b with same action_id must not leak into sess_a diff
        h_b = NetworkHost.create(ip="172.16.0.1")
        await store.upsert_finding(sess_b, h_b, action_id="act_new")

        monkeypatch.setattr(store, "get_graph", _forbid_full_load)
        monkeypatch.setattr(store, "get_all_nodes", _forbid_full_load)
        monkeypatch.setattr(store, "get_all_edges", _forbid_full_load)

        compiler = GraphTelemetryCompiler(store, sess_a)

        diff_action = await compiler.compute_graph_diff(action_id="act_new")
        assert len(diff_action["added_nodes"]) == 2
        assert len(diff_action["added_edges"]) == 1
        assert diff_action["status_breakdown"] == {"confirmed": 3, "flapping": 0, "stale": 0}

        diff_ts = await compiler.compute_graph_diff(baseline_timestamp="2025-01-01 00:00:00")
        assert len(diff_ts["added_nodes"]) == 2
        assert len(diff_ts["added_edges"]) == 1
        assert diff_ts["status_breakdown"] == {"confirmed": 3, "flapping": 0, "stale": 0}

        diff_empty = await compiler.compute_graph_diff()
        assert diff_empty["added_nodes"] == []
        assert diff_empty["updated_nodes"] == []
        assert diff_empty["added_edges"] == []
        assert diff_empty["status_breakdown"] == {"confirmed": 3, "flapping": 0, "stale": 0}
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_compute_graph_diff_sealed_session_and_ttl_transitions(monkeypatch):
    """Verify sealed sessions and TTL transitions work with bounded SQL."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("SealWS")
        sess_id = await store.create_session(ws_id, "SealSess")

        host = NetworkHost.create(ip="10.10.10.1")
        host.ttl_seconds = 60
        host_id = await store.upsert_finding(sess_id, host, action_id="act_1")

        # Age node beyond TTL
        old_seen = (datetime.now(UTC) - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
        async with store._get_conn() as db:
            await db.execute(
                "UPDATE nodes SET last_seen_at = ? WHERE session_id = ? AND id = ?",
                (old_seen, sess_id, host_id),
            )
            await db.commit()

        monkeypatch.setattr(store, "get_graph", _forbid_full_load)
        compiler = GraphTelemetryCompiler(store, sess_id)

        diff_open = await compiler.compute_graph_diff(action_id="act_1")
        assert diff_open["status_breakdown"] == {"confirmed": 0, "flapping": 0, "stale": 1}
        assert len(diff_open["added_nodes"]) == 1
        assert diff_open["added_nodes"][0]["new_attributes"] == {"status": "stale"}

        await store.close_session(sess_id)
        diff_sealed = await compiler.compute_graph_diff(action_id="act_1")
        assert diff_sealed["status_breakdown"] == {"confirmed": 0, "flapping": 0, "stale": 1}
        assert len(diff_sealed["added_nodes"]) == 1
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_evaluate_and_persist_avoids_full_loads_and_isolates_sessions(monkeypatch):
    """Verify evaluate_and_persist uses projected SQL without get_all_nodes/get_all_edges."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("BeliefWS")
        sess_a = await store.create_session(ws_id, "BeliefA")
        sess_b = await store.create_session(ws_id, "BeliefB")

        h_a = NetworkHost.create(ip="10.1.0.1")
        h_a_id = await store.upsert_finding(sess_a, h_a)
        svc_a = NetworkService.create(host_ip="10.1.0.1", port=22, service_name="ssh")
        svc_a_id = await store.upsert_finding(sess_a, svc_a)

        h_b = NetworkHost.create(ip="10.2.0.1")
        await store.upsert_finding(sess_b, h_b)

        # Compute expected beliefs before monkeypatching
        raw_nodes = await store.get_all_nodes(sess_a)
        raw_edges = await store.get_all_edges(sess_a)
        expected = GraphAnalyticsEngine(raw_nodes, raw_edges).evaluate_deception()

        monkeypatch.setattr(store, "get_all_nodes", _forbid_full_load)
        monkeypatch.setattr(store, "get_all_edges", _forbid_full_load)

        persisted = await GraphAnalyticsEngine.evaluate_and_persist(store, sess_a)
        persisted_by_id = {row["node_id"]: row for row in persisted}
        assert set(persisted_by_id.keys()) == {h_a_id, svc_a_id}
        for nid, exp in expected.items():
            assert persisted_by_id[nid]["confidence"] == pytest.approx(exp["confidence"])
            assert bool(persisted_by_id[nid]["is_honeypot"]) is exp["is_honeypot"]
            assert bool(persisted_by_id[nid]["is_tarpit"]) is exp["is_tarpit"]

        assert await store.list_node_beliefs(sess_b) == []
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.benchmark
async def test_compute_graph_diff_100k_nodes_under_250ms(tmp_path):
    """Verify 100k-node diff completes under 250ms for both action_id and baseline_timestamp."""
    db_path = str(tmp_path / "bench_100k.db")
    store = GraphStore(db_path)
    await store.initialize()
    try:
        ws_id = await store.create_workspace("BenchWS")
        sess_id = await store.create_session(ws_id, "BenchSess")
        recent_ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")

        rows = []
        for i in range(100_000):
            nid = f"node_{i:06d}"
            ip = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
            pik = json.dumps({"ip": ip})
            data = json.dumps({"ip": ip})
            rows.append(
                (
                    sess_id,
                    nid,
                    "network.host",
                    pik,
                    data,
                    "confirmed",
                    "act_old",
                    "act_old",
                    1,
                    3600,
                    recent_ts,
                    "2020-01-01 00:00:00",
                    "2020-01-01 00:00:00",
                )
            )
        for i in range(10):
            nid = f"node_new_{i:06d}"
            ip = f"192.168.1.{i}"
            pik = json.dumps({"ip": ip})
            data = json.dumps({"ip": ip})
            rows.append(
                (
                    sess_id,
                    nid,
                    "network.host",
                    pik,
                    data,
                    "confirmed",
                    "act_new",
                    "act_new",
                    1,
                    3600,
                    recent_ts,
                    recent_ts,
                    recent_ts,
                )
            )

        async with store._get_conn() as db:
            await db.executemany(
                """INSERT INTO nodes (
                       session_id, id, schema_type, pik_json, data_json, status,
                       action_id, created_action_id, observation_count, ttl_seconds,
                       last_seen_at, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            await db.commit()

        compiler = GraphTelemetryCompiler(store, sess_id)

        t0 = time.perf_counter()
        diff_action = await compiler.compute_graph_diff(action_id="act_new")
        action_ms = (time.perf_counter() - t0) * 1000.0
        assert len(diff_action["added_nodes"]) == 10
        assert diff_action["status_breakdown"]["confirmed"] == 100_010
        assert action_ms < 250.0, f"100k action_id diff took {action_ms:.1f}ms"

        t1 = time.perf_counter()
        diff_ts = await compiler.compute_graph_diff(baseline_timestamp="2025-01-01 00:00:00")
        ts_ms = (time.perf_counter() - t1) * 1000.0
        assert len(diff_ts["added_nodes"]) == 10
        assert diff_ts["status_breakdown"]["confirmed"] == 100_010
        assert ts_ms < 250.0, f"100k baseline_timestamp diff took {ts_ms:.1f}ms"
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_evaluate_and_persist_paginated_equivalence_and_isolation(monkeypatch):
    """Verify paginated evaluate_and_persist matches in-memory oracle across multiple pages."""
    import ether.graph.analytics as analytics_mod

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("PaginatedBeliefWS")
        sess_a = await store.create_session(ws_id, "SessA")
        sess_b = await store.create_session(ws_id, "SessB")

        # Host + multiple services (banner honeypot, tarpit, corroborated service, IP-fallback service)
        await store.upsert_finding(sess_a, NetworkHost.create(ip="10.9.0.1"))
        await store.upsert_finding(
            sess_a,
            NetworkService.create(
                host_ip="10.9.0.1", port=2222, service_name="ssh", banner="SSH-2.0-Cowrie"
            ),
        )
        await store.upsert_finding(
            sess_a,
            NetworkService.create(
                host_ip="10.9.0.1", port=8080, service_name="http", is_tarpit=True
            ),
        )
        svc_corr = NetworkService.create(host_ip="10.9.0.1", port=443, service_name="https")
        svc_corr_id = await store.upsert_finding(sess_a, svc_corr)
        await store.upsert_finding(sess_a, svc_corr)  # bump observation_count > 1

        # Older-style service without edges (relies on host_ip fallback)
        svc_no_edge = NetworkService.create(host_ip="10.9.0.1", port=9000, service_name="custom")
        svc_no_edge_id = await store.upsert_finding(sess_a, svc_no_edge)
        async with store._get_conn() as db:
            await db.execute(
                "DELETE FROM edges WHERE session_id = ? AND target_id = ?",
                (sess_a, svc_no_edge_id),
            )
            await db.commit()

        # Isolated session B noise that must not leak into sess_a
        await store.upsert_finding(sess_b, NetworkHost.create(ip="10.9.0.1"))
        await store.upsert_finding(
            sess_b,
            NetworkService.create(host_ip="10.9.0.1", port=22, service_name="ssh", banner="cowrie"),
        )

        # Compute oracle before forbidding full loads
        raw_nodes = await store.get_all_nodes(sess_a)  # ether-allow-full-load: test oracle
        raw_edges = await store.get_all_edges(sess_a)  # ether-allow-full-load: test oracle
        expected = GraphAnalyticsEngine(raw_nodes, raw_edges).evaluate_deception()

        monkeypatch.setattr(store, "get_all_nodes", _forbid_full_load)
        monkeypatch.setattr(store, "get_all_edges", _forbid_full_load)
        monkeypatch.setattr(store, "get_graph", _forbid_full_load)

        node_page_limits: list[int] = []
        edge_page_limits: list[int] = []
        orig_query_nodes = analytics_mod.query_nodes_projected
        orig_query_edges = analytics_mod.query_session_edges

        async def _spy_nodes(*args, **kwargs):
            node_page_limits.append(kwargs["limit"])
            return await orig_query_nodes(*args, **kwargs)

        async def _spy_edges(*args, **kwargs):
            edge_page_limits.append(kwargs["limit"])
            return await orig_query_edges(*args, **kwargs)

        monkeypatch.setattr(analytics_mod, "query_nodes_projected", _spy_nodes)
        monkeypatch.setattr(analytics_mod, "query_session_edges", _spy_edges)

        persisted = await GraphAnalyticsEngine.evaluate_and_persist(store, sess_a, page_size=2)
        assert node_page_limits and all(lim == 2 for lim in node_page_limits)
        assert len(node_page_limits) >= 6  # 5 nodes across Pass 1 & Pass 3 with page_size=2
        assert edge_page_limits and all(lim == 2 for lim in edge_page_limits)

        persisted_by_id = {row["node_id"]: row for row in persisted}
        assert set(persisted_by_id.keys()) == set(expected.keys())
        for nid, exp in expected.items():
            assert persisted_by_id[nid]["confidence"] == pytest.approx(exp["confidence"])
            assert bool(persisted_by_id[nid]["is_honeypot"]) is exp["is_honeypot"]
            assert bool(persisted_by_id[nid]["is_tarpit"]) is exp["is_tarpit"]
            assert persisted_by_id[nid]["indicators"] == exp["indicators"]

        assert "multi_tool_corroborated" in persisted_by_id[svc_corr_id]["indicators"]
        assert await store.list_node_beliefs(sess_b) == []
    finally:
        await store.close()
