"""Verify 10 concurrent sessions with overlapping targets have zero cross-session leakage (#43)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import UUID

import pytest

from ether.graph.store import GraphStore
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.power import ActionRequest

pytestmark = pytest.mark.fast


@pytest.mark.asyncio
async def test_ten_concurrent_sessions_overlapping_targets_no_leakage(tmp_path: Path):
    """Run 10 concurrent sessions with overlapping deterministic targets and verify strict isolation."""
    store = GraphStore(str(tmp_path / "ten_sessions.db"))
    await store.initialize()
    try:
        workspace_id = await store.create_workspace("MultiSessionWS")
        num_sessions = 10
        session_ids = [
            await store.create_session(workspace_id, f"Session-{idx}")
            for idx in range(num_sessions)
        ]

        async def populate_session(idx: int, session_id: str) -> dict:
            # Shared overlapping deterministic target across all 10 sessions
            shared_host = NetworkHost.create(
                ip="192.0.2.10",
                hostname=f"shared-view-s{idx}.local",
            )
            shared_svc = NetworkService.create(
                host_ip="192.0.2.10",
                port=443,
                protocol="tcp",
                service_name=f"https-s{idx}",
            )
            # Session-unique target
            unique_host = NetworkHost.create(
                ip=f"10.10.{idx}.1",
                hostname=f"unique-s{idx}.local",
            )
            unique_svc = NetworkService.create(
                host_ip=f"10.10.{idx}.1",
                port=8000 + idx,
                protocol="tcp",
                service_name=f"svc-{idx}",
            )

            action_id = f"action-s{idx}"
            shared_host_id = await store.upsert_finding(
                session_id, shared_host, action_id=action_id
            )
            shared_svc_id = await store.upsert_finding(session_id, shared_svc, action_id=action_id)
            unique_host_id = await store.upsert_finding(
                session_id, unique_host, action_id=action_id
            )
            unique_svc_id = await store.upsert_finding(session_id, unique_svc, action_id=action_id)

            await store.add_edges(
                session_id,
                [
                    (shared_host_id, unique_host_id, f"ROUTES_S{idx}"),
                    (unique_host_id, unique_svc_id, "EXPOSES"),
                ],
                action_id=action_id,
            )

            req = ActionRequest(
                session_id=UUID(session_id),
                tool_name="nmap",
                target_entity_id=unique_host_id,
                params={"ports": f"443,{8000 + idx}", "target": f"10.10.{idx}.1"},
            )
            await store.append_event(
                session_id,
                req,
                {"session_idx": idx, "status": "ok"},
                f"Completed scan for session {idx}",
            )

            return {
                "session_id": session_id,
                "idx": idx,
                "shared_host_id": shared_host_id,
                "shared_svc_id": shared_svc_id,
                "unique_host_id": unique_host_id,
                "unique_svc_id": unique_svc_id,
                "expected_node_ids": {
                    shared_host_id,
                    shared_svc_id,
                    unique_host_id,
                    unique_svc_id,
                },
                "expected_edges": {
                    (shared_host_id, shared_svc_id, "has_service"),
                    (unique_host_id, unique_svc_id, "has_service"),
                    (shared_host_id, unique_host_id, f"ROUTES_S{idx}"),
                    (unique_host_id, unique_svc_id, "EXPOSES"),
                },
            }

        refs = await asyncio.gather(
            *(populate_session(idx, sid) for idx, sid in enumerate(session_ids))
        )

        # Deterministic overlapping IDs must match across sessions, yet remain isolated per session
        assert len({ref["shared_host_id"] for ref in refs}) == 1
        assert len({ref["shared_svc_id"] for ref in refs}) == 1

        # Verify all 10 sessions concurrently against per-session references
        async def verify_session(ref: dict) -> None:
            sid = ref["session_id"]
            idx = ref["idx"]

            nodes = await store.get_all_nodes(sid)
            assert len(nodes) == 4
            assert {n["id"] for n in nodes} == ref["expected_node_ids"]
            assert all(n["session_id"] == sid for n in nodes)

            shared_node = await store.get_node(sid, ref["shared_host_id"])
            assert shared_node is not None
            assert shared_node["data"]["hostname"] == f"shared-view-s{idx}.local"

            edges = await store.get_all_edges(sid)
            assert all(e["session_id"] == sid for e in edges)
            edge_triples = {(e["source_id"], e["target_id"], e["relation_type"]) for e in edges}
            for expected_edge in ref["expected_edges"]:
                assert expected_edge in edge_triples
            # Ensure no other session's ROUTES_S* edge leaked
            for other_idx in range(num_sessions):
                if other_idx != idx:
                    assert not any(e["relation_type"] == f"ROUTES_S{other_idx}" for e in edges)

            events = await store.get_event_log(sid)
            assert len(events) >= 1
            assert all(ev["session_id"] == sid for ev in events)
            assert any(
                ev.get("human_readable") == f"Completed scan for session {idx}" for ev in events
            )
            for other_idx in range(num_sessions):
                if other_idx != idx:
                    assert not any(
                        f"session {other_idx}" in (ev.get("human_readable") or "") for ev in events
                    )

            # Bounded projected query isolation
            projected = await store.query_nodes(
                where={"session_id": sid, "schema_type": "network.host"},
                projection=["id", "session_id", "data"],
                limit=10,
            )
            assert len(projected) == 2
            assert all(row["session_id"] == sid for row in projected)
            hostnames = {row["data"]["hostname"] for row in projected}
            assert hostnames == {f"shared-view-s{idx}.local", f"unique-s{idx}.local"}

            # Recursive CTE traversal isolation
            traversed = await store.traverse_edges(
                sid,
                ref["shared_host_id"],
                direction="outbound",
                max_depth=3,
                limit=20,
            )
            assert all(row["session_id"] == sid for row in traversed)
            assert any(
                row["source_id"] == ref["shared_host_id"]
                and row["target_id"] == ref["unique_host_id"]
                and row["relation_type"] == f"ROUTES_S{idx}"
                and row["depth"] == 1
                for row in traversed
            )
            assert any(
                row["source_id"] == ref["unique_host_id"]
                and row["target_id"] == ref["unique_svc_id"]
                and row["relation_type"] == "EXPOSES"
                and row["depth"] == 2
                for row in traversed
            )
            for other_idx in range(num_sessions):
                if other_idx != idx:
                    assert not any(
                        row["relation_type"] == f"ROUTES_S{other_idx}" for row in traversed
                    )

        await asyncio.gather(*(verify_session(ref) for ref in refs))
    finally:
        await store.close()
