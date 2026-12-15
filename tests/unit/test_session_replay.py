"""Unit tests for deterministic session state replay and canonical verification (#42)."""

from datetime import UTC, datetime, timedelta

import aiosqlite
import pytest

from ether.config import EtherSettings
from ether.graph.replay import ReplayIncompleteError, SessionReplayer
from ether.graph.store import GraphStore
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.power import ActionRequest


@pytest.mark.asyncio
@pytest.mark.fast
async def test_replay_live_session_byte_identical_across_independent_stores(tmp_path):
    """Replay a full live session into independent SQLite storage and verify byte-identical canonical state."""
    source_store = GraphStore(str(tmp_path / "source.db"))
    target_store = GraphStore(str(tmp_path / "replayed.db"))
    await source_store.initialize()
    await target_store.initialize()

    try:
        ws1 = await source_store.create_workspace("SourceWS")
        ws2 = await source_store.create_workspace("TargetWS")
        sess_id = await source_store.create_session(ws1, "InitialName")

        # Batch 1: duplicate finding in same batch should increment observation_count once
        host1 = NetworkHost.create(ip="10.0.0.1")
        svc1 = NetworkService.create(
            host_ip="10.0.0.1",
            port=443,
            protocol="tcp",
            service_name="https",
            banner="nginx",
        )
        h1_id, s1_id, _ = await source_store.upsert_findings_batch(
            sess_id, [host1, svc1, host1], action_id="act-1"
        )

        # Batch 2: second observation of host1 + new host2
        host2 = NetworkHost.create(ip="10.0.0.2")
        h2_id = (
            await source_store.upsert_findings_batch(sess_id, [host1, host2], action_id="act-2")
        )[1]

        # Mutate node data, add explicit edge, beliefs, notes, rename, move
        await source_store.update_node_data(sess_id, h1_id, {"alias": "gateway", "role": "edge"})
        await source_store.add_edges(sess_id, [(h1_id, h2_id, "peers_with")], action_id="act-3")
        await source_store.upsert_node_beliefs_batch(
            sess_id,
            [
                {
                    "node_id": s1_id,
                    "confidence": 0.85,
                    "is_honeypot": 0,
                    "is_tarpit": 0,
                    "indicators": ["valid_tls"],
                }
            ],
        )
        await source_store.save_notes("session", sess_id, "Session investigation notes.")
        await source_store.save_notes("learning", sess_id, "Learning note.")
        await source_store.rename_session(sess_id, "RenamedSession")
        await source_store.move_session(sess_id, ws2)

        # Audit-only event should not break replay
        action = ActionRequest(session_id=sess_id, tool_name="nmap", target_entity_id="10.0.0.1")
        await source_store.append_event(sess_id, action, {"status": "completed"}, "nmap finished")

        # Deterministic temporal decay and pruning
        future_now = datetime.now(UTC) + timedelta(hours=3)
        await source_store.reconcile_state_decay(sess_id, now=future_now)
        await source_store.prune_stale_nodes(
            sess_id, max_age_seconds=1, now=future_now + timedelta(days=1)
        )

        result = await SessionReplayer.replay_and_verify(source_store, target_store, sess_id)
        assert result.matches is True
        assert result.source_sha256 == result.replayed_sha256
        assert result.mismatched_sections == ()
        assert result.events_replayed > 0

        src_canon = await SessionReplayer.canonicalize_session(source_store, sess_id)
        dst_canon = await SessionReplayer.canonicalize_session(target_store, sess_id)
        assert src_canon.canonical_bytes == dst_canon.canonical_bytes
    finally:
        await source_store.close()
        await target_store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_replay_closed_sealed_session_preserves_hashes_and_sealed_state(tmp_path):
    """Replay a sealed CLOSED session into separate storage without altering source seal or hashes."""
    src_data = tmp_path / "src_data"
    dst_data = tmp_path / "dst_data"
    src_settings = EtherSettings()
    src_settings.paths.data_dir = src_data
    dst_settings = EtherSettings()
    dst_settings.paths.data_dir = dst_data

    source_store = GraphStore(str(tmp_path / "src_sealed.db"), settings=src_settings)
    target_store = GraphStore(str(tmp_path / "dst_sealed.db"), settings=dst_settings)
    await source_store.initialize()
    await target_store.initialize()

    try:
        ws_id = await source_store.create_workspace("SealedWS")
        sess_id = await source_store.create_session(ws_id, "SealedSession")

        # Populate findings including anchored migration
        svc_a = NetworkService.create(
            host_ip="192.0.2.10",
            port=443,
            protocol="tcp",
            service_name="https",
            tls_cert_sha256="deadbeef" * 8,
        )
        svc_b = NetworkService.create(
            host_ip="192.0.2.20",
            port=443,
            protocol="tcp",
            service_name="https",
            tls_cert_sha256="deadbeef" * 8,
        )
        id_a = await source_store.upsert_finding(sess_id, svc_a, action_id="act-a")
        id_b = await source_store.upsert_finding(sess_id, svc_b, action_id="act-b")

        # Seal, reopen, mutate, and re-seal
        await source_store.close_session(sess_id)
        await source_store.reopen_session(sess_id)
        await source_store.save_notes("session", sess_id, "Post-reopen note")
        await source_store.close_session(sess_id)

        assert await source_store.is_session_closed(sess_id) is True
        seal_ok_before, _ = await source_store.verify_session_seal(sess_id)
        assert seal_ok_before is True

        result = await SessionReplayer.replay_and_verify(source_store, target_store, sess_id)
        assert result.matches is True
        assert result.source_sha256 == result.replayed_sha256
        assert result.mismatched_sections == ()

        # Target session is also sealed/closed and node IDs / anchor hashes are preserved
        assert await target_store.is_session_closed(sess_id) is True
        replayed_a = await target_store.get_node(sess_id, id_a)
        replayed_b = await target_store.get_node(sess_id, id_b)
        assert replayed_a is not None and replayed_a["status"] == "stale"
        assert replayed_b is not None and replayed_b["anchor_hash"] == f"tls:{'deadbeef' * 8}"

        # Source seal remains valid and untouched
        seal_ok_after, _ = await source_store.verify_session_seal(sess_id)
        assert seal_ok_after is True
    finally:
        await source_store.close()
        await target_store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_replay_session_isolation():
    """Replaying one session must not leak entities from sibling sessions in source_store."""
    source_store = GraphStore(":memory:")
    target_store = GraphStore(":memory:")
    await source_store.initialize()
    await target_store.initialize()

    try:
        ws_id = await source_store.create_workspace("IsoWS")
        s1 = await source_store.create_session(ws_id, "SessionOne")
        s2 = await source_store.create_session(ws_id, "SessionTwo")

        await source_store.upsert_finding(s1, NetworkHost.create(ip="10.1.0.1"))
        await source_store.upsert_finding(s2, NetworkHost.create(ip="10.2.0.1"))

        await source_store.log_audit_event(s1, "evidence.expiry_denied", "fixture", "DENIED")
        await source_store.log_audit_event(s1, "evidence.expired", "fixture", "EXPIRED")
        result = await SessionReplayer.replay_and_verify(source_store, target_store, s1)
        assert result.matches is True
        assert await target_store.get_session(s2) is None
        assert len(await target_store.get_all_nodes(s1)) == 1
    finally:
        await source_store.close()
        await target_store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_replay_fails_explicitly_for_incomplete_historical_events():
    """Incomplete, missing, or corrupt historical event_log entries must raise ReplayIncompleteError."""
    source_store = GraphStore(":memory:")
    target_store = GraphStore(":memory:")
    await source_store.initialize()
    await target_store.initialize()

    try:
        # 1. Missing session / empty event_log
        with pytest.raises(ReplayIncompleteError, match="No events found"):
            await SessionReplayer.replay_session(source_store, target_store, "nonexistent-session")

        ws_id = await source_store.create_workspace("LegacyWS")
        legacy_sess = await source_store.create_session(ws_id, "LegacySess")

        # 2. Simulate historical session missing system.session.created
        async def _delete_created(db: aiosqlite.Connection) -> None:
            await db.execute(
                "DELETE FROM event_log WHERE session_id = ? AND schema_type = 'system.session.created'",
                (legacy_sess,),
            )

        await source_store.run_write_operation(_delete_created, enforce_open=False)
        await source_store.upsert_finding(legacy_sess, NetworkHost.create(ip="10.9.9.9"))

        with pytest.raises(ReplayIncompleteError, match="system.session.created"):
            await SessionReplayer.replay_session(source_store, target_store, legacy_sess)

        # 3. Corrupt finding_json in an otherwise initialized session
        corrupt_sess = await source_store.create_session(ws_id, "CorruptFindingSess")

        async def _insert_corrupt_finding(db: aiosqlite.Connection) -> None:
            await db.execute(
                """INSERT INTO event_log (session_id, schema_type, finding_json, human_readable, action_payload, result_payload)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (corrupt_sess, "network.host", "{}", "Corrupt finding", "{}", "{}"),
            )

        await source_store.run_write_operation(_insert_corrupt_finding)
        with pytest.raises(ReplayIncompleteError, match="empty finding_json"):
            await SessionReplayer.replay_session(source_store, target_store, corrupt_sess)

        # 4. Incomplete system.decay.reconciled missing 'now'
        incomplete_decay_sess = await source_store.create_session(ws_id, "IncompleteDecaySess")

        async def _insert_incomplete_decay(db: aiosqlite.Connection) -> None:
            await db.execute(
                """INSERT INTO event_log (session_id, schema_type, finding_json, human_readable, action_payload, result_payload)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    incomplete_decay_sess,
                    "system.decay.reconciled",
                    "{}",
                    "Decay without timestamp",
                    '{"action": "decay.reconciled"}',
                    "{}",
                ),
            )

        await source_store.run_write_operation(_insert_incomplete_decay)
        with pytest.raises(ReplayIncompleteError, match="missing ISO timestamp"):
            await SessionReplayer.replay_session(source_store, target_store, incomplete_decay_sess)
    finally:
        await source_store.close()
        await target_store.close()
