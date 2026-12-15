"""Hermetic integration tests for Ether public SDK compatibility (#164)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

import ether
from ether import (
    BaseFinding,
    Ether,
    EtherSettings,
    GatePolicy,
    GraphStore,
    SessionSealer,
    ToolRegistry,
)
from ether.graph.store import SessionSealedError
from ether.schemas.credential import CredentialFound
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.power import InterfaceType


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_compatibility_public_api_and_no_live_launches(tmp_path: Path) -> None:
    """Verify public SDK exports, metadata search, and gateway denial without live launches."""
    for name in (
        "Ether",
        "EtherSettings",
        "GatePolicy",
        "GraphStore",
        "SessionSealer",
        "ToolRegistry",
        "BaseFinding",
        "__version__",
    ):
        assert hasattr(ether, name)
        assert name in ether.__all__

    assert issubclass(NetworkHost, BaseFinding)
    cfg = EtherSettings.load(data_dir=str(tmp_path / "data"))
    reg = ToolRegistry(settings=cfg)
    reg.load_tools()
    assert len(reg.list_tools()) >= 1

    async with Ether.open(
        db_path=str(tmp_path / "sdk.db"),
        data_dir=str(tmp_path / "data"),
        policy=GatePolicy.SAFE,
        settings=cfg,
    ) as sdk:
        assert sdk.caller.interface == InterfaceType.SDK
        tools = sdk.search_tools(query="nmap")
        assert isinstance(tools, list) and len(tools) >= 1

        with patch.object(
            sdk.exec_session, "dispatch", side_effect=AssertionError("unexpected dispatch")
        ) as dispatch:
            blocked = await sdk.run("nmap", "169.254.169.254")
            dispatch.assert_not_called()
        assert blocked["is_error"] is True
        assert blocked.get("error_category") == "SCOPE_BLOCKED"


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_compatibility_two_sessions_isolated(tmp_path: Path) -> None:
    """Verify two sessions in one store remain strictly isolated across SDK reads."""
    async with Ether.open(
        db_path=str(tmp_path / "isolated.db"),
        data_dir=str(tmp_path / "data"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        ws_a = await sdk.store.create_workspace("Workspace Session A")
        ws_b = await sdk.store.create_workspace("Workspace Session B")
        sess_a = await sdk.store.create_session(ws_a, "alpha")
        sess_b = await sdk.store.create_session(ws_b, "beta")

        host_a_id = await sdk.store.upsert_finding(
            sess_a,
            NetworkHost.create(ip="192.0.2.10", hostname="alpha.local"),
        )
        svc_a_id = await sdk.store.upsert_finding(
            sess_a,
            NetworkService.create(
                host_ip="192.0.2.10", port=8443, protocol="tcp", service_name="https"
            ),
        )
        await sdk.store.upsert_finding(
            sess_b,
            NetworkHost.create(ip="198.51.100.40", hostname="beta.local"),
        )

        nodes_a = await sdk.query(session_id=sess_a)
        nodes_b = await sdk.query(session_id=sess_b)
        assert {n["pik"].get("ip") for n in nodes_a if n["schema_type"] == "network.host"} == {
            "192.0.2.10"
        }
        assert {n["pik"].get("ip") for n in nodes_b if n["schema_type"] == "network.host"} == {
            "198.51.100.40"
        }

        graph_a = await sdk.graph(session_id=sess_a)
        graph_b = await sdk.graph(session_id=sess_b)
        assert graph_a["total_nodes"] == 2
        assert graph_a["total_edges"] == 1
        assert graph_b["total_nodes"] == 1
        assert graph_b["total_edges"] == 0

        blast_a = await sdk.blast_radius(host_a_id, session_id=sess_a)
        assert blast_a["count"] == 1
        assert blast_a["reachable_ids"] == [svc_a_id]


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_compatibility_persistence_and_recovery_across_restart(tmp_path: Path) -> None:
    """Verify graph state persists and recovers cleanly when reopening Ether.open()."""
    db_path = tmp_path / "persist.db"
    data_dir = tmp_path / "data"

    async with Ether.open(
        db_path=str(db_path),
        data_dir=str(data_dir),
        policy=GatePolicy.SAFE,
    ) as sdk:
        ws = await sdk.store.create_workspace("Restart Workspace")
        sess_id = await sdk.store.create_session(ws, "persisted")
        host_id = await sdk.store.upsert_finding(
            sess_id,
            NetworkHost.create(ip="203.0.113.5", hostname="persist.local"),
        )
        svc_id = await sdk.store.upsert_finding(
            sess_id,
            NetworkService.create(
                host_ip="203.0.113.5", port=22, protocol="tcp", service_name="ssh"
            ),
        )

    async with Ether.open(
        db_path=str(db_path),
        data_dir=str(data_dir),
        policy=GatePolicy.SAFE,
        session_id=sess_id,
    ) as reopened:
        rows = await reopened.query()
        assert len(rows) == 2
        graph = await reopened.graph()
        assert graph["total_nodes"] == 2
        assert graph["total_edges"] == 1
        blast = await reopened.blast_radius(host_id)
        assert blast["count"] == 1
        assert blast["reachable_ids"] == [svc_id]
        assert isinstance(await reopened.diff(), dict)
        assert isinstance(await reopened.snapshot(), dict)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_compatibility_sealed_rejection_and_safe_export(tmp_path: Path) -> None:
    """Verify redacted export and SessionSealer write rejection."""
    db_path = tmp_path / "seal.db"
    data_dir = tmp_path / "data"
    export_db = tmp_path / "safe-export.db"
    secret = "sdk-only-secret-password-42"

    async with Ether.open(
        db_path=str(db_path),
        data_dir=str(data_dir),
        policy=GatePolicy.SAFE,
    ) as sdk:
        ws = await sdk.store.create_workspace("Seal Workspace")
        sealed_sess = await sdk.store.create_session(ws, "sealed-run")
        open_sess = await sdk.store.create_session(ws, "open-run")

        await sdk.store.upsert_finding(
            sealed_sess,
            NetworkHost.create(ip="192.0.2.50"),
        )
        await sdk.store.upsert_finding(
            sealed_sess,
            CredentialFound.create(
                context="sdk-auth",
                username="tenant",
                password=secret,
                host_ip="192.0.2.50",
            ),
        )

        await sdk.store.export_session(sealed_sess, str(export_db), redact_credentials=True)
        with pytest.raises(FileExistsError):
            await sdk.store.export_session(sealed_sess, str(export_db), redact_credentials=True)

        exported_store = GraphStore(str(export_db))
        await exported_store.initialize()
        try:
            exported_nodes = await exported_store.get_all_nodes(sealed_sess)
            assert len(exported_nodes) == 2
            assert secret not in json.dumps(exported_nodes, sort_keys=True)
        finally:
            await exported_store.close()

        sealer = SessionSealer(store=sdk.store, data_dir=str(data_dir))
        receipt = await sealer.seal_session(sealed_sess)
        assert receipt.state == "SEALED"
        ok, reason = SessionSealer.verify_seal(sealed_sess, data_dir=str(data_dir))
        assert ok is True, reason
        assert await sdk.store.is_session_closed(sealed_sess) is True

        with pytest.raises(SessionSealedError):
            await sdk.store.upsert_finding(
                sealed_sess,
                NetworkHost.create(ip="192.0.2.51"),
            )

        await sdk.store.upsert_finding(
            open_sess,
            NetworkHost.create(ip="192.0.2.52"),
        )
        assert len(await sdk.query(session_id=open_sess)) == 1


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_compatibility_graceful_degradation_inactive_optional_indexes(
    tmp_path: Path,
) -> None:
    """Verify exact/structured SDK reads succeed when optional FTS5 and sqlite-vec are inactive."""
    async with Ether.open(
        db_path=str(tmp_path / "degraded.db"),
        data_dir=str(tmp_path / "data"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        ws = await sdk.store.create_workspace("Index Degradation Workspace")
        sess = await sdk.store.create_session(ws, "no-optional-indexes")
        await sdk.store.upsert_finding(
            sess,
            NetworkHost.create(ip="192.0.2.77", hostname="degraded.local"),
        )

        sdk.store.vector_index.sqlite_vec_available = False
        sdk.store.fts_index.fts5_available = False

        assert await sdk.store.semantic_search(sess, "degraded") == []
        assert await sdk.store.keyword_search(sess, "degraded") == []

        hybrid = await sdk.store.search_findings(sess, query="degraded")
        assert hybrid["degraded"] is True
        assert set(hybrid["unavailable_indexes"]) >= {"fts5", "sqlite_vec"}

        exact = await sdk.query(schema_type="network.host", session_id=sess)
        assert len(exact) == 1
        assert exact[0]["pik"]["ip"] == "192.0.2.77"
