"""Offline synthetic wheel consumer acceptance test for Ether SDK (#164)."""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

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


async def _run_acceptance(workdir: Path) -> None:
    data_dir = workdir / "data"
    db_path = workdir / "sdk.db"
    export_path = workdir / "exported-redacted.db"
    secret_value = "sdk-synthetic-secret-token-98765"

    # 1. Verify public API exports and in-process SDK metadata without live tool launches.
    for symbol in (
        "Ether",
        "EtherSettings",
        "GatePolicy",
        "GraphStore",
        "SessionSealer",
        "ToolRegistry",
        "BaseFinding",
        "__version__",
    ):
        assert hasattr(ether, symbol), f"Missing public export: {symbol}"
        assert symbol in ether.__all__, f"Missing from ether.__all__: {symbol}"
    assert issubclass(NetworkHost, BaseFinding)
    cfg = EtherSettings.load(data_dir=str(data_dir))
    reg = ToolRegistry(settings=cfg)
    reg.load_tools()
    assert len(reg.list_tools()) >= 1

    async with Ether.open(
        db_path=str(db_path),
        data_dir=str(data_dir),
        policy=GatePolicy.SAFE,
        settings=cfg,
    ) as sdk:
        assert sdk.caller.interface == InterfaceType.SDK
        tools = sdk.search_tools(query="nmap")
        assert isinstance(tools, list) and len(tools) >= 1

        # Scope-blocked target must be rejected at the gateway without launching any binary.
        with patch.object(
            sdk.exec_session, "dispatch", side_effect=AssertionError("unexpected dispatch")
        ) as dispatch:
            blocked = await sdk.run("nmap", "169.254.169.254")
            dispatch.assert_not_called()
        assert blocked["is_error"] is True
        assert blocked.get("error_category") == "SCOPE_BLOCKED"

        # 2. Two sessions isolated in the same store.
        ws_a = await sdk.store.create_workspace("Workspace Alpha")
        ws_b = await sdk.store.create_workspace("Workspace Beta")
        sess_a = await sdk.store.create_session(ws_a, "session-alpha")
        sess_b = await sdk.store.create_session(ws_b, "session-beta")

        host_a = NetworkHost.create(ip="192.0.2.10", hostname="alpha.example.test")
        svc_a = NetworkService.create(
            host_ip="192.0.2.10", port=443, protocol="tcp", service_name="https"
        )
        cred_a = CredentialFound.create(
            context="alpha-portal",
            username="sdk_user",
            password=secret_value,
            host_ip="192.0.2.10",
        )
        host_b = NetworkHost.create(ip="198.51.100.20", hostname="beta.example.test")

        host_a_id = await sdk.store.upsert_finding(sess_a, host_a)
        await sdk.store.upsert_finding(sess_a, svc_a)
        await sdk.store.upsert_finding(sess_a, cred_a)
        await sdk.store.upsert_finding(sess_b, host_b)

        nodes_a = await sdk.query(session_id=sess_a)
        nodes_b = await sdk.query(session_id=sess_b)
        ips_a = {n["pik"].get("ip") for n in nodes_a if n["schema_type"] == "network.host"}
        ips_b = {n["pik"].get("ip") for n in nodes_b if n["schema_type"] == "network.host"}
        assert ips_a == {"192.0.2.10"}, ips_a
        assert ips_b == {"198.51.100.20"}, ips_b

        graph_a = await sdk.graph(session_id=sess_a)
        graph_b = await sdk.graph(session_id=sess_b)
        assert graph_a["total_nodes"] == 3
        assert graph_a["total_edges"] >= 2
        assert graph_b["total_nodes"] == 1
        assert graph_b["total_edges"] == 0

        blast_a = await sdk.blast_radius(host_a_id, session_id=sess_a)
        assert blast_a["count"] >= 2

        diff_a = await sdk.diff(session_id=sess_a)
        assert isinstance(diff_a, dict)
        snap_a = await sdk.snapshot(session_id=sess_a)
        assert isinstance(snap_a, dict)

    # 3. Persistence and recovery across restart (fresh Ether.open against same db_path).
    async with Ether.open(
        db_path=str(db_path),
        data_dir=str(data_dir),
        policy=GatePolicy.SAFE,
        session_id=sess_a,
    ) as reopened:
        recovered_a = await reopened.query()
        assert len(recovered_a) == 3
        recovered_graph_a = await reopened.graph()
        assert recovered_graph_a["total_nodes"] == 3
        assert recovered_graph_a["total_edges"] >= 2

        recovered_b = await reopened.query(session_id=sess_b)
        assert len(recovered_b) == 1
        assert recovered_b[0]["pik"].get("ip") == "198.51.100.20"

        # 4. Safe redacted export (must not overwrite existing files or leak plaintext secrets).
        await reopened.store.export_session(sess_a, str(export_path), redact_credentials=True)
        try:
            await reopened.store.export_session(sess_a, str(export_path), redact_credentials=True)
            raise AssertionError("Expected FileExistsError when exporting to existing path")
        except FileExistsError:
            pass

        exported_store = GraphStore(str(export_path))
        await exported_store.initialize()
        try:
            exported_nodes = await exported_store.get_all_nodes(sess_a)
            assert len(exported_nodes) == 3
            serialized = json.dumps(exported_nodes, sort_keys=True)
            assert secret_value not in serialized, "Secret leaked in redacted export"
        finally:
            await exported_store.close()

        # 5. Sealed rejection: seal sess_a, verify Ed25519 receipt, reject further writes to sess_a.
        sealer = SessionSealer(store=reopened.store, data_dir=str(data_dir))
        receipt = await sealer.seal_session(sess_a)
        assert receipt.state == "SEALED"
        verified, reason = SessionSealer.verify_seal(sess_a, data_dir=str(data_dir))
        assert verified is True, reason
        assert await reopened.store.is_session_closed(sess_a) is True

        try:
            await reopened.store.upsert_finding(
                sess_a,
                NetworkHost.create(ip="192.0.2.99"),
            )
            raise AssertionError("Expected SessionSealedError on sealed session write")
        except SessionSealedError:
            pass

        # Unsealed session B remains writable.
        await reopened.store.upsert_finding(
            sess_b,
            NetworkHost.create(ip="198.51.100.21"),
        )
        assert len(await reopened.query(session_id=sess_b)) == 2

        # 6. Gracefully handle inactive optional indexes (vector + FTS5 disabled).
        reopened.store.vector_index.sqlite_vec_available = False
        reopened.store.fts_index.fts5_available = False

        sem_results = await reopened.store.semantic_search(sess_a, "https service")
        assert sem_results == []
        kw_results = await reopened.store.keyword_search(sess_a, "alpha")
        assert kw_results == []
        hybrid = await reopened.store.search_findings(sess_a, query="alpha")
        assert hybrid["degraded"] is True
        assert "fts5" in hybrid["unavailable_indexes"]
        assert "sqlite_vec" in hybrid["unavailable_indexes"]
        # Exact structured reads still succeed.
        assert len(await reopened.query(schema_type="network.host", session_id=sess_a)) == 1


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="ether-sdk-smoke-") as tmp:
        asyncio.run(_run_acceptance(Path(tmp)))


if __name__ == "__main__":
    main()
