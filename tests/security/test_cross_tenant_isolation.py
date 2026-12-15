"""Offline synthetic cross-tenant allow/deny controls across sessions and persisted data."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import stat
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from ether.common.forensic_log import ForensicLogManager
from ether.common.session_sealer import SealState, SessionSealer
from ether.core.session import ExecutionSession
from ether.graph.store import GraphStore
from ether.mcp.security import (
    _CURRENT_AUTH_CONTEXT,
    ALL_SCOPES,
    AuthContext,
    OperationType,
    SecurityMiddleware,
)
from ether.mcp.server import create_mcp_server
from ether.registry.registry import ToolRegistry
from ether.schemas.credential import CredentialFound
from ether.schemas.network import NetworkHost
from ether.schemas.power import ActionRequest, CallerIdentity, JobStatus, JobStatusEnum


def _assert_scope_blocked(result) -> None:
    assert result.is_error is True
    payload = json.loads(result.content[0].text)
    assert payload["code"] == "SCOPE_BLOCKED"
    assert payload["phase"] == "authorization"


@pytest.mark.fast
@pytest.mark.asyncio
async def test_persisted_store_export_and_seal_isolation_between_tenants(tmp_path: Path):
    """Persisted SQLite store, session export, and Ed25519 seals isolate tenant A from B."""
    db_path = tmp_path / "scope.db"
    data_dir = tmp_path / "data"
    store = GraphStore(str(db_path))
    await store.initialize()
    try:
        ws_a = await store.create_workspace("TenantA-Scope")
        ws_b = await store.create_workspace("TenantB-Scope")
        sess_a = await store.create_session(ws_a, "Session-A")
        sess_b = await store.create_session(ws_b, "Session-B")

        host_a = NetworkHost.create(ip="192.0.2.11", hostname="tenant-a.scope.test")
        host_b = NetworkHost.create(ip="192.0.2.22", hostname="tenant-b.scope.test")
        cred_a = CredentialFound.create(
            context="ssh://192.0.2.11",
            username="alice",
            password="SYNTHETIC_TENANT_A_SECRET",
        )
        cred_b = CredentialFound.create(
            context="ssh://192.0.2.22",
            username="bob",
            password="SYNTHETIC_TENANT_B_SECRET",
        )

        node_host_a = await store.upsert_finding(sess_a, host_a, action_id="act-a-1")
        node_cred_a = await store.upsert_finding(sess_a, cred_a, action_id="act-a-2")
        node_host_b = await store.upsert_finding(sess_b, host_b, action_id="act-b-1")
        node_cred_b = await store.upsert_finding(sess_b, cred_b, action_id="act-b-2")

        # 1. Cross-session graph lookups return None / exclude other tenant's nodes
        assert await store.get_node(sess_a, node_host_a) is not None
        assert await store.get_node(sess_a, node_host_b) is None
        assert await store.get_node(sess_b, node_cred_a) is None

        nodes_a = await store.query_nodes(session_id=sess_a)
        nodes_b = await store.query_nodes(session_id=sess_b)
        assert {n["id"] for n in nodes_a} == {node_host_a, node_cred_a}
        assert {n["id"] for n in nodes_b} == {node_host_b, node_cred_b}

        # 2. Exported session DB contains only tenant A, redacts secrets, and enforces 0o600
        export_a = tmp_path / "exports" / "tenant_a.db"
        await store.export_session(sess_a, str(export_a), redact_credentials=True)
        assert stat.S_IMODE(export_a.stat().st_mode) == 0o600

        conn = sqlite3.connect(str(export_a))
        try:
            exported_sessions = {r[0] for r in conn.execute("SELECT id FROM sessions").fetchall()}
            exported_nodes = {r[0] for r in conn.execute("SELECT id FROM nodes").fetchall()}
            exported_blobs = [r[0] for r in conn.execute("SELECT data_json FROM nodes").fetchall()]
        finally:
            conn.close()

        assert exported_sessions == {sess_a}
        assert exported_nodes == {node_host_a, node_cred_a}
        assert all("SYNTHETIC_TENANT_A_SECRET" not in blob for blob in exported_blobs)
        assert all("SYNTHETIC_TENANT_B_SECRET" not in blob for blob in exported_blobs)
        assert any("[REDACTED]" in blob for blob in exported_blobs)

        # 3. Independent Ed25519 audit sealing: tampering tenant B does not invalidate tenant A
        for sess, act_id, target in (
            (sess_a, "act-a-1", "192.0.2.11"),
            (sess_b, "act-b-1", "192.0.2.22"),
        ):
            spooler, log_path = ForensicLogManager.open_action_spool(
                sess, act_id, "nmap", target, data_dir=str(data_dir)
            )
            spooler.write(f"synthetic output for {target}\n")
            spooler.close()
            ForensicLogManager.record_action_completion(
                sess, act_id, "nmap", target, 0, log_path, data_dir=str(data_dir)
            )

        sealer = SessionSealer(store=store, data_dir=data_dir)
        receipt_a = await sealer.seal_session(sess_a)
        receipt_b = await sealer.seal_session(sess_b)
        assert receipt_a.state == SealState.SEALED.value
        assert receipt_b.state == SealState.SEALED.value

        manifest_b = ForensicLogManager.get_manifest_path(sess_b, data_dir=str(data_dir))
        manifest_b.write_text(
            manifest_b.read_text(encoding="utf-8") + '{"tamper":1}\n', encoding="utf-8"
        )

        ok_a, msg_a = SessionSealer.verify_seal(sess_a, data_dir=data_dir)
        ok_b, _ = SessionSealer.verify_seal(sess_b, data_dir=data_dir)
        assert ok_a, msg_a
        assert not ok_b
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_mcp_cross_tenant_allow_deny_and_concurrent_isolation(tmp_path: Path):
    """Token-scoped tenants are allowed on own session, denied on peer, and isolated concurrently."""
    db_path = tmp_path / "mcp_scope.db"
    data_dir = tmp_path / "mcp_data"
    store = GraphStore(str(db_path))
    await store.initialize()
    try:
        ws_a = await store.create_workspace("WS-A")
        ws_b = await store.create_workspace("WS-B")
        sess_a = await store.create_session(ws_a, "TenantA")
        sess_b = await store.create_session(ws_b, "TenantB")

        node_a = await store.upsert_finding(
            sess_a, NetworkHost.create(ip="192.0.2.31", hostname="alpha.scope"), action_id="act-a"
        )
        node_b = await store.upsert_finding(
            sess_b, NetworkHost.create(ip="192.0.2.32", hostname="beta.scope"), action_id="act-b"
        )

        act_a_id = uuid4()
        act_b_id = uuid4()
        for sess, act_id, marker in (
            (sess_a, act_a_id, "TENANT_A_LOG"),
            (sess_b, act_b_id, "TENANT_B_LOG"),
        ):
            log_dir = data_dir / "logs" / "sessions" / sess
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / f"probe_{act_id}.log").write_text(f"{marker}\n", encoding="utf-8")

        exec_sess = ExecutionSession(store=store)
        for sess, act_id, target, owner in (
            (sess_a, act_a_id, "192.0.2.31", "tenant-a"),
            (sess_b, act_b_id, "192.0.2.32", "tenant-b"),
        ):
            exec_sess.register_action(
                ActionRequest(
                    action_id=act_id,
                    tool_name="nmap",
                    target=target,
                    session_id=sess,
                    caller=CallerIdentity.local_stdio(owner),
                )
            )
            exec_sess.register_job(
                JobStatus(
                    job_id=act_id,
                    session_id=sess,
                    tool_name="nmap",
                    target=target,
                    status=JobStatusEnum.RUNNING,
                )
            )

        dispatched: list[str] = []

        class _NoOpGateway:
            def __init__(self) -> None:
                self.store = store
                self.policy = SimpleNamespace(value="safe")

            async def authorize_request(self, action, **_kwargs):
                dispatched.append(str(action.session_id))
                return action

        mw = SecurityMiddleware(
            signing_secret="synthetic-scope-secret",
            static_admin_token="admin-a-only",
            static_admin_scopes=ALL_SCOPES,
            static_admin_allowed_sessions=[sess_a],
        )
        server = create_mcp_server(
            store,
            default_session_id=sess_a,
            gateway=_NoOpGateway(),  # type: ignore[arg-type]
            registry=ToolRegistry(),
            execution_session=exec_sess,
            security_middleware=mw,
            data_dir=str(data_dir),
        )

        tok_a = mw.issue_token("tenant-a", ALL_SCOPES, allowed_sessions=[sess_a])
        tok_b = mw.issue_token("tenant-b", ALL_SCOPES, allowed_sessions=[sess_b])
        tok_empty = mw.issue_token("tenant-none", ALL_SCOPES, allowed_sessions=[])

        ctx_a = await mw.authenticate_request(
            headers={"authorization": f"Bearer {tok_a}"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
        ctx_b = await mw.authenticate_request(
            headers={"authorization": f"Bearer {tok_b}"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
        ctx_empty = await mw.authenticate_request(
            headers={"authorization": f"Bearer {tok_empty}"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
        ctx_admin_a = await mw.authenticate_request(
            headers={"authorization": "Bearer admin-a-only"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )

        # Positive controls: each tenant reads own session & logs
        for ctx, own_sess, own_node, own_act, marker in (
            (ctx_a, sess_a, node_a, act_a_id, "TENANT_A_LOG"),
            (ctx_b, sess_b, node_b, act_b_id, "TENANT_B_LOG"),
            (ctx_admin_a, sess_a, node_a, act_a_id, "TENANT_A_LOG"),
        ):
            tok = _CURRENT_AUTH_CONTEXT.set(ctx)
            try:
                q_res = await server.call_tool("query_graph", {"session_id": own_sess})
                assert q_res.is_error is False
                assert json.loads(q_res.content[0].text)["session_id"] == own_sess

                i_res = await server.call_tool(
                    "inspect_entity", {"entity_id": own_node, "session_id": own_sess}
                )
                assert i_res.is_error is False

                l_res = await server.call_tool(
                    "read_action_log", {"action_id": str(own_act), "session_id": own_sess}
                )
                assert l_res.is_error is False
                assert marker in json.loads(l_res.content[0].text)["log"]
            finally:
                _CURRENT_AUTH_CONTEXT.reset(tok)

        # Negative controls: cross-tenant reads, writes, and empty allowed_sessions are blocked
        for ctx, forbidden_sess, forbidden_node, forbidden_act in (
            (ctx_a, sess_b, node_b, act_b_id),
            (ctx_b, sess_a, node_a, act_a_id),
            (ctx_admin_a, sess_b, node_b, act_b_id),
            (ctx_empty, sess_a, node_a, act_a_id),
            (ctx_empty, sess_b, node_b, act_b_id),
        ):
            tok = _CURRENT_AUTH_CONTEXT.set(ctx)
            try:
                _assert_scope_blocked(
                    await server.call_tool("query_graph", {"session_id": forbidden_sess})
                )
                _assert_scope_blocked(
                    await server.call_tool(
                        "inspect_entity",
                        {"entity_id": forbidden_node, "session_id": forbidden_sess},
                    )
                )
                _assert_scope_blocked(
                    await server.call_tool(
                        "read_action_log",
                        {"action_id": str(forbidden_act), "session_id": forbidden_sess},
                    )
                )
                _assert_scope_blocked(
                    await server.call_tool(
                        "execute_tool",
                        {"tool_name": "nmap", "target": "192.0.2.32", "session_id": forbidden_sess},
                    )
                )
                _assert_scope_blocked(
                    await server.call_tool(
                        "audit_drift",
                        {
                            "baseline": json.dumps({"nodes": [], "edges": []}),
                            "session_id": forbidden_sess,
                            "record_findings": True,
                        },
                    )
                )
                _assert_scope_blocked(
                    await server.call_tool("abort_action", {"action_id": str(forbidden_act)})
                )
            finally:
                _CURRENT_AUTH_CONTEXT.reset(tok)

        assert dispatched == []
        # Denied mutations did not alter tenant B's persisted nodes
        assert {n["id"] for n in await store.query_nodes(session_id=sess_b)} == {node_b}

        # Concurrent execution: tenant A and tenant B never bleed AuthContext
        async def _query_as(ctx: AuthContext, sess: str) -> str:
            tok = _CURRENT_AUTH_CONTEXT.set(ctx)
            try:
                await asyncio.sleep(0)
                res = await server.call_tool("query_graph", {"session_id": sess})
                assert res.is_error is False
                return json.loads(res.content[0].text)["session_id"]
            finally:
                _CURRENT_AUTH_CONTEXT.reset(tok)

        results = await asyncio.gather(_query_as(ctx_a, sess_a), _query_as(ctx_b, sess_b))
        assert results == [sess_a, sess_b]
    finally:
        await store.close()
