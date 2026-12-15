"""Hermetic tests for MCP centralized identity/scope checks and cross-session authorization."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from ether.core.session import ExecutionSession
from ether.graph.store import GraphStore
from ether.mcp.security import (
    _CURRENT_AUTH_CONTEXT,
    ALL_SCOPES,
    AuthContext,
    AuthError,
    OperationType,
    SecurityMiddleware,
    authorize_mcp_operation,
)
from ether.mcp.server import create_mcp_server
from ether.registry.registry import ToolRegistry
from ether.schemas.network import NetworkHost
from ether.schemas.power import ActionRequest, CallerIdentity, JobStatus, JobStatusEnum


def _assert_scope_blocked(result) -> dict:
    assert result.is_error is True
    payload = json.loads(result.content[0].text)
    assert payload["code"] == "SCOPE_BLOCKED"
    assert payload["phase"] == "authorization"
    return payload


@pytest.mark.fast
def test_centralized_operation_check_rejects_unverified_identity():
    """Unverified AuthContext subjects or methods are rejected even with wildcard scopes."""
    for bad_ctx in (
        AuthContext(subject="", scopes=frozenset({"*"}), transport="http"),
        AuthContext(subject="   ", scopes=ALL_SCOPES, transport="stdio"),
        AuthContext(
            subject="spoofed",
            scopes=ALL_SCOPES,
            transport="http",
            auth_method="unverified",
        ),
        AuthContext(
            subject="spoofed-stdio",
            scopes=ALL_SCOPES,
            transport="stdio",
            auth_method="unverified",
        ),
    ):
        token = _CURRENT_AUTH_CONTEXT.set(bad_ctx)
        try:
            with pytest.raises(AuthError) as exc:
                authorize_mcp_operation(OperationType.GRAPH_QUERY)
            assert exc.value.status_code == 401
        finally:
            _CURRENT_AUTH_CONTEXT.reset(token)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_security_middleware_token_preserves_allowed_sessions_and_rejects_malformed():
    """HMAC tokens carry allowed_sessions into AuthContext and reject malformed claims."""
    mw = SecurityMiddleware("test-hmac-secret")
    tok = mw.issue_token(
        "agent-a",
        [OperationType.GRAPH_QUERY, OperationType.TELEMETRY_READ],
        allowed_sessions=["sess-1", "sess-2"],
    )
    ctx = await mw.authenticate_request(
        headers={"authorization": f"Bearer {tok}"},
        client_cert=None,
        operation=OperationType.GRAPH_QUERY,
    )
    assert ctx.allowed_sessions == frozenset({"sess-1", "sess-2"})
    assert ctx.can_access_session("sess-1") is True
    assert ctx.can_access_session("sess-3") is False

    # Forge a token with non-list allowed_sessions using the known secret
    import base64
    import hashlib
    import hmac
    import time

    bad_payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "agent-a",
                    "scopes": [OperationType.GRAPH_QUERY.value],
                    "allowed_sessions": "sess-1",
                    "exp": int(time.time()) + 60,
                }
            ).encode("utf-8")
        )
        .decode("ascii")
        .rstrip("=")
    )
    sig = (
        base64.urlsafe_b64encode(
            hmac.new(b"test-hmac-secret", bad_payload.encode("ascii"), hashlib.sha256).digest()
        )
        .decode("ascii")
        .rstrip("=")
    )
    with pytest.raises(AuthError) as exc:
        await mw.authenticate_request(
            headers={"authorization": f"Bearer v1.{bad_payload}.{sig}"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
    assert exc.value.status_code == 401


@pytest.mark.fast
@pytest.mark.asyncio
async def test_remote_transport_rejects_unauthenticated_read_and_admin_tools():
    """When remote transport is active without AuthContext, all MCP tools reject."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("RemoteWS")
        sess_id = await store.create_session(ws_id, "RemoteSess")
        mw = SecurityMiddleware("remote-secret")
        server = create_mcp_server(
            store,
            default_session_id=sess_id,
            registry=ToolRegistry(),
            security_middleware=mw,
        )
        server.sse_app()

        for tool_name, args in (
            ("query_graph", {}),
            ("inspect_entity", {"entity_id": "missing"}),
            ("get_diff", {}),
            ("search_findings_semantic", {"query": "apache"}),
            ("abort_action", {"action_id": str(uuid4())}),
            ("search_tools", {"query": "nmap"}),
            ("get_tool_info", {"tool_name": "nmap"}),
            ("get_attack_path", {"source_id": "a", "target_id": "b"}),
            ("get_blast_radius", {"compromised_node_id": "a"}),
            ("get_crown_jewels", {}),
            ("manage_session", {"action": "list"}),
            ("manage_session", {"action": "create", "name": "x"}),
            ("manage_session", {"action": "info"}),
            ("read_action_log", {"action_id": str(uuid4())}),
            ("get_deception_report", {}),
            ("audit_drift", {"baseline": "{}"}),
            ("get_telemetry_snapshot", {}),
            ("verify_session_audit", {}),
        ):
            res = await server.call_tool(tool_name, args)
            _assert_scope_blocked(res)
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_cross_session_read_and_write_denials(tmp_path: Path):
    """Caller scoped to session A is denied all reads, logs, and mutations on session B."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("TenantWS")
        sess_a = await store.create_session(ws_id, "SessionA")
        sess_b = await store.create_session(ws_id, "SessionB")

        host_a = NetworkHost.create(ip="192.0.2.10", hostname="a.internal")
        host_b = NetworkHost.create(ip="192.0.2.20", hostname="b.internal")
        node_a = await store.upsert_finding(sess_a, host_a, action_id="act-a")
        node_b = await store.upsert_finding(sess_b, host_b, action_id="act-b")

        # Set up spooled logs on disk for both sessions
        log_dir_a = tmp_path / "logs" / "sessions" / sess_a
        log_dir_b = tmp_path / "logs" / "sessions" / sess_b
        log_dir_a.mkdir(parents=True)
        log_dir_b.mkdir(parents=True)
        act_a_uuid = uuid4()
        act_b_uuid = uuid4()
        act_b_disk_only = uuid4()
        (log_dir_a / f"fixture_{act_a_uuid}.log").write_text("LOG_A_CONTENT\n", encoding="utf-8")
        (log_dir_b / f"nmap_{str(act_b_uuid)[:8]}.log").write_text(
            "SECRET_LOG_B\n", encoding="utf-8"
        )
        (log_dir_b / f"nmap_{str(act_b_disk_only)[:8]}.log").write_text(
            "DISK_ONLY_SECRET_B\n", encoding="utf-8"
        )

        # Register in-memory active jobs in ExecutionSession for session A and session B
        exec_sess = ExecutionSession(store=store)
        caller_b = CallerIdentity.local_stdio("owner-b")
        exec_sess.register_action(
            ActionRequest(
                action_id=act_b_uuid,
                tool_name="nmap",
                target="192.0.2.20",
                session_id=sess_b,
                caller=caller_b,
            )
        )
        exec_sess.register_job(
            JobStatus(
                job_id=act_b_uuid,
                session_id=sess_b,
                tool_name="nmap",
                target="192.0.2.20",
                status=JobStatusEnum.RUNNING,
            )
        )
        exec_sess.append_job_buffer(act_b_uuid, "BUFFERED_SECRET_B\n")

        killed_ids: list[str] = []

        async def _fake_kill(aid):
            killed_ids.append(str(aid))
            return True

        exec_sess.kill_job = _fake_kill  # type: ignore[method-assign]

        # Recording gateway that fails test if cross-session execution ever reaches it
        dispatched: list[str] = []

        class _RecordingGateway:
            def __init__(self) -> None:
                self.store = store
                self.policy = SimpleNamespace(value="safe")

            async def authorize_request(self, action, **_kwargs):
                dispatched.append(str(action.session_id))
                return action

        server = create_mcp_server(
            store,
            default_session_id=sess_a,
            gateway=_RecordingGateway(),  # type: ignore[arg-type]
            registry=ToolRegistry(),
            execution_session=exec_sess,
            data_dir=str(tmp_path),
        )

        scoped_a = AuthContext(
            subject="tenant-a-agent",
            scopes=ALL_SCOPES,
            transport="http",
            allowed_sessions=frozenset({sess_a}),
        )
        token = _CURRENT_AUTH_CONTEXT.set(scoped_a)
        try:
            # 1. Authorized reads on session A succeed
            q_a = await server.call_tool("query_graph", {"session_id": sess_a})
            assert q_a.is_error is False
            assert json.loads(q_a.content[0].text)["session_id"] == sess_a

            i_a = await server.call_tool(
                "inspect_entity", {"entity_id": node_a, "session_id": sess_a}
            )
            assert i_a.is_error is False

            log_a = await server.call_tool("read_action_log", {"action_id": str(act_a_uuid)})
            assert log_a.is_error is False
            assert "LOG_A_CONTENT" in json.loads(log_a.content[0].text)["log"]

            # 2. manage_session(list) filters out session B
            list_res = await server.call_tool("manage_session", {"action": "list"})
            assert list_res.is_error is False
            listed_ids = {s["id"] for s in json.loads(list_res.content[0].text)["sessions"]}
            assert listed_ids == {sess_a}

            orphan = uuid4()
            exec_sess.append_job_buffer(orphan, "orphan-private")
            (log_dir_a / f"{orphan}.log").symlink_to(next(log_dir_b.glob("*.log")))
            unreadable = await server.call_tool("read_action_log", {"action_id": str(orphan)})
            assert json.loads(unreadable.content[0].text)["log"] == ""
            _assert_scope_blocked(
                await server.call_tool("abort_action", {"action_id": str(orphan)})
            )
            assert not killed_ids

            # 3. manage_session(create) denied for session-scoped caller
            _assert_scope_blocked(
                await server.call_tool("manage_session", {"action": "create", "name": "escape"})
            )

            # 4. Cross-session reads on session B are all denied
            for tool_name, args in (
                ("query_graph", {"session_id": sess_b}),
                ("inspect_entity", {"entity_id": node_b, "session_id": sess_b}),
                ("get_diff", {"session_id": sess_b}),
                ("search_findings_semantic", {"query": "b.internal", "session_id": sess_b}),
                (
                    "get_attack_path",
                    {"source_id": node_b, "target_id": node_b, "session_id": sess_b},
                ),
                ("get_blast_radius", {"compromised_node_id": node_b, "session_id": sess_b}),
                ("get_crown_jewels", {"session_id": sess_b}),
                ("get_deception_report", {"session_id": sess_b}),
                ("audit_drift", {"baseline": "{}", "session_id": sess_b}),
                ("get_telemetry_snapshot", {"session_id": sess_b}),
                ("manage_session", {"action": "info", "session_id": sess_b}),
            ):
                _assert_scope_blocked(await server.call_tool(tool_name, args))

            # 5. Cross-session action log reads are denied or isolated
            _assert_scope_blocked(
                await server.call_tool(
                    "read_action_log", {"action_id": str(act_b_uuid), "session_id": sess_b}
                )
            )
            # Even if caller lies and passes session_id=sess_a for act_b_uuid, deny!
            _assert_scope_blocked(
                await server.call_tool(
                    "read_action_log", {"action_id": str(act_b_uuid), "session_id": sess_a}
                )
            )
            # Omitting session_id for in-memory act_b_uuid still denies!
            _assert_scope_blocked(
                await server.call_tool("read_action_log", {"action_id": str(act_b_uuid)})
            )
            # Disk-only log in session B is never leaked when session_id is omitted
            disk_res = await server.call_tool(
                "read_action_log", {"action_id": str(act_b_disk_only)}
            )
            assert disk_res.is_error is False
            assert "DISK_ONLY_SECRET_B" not in disk_res.content[0].text
            assert json.loads(disk_res.content[0].text)["log"] == ""

            # 6. Cross-session mutations on session B are denied before dispatch/kill
            _assert_scope_blocked(
                await server.call_tool(
                    "execute_tool",
                    {"tool_name": "nmap", "target": "192.0.2.20", "session_id": sess_b},
                )
            )
            _assert_scope_blocked(
                await server.call_tool(
                    "execute_pipeline",
                    {"expression": "nmap(target=192.0.2.20)", "session_id": sess_b},
                )
            )
            _assert_scope_blocked(
                await server.call_tool("verify_session_audit", {"session_id": sess_b})
            )
            _assert_scope_blocked(
                await server.call_tool("abort_action", {"action_id": str(act_b_uuid)})
            )
            assert dispatched == []
            assert killed_ids == []
        finally:
            _CURRENT_AUTH_CONTEXT.reset(token)

        # 7. Default session mismatch: server defaults to sess_b, caller only allowed sess_a
        server_b = create_mcp_server(store, default_session_id=sess_b, registry=ToolRegistry())
        token2 = _CURRENT_AUTH_CONTEXT.set(scoped_a)
        try:
            _assert_scope_blocked(await server_b.call_tool("query_graph", {}))
        finally:
            _CURRENT_AUTH_CONTEXT.reset(token2)

        # 8. audit_drift with record_findings=True requires SESSION_MUTATE
        reader_only = AuthContext(
            subject="reader-only",
            scopes=frozenset({OperationType.GRAPH_QUERY.value}),
            transport="http",
            allowed_sessions=frozenset({sess_a}),
        )
        token3 = _CURRENT_AUTH_CONTEXT.set(reader_only)
        try:
            ok_drift = await server.call_tool(
                "audit_drift",
                {"baseline": json.dumps({"nodes": [], "edges": []}), "session_id": sess_a},
            )
            assert ok_drift.is_error is False
            _assert_scope_blocked(
                await server.call_tool(
                    "audit_drift",
                    {
                        "baseline": json.dumps({"nodes": [], "edges": []}),
                        "session_id": sess_a,
                        "record_findings": True,
                    },
                )
            )
        finally:
            _CURRENT_AUTH_CONTEXT.reset(token3)
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_centralized_mcp_tool_registry_coverage_and_fail_closed():
    """Every registered MCP tool has an RBAC policy entry and unmapped tools fail closed."""
    from ether.mcp.security import MCP_TOOL_OPERATIONS

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        server = create_mcp_server(store, registry=ToolRegistry())
        registered_tools = {t.name for t in await server.list_tools()}
        assert registered_tools == set(MCP_TOOL_OPERATIONS.keys())

        @server.tool()
        async def unmapped_test_tool() -> str:
            return "should-never-execute"

        res = await server.call_tool("unmapped_test_tool", {})
        _assert_scope_blocked(res)
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_manage_session_split_scopes_and_fail_closed_invalid_action():
    """manage_session enforces distinct read (list), query (info), and mutate (create) scopes."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("ScopeWS")
        sess_a = await store.create_session(ws_id, "SessA")
        sess_b = await store.create_session(ws_id, "SessB")
        server = create_mcp_server(store, default_session_id=sess_a, registry=ToolRegistry())

        # 1. TELEMETRY_READ: can list, cannot info/create/unknown
        reader = AuthContext(
            subject="reader",
            scopes=frozenset({OperationType.TELEMETRY_READ.value}),
            transport="http",
        )
        tok = _CURRENT_AUTH_CONTEXT.set(reader)
        try:
            ok_list = await server.call_tool("manage_session", {"action": "list"})
            assert ok_list.is_error is False
            _assert_scope_blocked(await server.call_tool("manage_session", {"action": "info"}))
            _assert_scope_blocked(
                await server.call_tool("manage_session", {"action": "create", "name": "new"})
            )
            _assert_scope_blocked(await server.call_tool("manage_session", {"action": "unknown"}))
        finally:
            _CURRENT_AUTH_CONTEXT.reset(tok)

        # 2. GRAPH_QUERY: can info, cannot list/create/unknown
        querier = AuthContext(
            subject="querier",
            scopes=frozenset({OperationType.GRAPH_QUERY.value}),
            transport="http",
        )
        tok = _CURRENT_AUTH_CONTEXT.set(querier)
        try:
            ok_info = await server.call_tool("manage_session", {"action": "info"})
            assert ok_info.is_error is False
            _assert_scope_blocked(await server.call_tool("manage_session", {"action": "list"}))
            _assert_scope_blocked(
                await server.call_tool("manage_session", {"action": "create", "name": "new"})
            )
            _assert_scope_blocked(await server.call_tool("manage_session", {"action": "unknown"}))
        finally:
            _CURRENT_AUTH_CONTEXT.reset(tok)

        # 3. SESSION_MUTATE: can create (when unscoped), cannot list/info; invalid action reaches handler
        mutator = AuthContext(
            subject="mutator",
            scopes=frozenset({OperationType.SESSION_MUTATE.value}),
            transport="http",
        )
        tok = _CURRENT_AUTH_CONTEXT.set(mutator)
        try:
            ok_create = await server.call_tool(
                "manage_session", {"action": "create", "name": "created-by-mutator"}
            )
            assert ok_create.is_error is False
            _assert_scope_blocked(await server.call_tool("manage_session", {"action": "list"}))
            _assert_scope_blocked(await server.call_tool("manage_session", {"action": "info"}))
            invalid_res = await server.call_tool("manage_session", {"action": "unknown"})
            assert json.loads(invalid_res.content[0].text)["error"] == "InvalidAction"
        finally:
            _CURRENT_AUTH_CONTEXT.reset(tok)

        # 4. Cross-session rejection even on manage_session(list/create) when session_id is passed
        scoped_a = AuthContext(
            subject="scoped-a",
            scopes=ALL_SCOPES,
            transport="http",
            allowed_sessions=frozenset({sess_a}),
        )
        tok = _CURRENT_AUTH_CONTEXT.set(scoped_a)
        try:
            _assert_scope_blocked(
                await server.call_tool("manage_session", {"action": "list", "session_id": sess_b})
            )
            _assert_scope_blocked(
                await server.call_tool(
                    "manage_session", {"action": "create", "name": "x", "session_id": sess_b}
                )
            )
        finally:
            _CURRENT_AUTH_CONTEXT.reset(tok)
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_token_rotation_consistency_static_admin_and_scoped():
    """Token rotation grace windows behave consistently for scoped HMAC and static admin tokens."""
    mw_v1 = SecurityMiddleware("secret-v1")
    tok_v1 = mw_v1.issue_token("agent-1", [OperationType.GRAPH_QUERY])

    # Constructor rotation: v2 primary, v1 in previous_secrets, static_admin_token tracks signing_secret
    mw = SecurityMiddleware(
        signing_secret="secret-v2",
        previous_secrets=["secret-v1"],
        static_admin_token="secret-v2",
        allow_static_admin=True,
    )
    tok_v2 = mw.issue_token("agent-1", [OperationType.GRAPH_QUERY])

    for bearer in (tok_v1, tok_v2, "secret-v1", "secret-v2"):
        ctx = await mw.authenticate_request(
            headers={"authorization": f"Bearer {bearer}"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
        assert ctx.has_scope(OperationType.GRAPH_QUERY)

    # Runtime rotation to v3 (keep_previous=1): v3 & v2 valid, v1 evicted for both paths
    mw.rotate_secret("secret-v3", keep_previous=1)
    tok_v3 = mw.issue_token("agent-1", [OperationType.GRAPH_QUERY])

    for bearer in (tok_v2, tok_v3, "secret-v2", "secret-v3"):
        ctx = await mw.authenticate_request(
            headers={"authorization": f"Bearer {bearer}"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
        assert ctx.has_scope(OperationType.GRAPH_QUERY)

    for evicted in (tok_v1, "secret-v1"):
        with pytest.raises(AuthError) as exc:
            await mw.authenticate_request(
                headers={"authorization": f"Bearer {evicted}"},
                client_cert=None,
                operation=OperationType.GRAPH_QUERY,
            )
        assert exc.value.status_code == 401

    # Separate static_admin_token does not promote previous HMAC signing secrets
    mw_sep = SecurityMiddleware(
        signing_secret="hmac-v2",
        previous_secrets=["hmac-v1"],
        static_admin_token="admin-only-secret",
        allow_static_admin=True,
    )
    with pytest.raises(AuthError) as exc:
        await mw_sep.authenticate_request(
            headers={"authorization": "Bearer hmac-v1"},
            client_cert=None,
            operation=OperationType.GRAPH_QUERY,
        )
    assert exc.value.status_code == 401
