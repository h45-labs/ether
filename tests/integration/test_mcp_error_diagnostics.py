"""Integration tests for high-fidelity MCP error diagnostics and taxonomy.

Verifies that execution failures return structured telemetry payloads containing:
exit_code, stderr_snippet, error_category, and is_error=True utilizing the
ExecutionErrorCategory taxonomy enum without crashing the JSON-RPC session.
"""

import json

import pytest

from ether.common.exceptions import ExecutionErrorCategory
from ether.core.session import ExecutionSession
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.graph.store import GraphStore
from ether.mcp.server import create_mcp_server
from ether.registry.registry import ToolRegistry
from tests.unit.test_execution_session import FakeInMemoryRunner


@pytest.mark.asyncio
async def test_mcp_scope_blocked_diagnostic():
    """Verify preflight SSRF/cloud metadata rejection returns SCOPE_BLOCKED structured payload."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    registry = ToolRegistry()
    registry.load_tools()
    runner = FakeInMemoryRunner()
    gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
    exec_sess = ExecutionSession(
        store=store, registry=registry, gateway=gateway, command_runner=runner
    )

    server = create_mcp_server(
        store=store,
        default_session_id=sess_id,
        gateway=gateway,
        registry=registry,
        execution_session=exec_sess,
    )

    # Cloud metadata IP blocked under SAFE policy
    res = await server.call_tool(
        "execute_tool",
        {"tool_name": "whois", "target": "169.254.169.254"},
    )
    assert res.is_error is False  # Protocol remains intact (no JSON-RPC crash)
    payload = json.loads(res.content[0].text)

    assert payload["is_error"] is True
    assert payload["error_category"] == ExecutionErrorCategory.SCOPE_BLOCKED.value
    assert payload["exit_code"] == 1
    assert "rejected by policy" in payload["message"]
    assert "stderr_snippet" in payload

    # Verify session is still alive and responsive to subsequent queries
    res_query = await server.call_tool("query_graph", {})
    assert res_query.is_error is False

    await exec_sess.shutdown()
    await store.close()


@pytest.mark.asyncio
async def test_mcp_binary_missing_diagnostic():
    """Verify unregistered or missing tool returns BINARY_MISSING structured payload."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    registry = ToolRegistry()
    runner = FakeInMemoryRunner()
    gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
    exec_sess = ExecutionSession(
        store=store, registry=registry, gateway=gateway, command_runner=runner
    )

    server = create_mcp_server(
        store=store,
        default_session_id=sess_id,
        gateway=gateway,
        registry=registry,
        execution_session=exec_sess,
    )

    res = await server.call_tool(
        "execute_tool",
        {"tool_name": "non_existent_tool_xyz", "target": "10.0.0.1"},
    )
    assert res.is_error is False
    payload = json.loads(res.content[0].text)

    assert payload["is_error"] is True
    assert payload["error_category"] == ExecutionErrorCategory.BINARY_MISSING.value
    assert payload["exit_code"] == 127
    assert "Tool unavailable" in payload["stderr_snippet"]

    await exec_sess.shutdown()
    await store.close()


@pytest.mark.asyncio
async def test_mcp_target_unreachable_diagnostic():
    """Verify execution failure due to network/host unreachable returns TARGET_UNREACHABLE."""

    class ConnectionRefusedRunner(FakeInMemoryRunner):
        async def run(self, *args, **kwargs):
            raise ConnectionRefusedError("Connection refused by remote host 10.254.254.1:80")
            if False:
                yield

    store = GraphStore(":memory:")
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    registry = ToolRegistry()
    registry.load_tools()
    whois_tool = registry.get_tool("whois")
    if whois_tool and whois_tool.get("adapter"):
        whois_tool["adapter"].validate_install = lambda: True

    runner = ConnectionRefusedRunner()
    gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
    exec_sess = ExecutionSession(
        store=store, registry=registry, gateway=gateway, command_runner=runner
    )

    server = create_mcp_server(
        store=store,
        default_session_id=sess_id,
        gateway=gateway,
        registry=registry,
        execution_session=exec_sess,
    )

    res = await server.call_tool(
        "execute_tool",
        {"tool_name": "whois", "target": "10.254.254.1"},
    )
    assert res.is_error is False
    payload = json.loads(res.content[0].text)

    assert payload["is_error"] is True
    assert payload["error_category"] == ExecutionErrorCategory.TARGET_UNREACHABLE.value
    assert "Target unreachable" in payload["stderr_snippet"]

    await exec_sess.shutdown()
    await store.close()


@pytest.mark.asyncio
async def test_mcp_command_timeout_diagnostic():
    """Verify execution failure due to command timeout returns COMMAND_TIMEOUT."""

    class TimeoutRunner(FakeInMemoryRunner):
        async def run(self, *args, **kwargs):
            raise TimeoutError("Command timed out after 30 seconds")
            if False:
                yield

    store = GraphStore(":memory:")
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    registry = ToolRegistry()
    registry.load_tools()
    whois_tool = registry.get_tool("whois")
    if whois_tool and whois_tool.get("adapter"):
        whois_tool["adapter"].validate_install = lambda: True

    runner = TimeoutRunner()
    gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
    exec_sess = ExecutionSession(
        store=store, registry=registry, gateway=gateway, command_runner=runner
    )

    server = create_mcp_server(
        store=store,
        default_session_id=sess_id,
        gateway=gateway,
        registry=registry,
        execution_session=exec_sess,
    )

    res = await server.call_tool(
        "execute_tool",
        {"tool_name": "whois", "target": "10.0.0.1"},
    )
    assert res.is_error is False
    payload = json.loads(res.content[0].text)

    assert payload["is_error"] is True
    assert payload["error_category"] == ExecutionErrorCategory.COMMAND_TIMEOUT.value
    assert "timed out" in payload["stderr_snippet"].lower()

    await exec_sess.shutdown()
    await store.close()


@pytest.mark.asyncio
async def test_mcp_non_zero_exit_diagnostic():
    """Verify execution failure with general error returns NON_ZERO_EXIT."""

    class GenericErrorRunner(FakeInMemoryRunner):
        async def run(self, *args, **kwargs):
            raise RuntimeError("Fatal internal error in parser syntax")
            if False:
                yield

    store = GraphStore(":memory:")
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    registry = ToolRegistry()
    registry.load_tools()
    whois_tool = registry.get_tool("whois")
    if whois_tool and whois_tool.get("adapter"):
        whois_tool["adapter"].validate_install = lambda: True

    runner = GenericErrorRunner()
    gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
    exec_sess = ExecutionSession(
        store=store, registry=registry, gateway=gateway, command_runner=runner
    )

    server = create_mcp_server(
        store=store,
        default_session_id=sess_id,
        gateway=gateway,
        registry=registry,
        execution_session=exec_sess,
    )

    res = await server.call_tool(
        "execute_tool",
        {"tool_name": "whois", "target": "10.0.0.1"},
    )
    assert res.is_error is False
    payload = json.loads(res.content[0].text)

    assert payload["is_error"] is True
    assert payload["error_category"] == ExecutionErrorCategory.NON_ZERO_EXIT.value
    assert "Fatal internal error" not in payload["stderr_snippet"]

    await exec_sess.shutdown()
    await store.close()


@pytest.mark.asyncio
async def test_mcp_invalid_input_and_storage_failures_are_safe(monkeypatch):
    import sqlite3
    from uuid import UUID

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, sid = await store.get_or_create_default_session()
        server = create_mcp_server(store, default_session_id=sid)
        invalid = await server.call_tool("inspect_entity", {})
        assert invalid.is_error
        error = json.loads(invalid.content[0].text)
        assert error["phase"] == "input"
        assert error["next_step"]
        assert UUID(error["correlation_id"])

        async def unavailable(*args, **kwargs):
            raise sqlite3.OperationalError("private synthetic storage path")

        monkeypatch.setattr("ether.mcp.server.query_nodes_projected", unavailable)
        failed = await server.call_tool("inspect_entity", {"entity_id": "fixture"})
        assert failed.is_error
        payload = json.loads(failed.content[0].text)
        assert payload["code"] == "PERSISTENCE_FAILED"
        assert payload["phase"] == "persistence"
        assert payload["next_step"]
        assert UUID(payload["correlation_id"]) != UUID(error["correlation_id"])
        assert "private synthetic" not in failed.content[0].text
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_mcp_no_bare_exceptions_and_pipeline_post_dispatch_contracts(monkeypatch):
    """Verify no bare exceptions escape over MCP and pipeline/post-dispatch errors obey contract."""
    import sqlite3
    from uuid import UUID

    from ether.core.session import ExecutionCompleted, ExecutionOutcomeReport
    from ether.gateway.gate import ActionValidationError
    from ether.schemas.power import JobStatusEnum
    from ether.services.execution import SupervisedExecutionService

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, sid = await store.get_or_create_default_session()
        registry = ToolRegistry()
        registry.load_tools()
        whois_tool = registry.get_tool("whois")
        if whois_tool and whois_tool.get("adapter"):
            whois_tool["adapter"].validate_install = lambda: True

        runner = FakeInMemoryRunner()
        gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.SAFE)
        exec_sess = ExecutionSession(
            store=store, registry=registry, gateway=gateway, command_runner=runner
        )
        server = create_mcp_server(
            store=store,
            default_session_id=sid,
            gateway=gateway,
            registry=registry,
            execution_session=exec_sess,
        )

        # 1. Pipeline InvalidPipeline over MCP returns full contract without leaking internals
        pipe_bad = await server.call_tool("execute_pipeline", {"expression": "not_a_real_tool"})
        assert pipe_bad.is_error is False
        pipe_payload = json.loads(pipe_bad.content[0].text)
        assert pipe_payload["is_error"] is True
        assert pipe_payload["code"] == "INVALID_ARGUMENT"
        assert pipe_payload["error"] == "InvalidPipeline"
        assert pipe_payload["phase"] == "input"
        assert pipe_payload["next_step"]
        assert pipe_payload["remediation"]
        assert UUID(pipe_payload["correlation_id"])

        # 2. Unexpected ActionValidationError / sqlite3.Error / RuntimeError never escape MCP
        for exc_factory, expected_code, expected_phase in (
            (
                lambda *a, **kw: ActionValidationError("secret policy detail 10.99.99.1"),
                "SCOPE_BLOCKED",
                "authorization",
            ),
            (
                lambda *a, **kw: sqlite3.OperationalError("secret /var/private/ether.db"),
                "PERSISTENCE_FAILED",
                "persistence",
            ),
            (
                lambda *a, **kw: RuntimeError("secret token sk-live-999"),
                "INTERNAL_ERROR",
                "execution",
            ),
        ):

            async def _boom(*args, _f=exc_factory, **kwargs):
                raise _f()

            monkeypatch.setattr(SupervisedExecutionService, "execute_tool", _boom)
            res = await server.call_tool(
                "execute_tool", {"tool_name": "whois", "target": "192.0.2.1"}
            )
            assert res.is_error is True
            err_payload = json.loads(res.content[0].text)
            assert err_payload["is_error"] is True
            assert err_payload["code"] == expected_code
            assert err_payload["error_category"] == expected_code
            assert err_payload["phase"] == expected_phase
            assert err_payload["next_step"]
            assert UUID(err_payload["correlation_id"])
            assert "secret" not in res.content[0].text

        monkeypatch.undo()

        # 3. Post-dispatch phase failure (interpretation/persistence) returns full contract
        async def _fake_dispatch(action):
            return action.action_id

        async def _fake_subscribe(action_id):
            yield ExecutionCompleted(
                action_id=action_id,
                exit_code=0,
                findings_count=1,
            )

        monkeypatch.setattr(exec_sess, "dispatch", _fake_dispatch)
        monkeypatch.setattr(exec_sess, "subscribe", _fake_subscribe)
        monkeypatch.setattr(
            exec_sess,
            "get_outcome_report",
            lambda action_id: ExecutionOutcomeReport(
                action_id=action_id,
                terminal_status=JobStatusEnum.DONE,
                process_outcome="completed",
                capture_outcome="completed",
                interpretation_outcome="partial",
                persistence_outcome="skipped",
                findings_persisted=1,
            ),
        )
        post_res = await server.call_tool(
            "execute_tool", {"tool_name": "whois", "target": "192.0.2.2"}
        )
        assert post_res.is_error is False
        post_payload = json.loads(post_res.content[0].text)
        assert post_payload["is_error"] is True
        assert post_payload["code"] == "INTERPRETATION_FAILED"
        assert post_payload["error_category"] == "INTERPRETATION_FAILED"
        assert post_payload["phase"] == "interpretation"
        assert post_payload["next_step"]
        assert UUID(post_payload["correlation_id"])
        assert post_payload["findings_count"] == 1
        assert post_payload["phase_outcomes"]["interpretation"] == "partial"

        await exec_sess.shutdown()
    finally:
        await store.close()
