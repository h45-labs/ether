"""Unit tests for Reactive Pipeline DAG Engine (Ticket 09)."""

from unittest.mock import patch

import pytest
import pytest_asyncio

from ether.core.pipeline import PipelineEngine, PipelineParser
from ether.graph.store import GraphStore
from ether.registry.adapter import ToolAdapter
from ether.registry.registry import ToolRegistry
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.power import CallerIdentity


class MockReconAdapter(ToolAdapter):
    """Mock recon tool producing NetworkHost findings."""

    name = "mock_recon"
    execution_tier = "coroutine"

    def build_command(self, target, params=None):
        return ["mock", "recon"]

    def validate_install(self):
        return True

    async def execute_action(self, target, params, context):
        for i in range(3):
            yield NetworkHost.create(ip=f"10.0.0.{i + 1}")

    async def parse_output(self, output, target, context=None):
        pass


class MockPortAdapter(ToolAdapter):
    """Mock port tool consuming NetworkHost and producing NetworkService findings."""

    name = "mock_port"
    execution_tier = "coroutine"

    def build_command(self, target, params=None):
        return ["mock", "port"]

    def validate_install(self):
        return True

    async def execute_action(self, target, params, context):
        ip = getattr(target, "ip", None) or target.pik.get("ip", "127.0.0.1")
        yield NetworkService.create(host_ip=ip, port=80, protocol="tcp", service_name="http")

    async def parse_output(self, output, target, context=None):
        pass


@pytest.fixture
def mock_registry():
    registry = ToolRegistry(tools_dir=None)
    registry.tools["mock_recon"] = {
        "adapter": MockReconAdapter(),
        "manifest": None,
    }
    registry.tools["mock_port"] = {
        "adapter": MockPortAdapter(),
        "manifest": None,
    }
    return registry


def test_pipeline_parser_valid_syntax(mock_registry):
    stages = PipelineParser.parse("mock_recon(target=example.com) | mock_port", mock_registry)
    assert len(stages) == 2
    assert stages[0].tool_name == "mock_recon"
    assert stages[0].params["target"] == "example.com"
    assert stages[1].tool_name == "mock_port"
    assert stages[1].params == {}


def test_pipeline_parser_invalid_tool(mock_registry):
    with pytest.raises(ValueError, match="Unknown tool 'nonexistent_tool'"):
        PipelineParser.parse("mock_recon | nonexistent_tool", mock_registry)


def test_pipeline_parser_empty():
    registry = ToolRegistry()
    assert PipelineParser.parse("", registry) == []


@pytest.mark.asyncio
async def test_pipeline_engine_streaming(mock_registry):
    engine = PipelineEngine(registry=mock_registry, max_concurrent=5, queue_size=10)
    findings = []
    async for finding in engine.execute_pipeline("mock_recon | mock_port", policy="unrestricted"):
        findings.append(finding)

    # mock_recon produces 3 hosts, mock_port produces 1 service for each host -> 3 services
    assert len(findings) == 3
    for f in findings:
        assert isinstance(f, NetworkService)
        assert f.pik["port"] == 80


@pytest.mark.asyncio
async def test_pipeline_engine_with_graph_persistence(mock_registry, tmp_path):
    db_file = str(tmp_path / "pipe_test.db")
    store = GraphStore(db_file)
    await store.initialize()

    ws_id = await store.create_workspace("PipeWS")
    sess_id = await store.create_session(ws_id, "PipeSess")

    engine = PipelineEngine(registry=mock_registry, store=store, max_concurrent=5)
    findings = []
    async for finding in engine.execute_pipeline(
        "mock_recon | mock_port", session_id=sess_id, policy="unrestricted"
    ):
        findings.append(finding)

    assert len(findings) == 3

    # Verify findings from all stages were stored in GraphStore (3 hosts + 3 services = 6 nodes)
    nodes = await store.get_all_nodes(sess_id)
    assert len(nodes) == 6
    types = {n["schema_type"] for n in nodes}
    assert "network.host" in types
    assert "network.service" in types

    await store.close()


@pytest.mark.asyncio
async def test_cli_pipeline_run(tmp_path, monkeypatch, capsys):
    from argparse import Namespace

    from ether.cli.commands.pipeline import handle_pipeline_run
    from ether.cli.context import CliContext
    from ether.gateway.gate import ActionGateway, GatePolicy

    db_file = str(tmp_path / "test.db")
    ctx = CliContext(
        data_dir=str(tmp_path),
        db_path=db_file,
        tools_dir=None,
        is_json=True,
        verbose=False,
        policy=GatePolicy.UNRESTRICTED,
        caller=CallerIdentity.local_cli("fixture"),
    )

    # Monkeypatch ToolRegistry to include mock tools
    def mock_load(self):
        self.tools["mock_recon"] = {"adapter": MockReconAdapter(), "manifest": None}
        self.tools["mock_port"] = {"adapter": MockPortAdapter(), "manifest": None}

    monkeypatch.setattr(ToolRegistry, "load_tools", mock_load)

    async with ctx.open_store() as store:
        ws_id = await store.create_workspace("TestWS")
        sess_id = await store.create_session(ws_id, "cli-session")

    args = Namespace(expression="mock_recon | mock_port", session=sess_id)
    with (
        patch("ether.cli.context.ToolRegistry", wraps=ToolRegistry) as registry_factory,
        patch("ether.cli.commands.pipeline.ActionGateway", wraps=ActionGateway) as gateway_factory,
    ):
        code = await handle_pipeline_run(args, ctx)

    assert registry_factory.call_args.kwargs["settings"] is ctx.settings
    assert gateway_factory.call_args.kwargs["settings"] is ctx.settings
    assert code == 0
    captured = capsys.readouterr()
    assert '"count": 3' in captured.out
    assert '"expression": "mock_recon | mock_port"' in captured.out


def test_pipeline_engine_defaults_command_runner_to_executor(mock_registry):
    from ether.core.executor import Executor

    engine = PipelineEngine(registry=mock_registry)
    assert isinstance(engine.command_runner, Executor)


@pytest.mark.asyncio
async def test_pipeline_engine_executes_tier_b_via_command_runner_and_infers_domain(tmp_path):
    from ether.core.session import CommandRunner

    seen_targets = []
    runner_calls = []

    class FakePipelineRunner(CommandRunner):
        async def run(
            self,
            adapter,
            target,
            params,
            task_id,
            cwd,
            env=None,
            use_shell=False,
            shell_path=None,
            on_output=None,
            on_error_output=None,
            timeout_seconds=None,
        ):
            runner_calls.append((adapter.name, target.schema_type, params))
            yield NetworkHost.create(ip="93.184.216.34")

        async def stop(self, task_id: str) -> None:
            pass

    class TierBAdapter(ToolAdapter):
        name = "tier_b_tool"
        execution_tier = "subprocess"

        def validate_install(self):
            return True

        def build_command(self, target, params):
            return ["tier_b", str(target.pik)]

        async def parse_output(self, raw_stdout, target, context=None):
            raise AssertionError("PipelineEngine must not call parse_output directly for Tier B")
            yield  # pragma: no cover

        async def execute_action(self, target, params, context):
            seen_targets.append(target)
            async for f in super().execute_action(target, params, context):
                yield f

    reg = ToolRegistry(tools_dir=None)
    reg.tools["tier_b_tool"] = {"adapter": TierBAdapter(), "manifest": None}

    store = GraphStore(str(tmp_path / "pipe_tier_b.db"))
    await store.initialize()
    ws_id = await store.create_workspace("WS")
    sess_id = await store.create_session(ws_id, "Sess")

    runner = FakePipelineRunner()
    engine = PipelineEngine(registry=reg, store=store, command_runner=runner)

    findings = []
    async for f in engine.execute_pipeline(
        "tier_b_tool(target=example.com)", session_id=sess_id, policy="unrestricted"
    ):
        findings.append(f)

    assert len(findings) == 1
    assert len(runner_calls) == 1
    assert seen_targets[0].schema_type == "domain.info"
    assert seen_targets[0].pik["domain"] == "example.com"

    nodes = await store.get_all_nodes(sess_id)
    assert len(nodes) == 1
    assert nodes[0]["schema_type"] == "network.host"
    await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_supervised_execution_service_execute_pipeline(tmp_path):
    from ether.gateway.gate import ActionGateway, GatePolicy
    from ether.services.execution import SupervisedExecutionService

    reg = ToolRegistry(tools_dir=None)
    reg.tools["mock_recon"] = {"adapter": MockReconAdapter(), "manifest": None}
    reg.tools["mock_port"] = {"adapter": MockPortAdapter(), "manifest": None}

    store = GraphStore(str(tmp_path / "svc_pipe.db"))
    await store.initialize()
    ws_id = await store.create_workspace("WS")
    sess_id = await store.create_session(ws_id, "Sess")

    safe_service = SupervisedExecutionService(
        default_caller=CallerIdentity.local_cli("fixture"),
        gateway=ActionGateway(registry=reg, store=store, policy=GatePolicy.SAFE),
        store=store,
    )

    invalid_res = await safe_service.execute_pipeline("unknown_tool", session_id=sess_id)
    assert invalid_res["is_error"] is True
    assert invalid_res["error"] == "InvalidPipeline"
    assert invalid_res["code"] == "INVALID_ARGUMENT"
    assert invalid_res["phase"] == "input"
    assert invalid_res["next_step"]
    assert invalid_res["remediation"]
    assert invalid_res["correlation_id"]

    empty_res = await safe_service.execute_pipeline("   ", session_id=sess_id)
    assert empty_res["is_error"] is True
    assert empty_res["error"] == "EmptyPipeline"
    assert empty_res["code"] == "INVALID_ARGUMENT"
    assert empty_res["phase"] == "input"
    assert empty_res["correlation_id"] != invalid_res["correlation_id"]

    unauth_service = SupervisedExecutionService(
        default_caller=CallerIdentity.unverified("spoofed"),
        gateway=ActionGateway(registry=reg, store=store, policy=GatePolicy.SAFE),
        store=store,
    )
    auth_res = await unauth_service.execute_pipeline("mock_recon", session_id=sess_id)
    assert auth_res["is_error"] is True
    assert auth_res["code"] == "SCOPE_BLOCKED"
    assert auth_res["error_category"] == "SCOPE_BLOCKED"
    assert auth_res["phase"] == "authorization"
    assert auth_res["next_step"]
    assert auth_res["correlation_id"]
    assert "spoofed" not in auth_res["message"]

    blocked_res = await safe_service.execute_pipeline(
        "mock_recon(target=169.254.169.254)", session_id=sess_id
    )
    assert blocked_res["is_error"] is True
    assert blocked_res["error"] == "PreflightGateRejected"

    unrestricted_service = SupervisedExecutionService(
        default_caller=CallerIdentity.local_cli("fixture"),
        gateway=ActionGateway(registry=reg, store=store, policy=GatePolicy.UNRESTRICTED),
        store=store,
    )
    ok_res = await unrestricted_service.execute_pipeline(
        "mock_recon | mock_port", session_id=sess_id
    )
    assert ok_res["is_error"] is False
    assert ok_res["stages"] == ["mock_recon", "mock_port"]
    assert ok_res["total_findings"] == 3
    await store.close()


@pytest_asyncio.fixture
async def pipeline_store():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        yield store
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_safe_pipeline_checks_downstream_scope(mock_registry, pipeline_store):
    from ether.gateway.gate import ActionGateway
    from ether.services.execution import SupervisedExecutionService

    store = pipeline_store
    gateway = ActionGateway(mock_registry, store=store, allowed_cidrs=["192.0.2.0/24"])
    service = SupervisedExecutionService(gateway, store, default_caller=CallerIdentity.local_sdk())
    result = await service.execute_pipeline("mock_recon(target=192.0.2.1) | mock_port")
    assert result["error"] == "PreflightGateRejected"
    assert "10.0.0." not in result["message"]
    assert result["phase"] == "authorization"


@pytest.mark.parametrize("flags", ["-oN x", "--script=x", "--config=x", "-iL x"])
@pytest.mark.asyncio
async def test_safe_pipeline_rejects_blocked_flags(mock_registry, pipeline_store, flags):
    from ether.gateway.gate import ActionGateway
    from ether.services.execution import SupervisedExecutionService

    store = pipeline_store
    service = SupervisedExecutionService(
        ActionGateway(mock_registry, store=store), store, default_caller=CallerIdentity.local_sdk()
    )
    result = await service.execute_pipeline(f"mock_recon(target=192.0.2.1, flags={flags})")
    assert result["error"] == "PreflightGateRejected"


@pytest.mark.asyncio
async def test_safe_pipeline_allows_in_scope_chain_and_rejects_undeclared_params(
    mock_registry, pipeline_store
):
    from ether.gateway.gate import ActionGateway
    from ether.services.execution import SupervisedExecutionService

    gateway = ActionGateway(mock_registry, store=pipeline_store, allowed_cidrs=["10.0.0.0/8"])
    service = SupervisedExecutionService(
        gateway, pipeline_store, default_caller=CallerIdentity.local_sdk()
    )

    result = await service.execute_pipeline("mock_recon(target=10.0.0.10) | mock_port")
    assert result["total_findings"] == 3

    result = await service.execute_pipeline("mock_recon(target=10.0.0.10) | mock_port(extra=x)")
    assert result["error"] == "InvalidPipeline"
    assert result["code"] == "INVALID_ARGUMENT"
    assert result["phase"] == "input"
    assert result["next_step"]
    assert result["correlation_id"]


@pytest.mark.fast
@pytest.mark.asyncio
async def test_pipeline_runtime_exceptions_map_to_redacted_contract(
    monkeypatch, mock_registry, pipeline_store
):
    import sqlite3
    from uuid import UUID

    from ether.gateway.gate import ActionGateway, ActionValidationError
    from ether.services.execution import SupervisedExecutionService

    gateway = ActionGateway(mock_registry, store=pipeline_store, allowed_cidrs=["10.0.0.0/8"])
    service = SupervisedExecutionService(
        gateway, pipeline_store, default_caller=CallerIdentity.local_sdk()
    )

    for exc, expected_code, expected_phase in (
        (sqlite3.OperationalError("secret /tmp/private.db"), "PERSISTENCE_FAILED", "persistence"),
        (TimeoutError("secret timeout 10.9.9.9"), "COMMAND_TIMEOUT", "execution"),
        (ActionValidationError("secret grant failure"), "SCOPE_BLOCKED", "authorization"),
    ):

        async def _fail_exec(*args, _exc=exc, **kwargs):
            raise _exc
            yield  # pragma: no cover

        monkeypatch.setattr(PipelineEngine, "execute_pipeline", _fail_exec)
        res = await service.execute_pipeline("mock_recon(target=10.0.0.10)")
        assert res["is_error"] is True
        assert res["code"] == expected_code
        assert res["error_category"] == expected_code
        assert res["phase"] == expected_phase
        assert res["next_step"]
        assert res["remediation"]
        assert UUID(res["correlation_id"])
        assert "secret" not in res["message"]
        assert "secret" not in res["stderr_snippet"]


@pytest.mark.asyncio
async def test_safe_scope_rejects_domain_resolution_before_probe(monkeypatch, pipeline_store):
    import asyncio
    import socket
    from unittest.mock import AsyncMock

    from ether.common.context import ExecutionContext
    from ether.common.exceptions import PolicyViolationError
    from ether.gateway.gate import ActionGateway, ActionValidationError
    from ether.schemas.dns import DomainInfo
    from ether.schemas.power import ActionRequest, CallerIdentity
    from tools.http_probe.adapter import HTTPProbeAdapter
    from tools.stealth_scan.adapter import StealthScanAdapter

    dns = AsyncMock(return_value=[(socket.AF_INET, 0, 0, "", ("192.0.2.5", 0))])
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", dns)
    connect = AsyncMock(side_effect=AssertionError("Blocked destination reached socket layer"))
    monkeypatch.setattr(asyncio, "open_connection", connect)
    registry = ToolRegistry()
    registry.tools["http_probe"] = {"adapter": HTTPProbeAdapter(), "manifest": None}
    gateway = ActionGateway(registry, store=pipeline_store, allowed_cidrs=["10.0.0.0/8"])
    _, session_id = await pipeline_store.get_or_create_default_session()
    target = DomainInfo.create("out-of-scope.example")
    node_id = await pipeline_store.upsert_finding(session_id, target)

    from uuid import UUID

    with pytest.raises(ActionValidationError, match="OUT_OF_SCOPE_CIDR"):
        await gateway.validate_action(
            ActionRequest(
                caller=CallerIdentity.local_cli("fixture"),
                session_id=UUID(session_id),
                tool_name="http_probe",
                target_entity_id=node_id,
            )
        )

    context = ExecutionContext(action_id="test", session_id=session_id, scope=gateway.scope)
    for adapter in (HTTPProbeAdapter(), StealthScanAdapter()):
        with pytest.raises(PolicyViolationError, match="OUT_OF_SCOPE_CIDR"):
            async for _ in adapter.execute_action(target, {}, context):
                pytest.fail("An out-of-scope target produced a finding")
    connect.assert_not_called()


@pytest.mark.asyncio
async def test_standalone_safe_pipeline_requires_validation(mock_registry):
    from ether.common.exceptions import PolicyViolationError

    engine = PipelineEngine(registry=mock_registry)
    with pytest.raises(PolicyViolationError, match="requires a stage validator"):
        async for _ in engine.execute_pipeline("mock_recon(target=192.0.2.1)"):
            pytest.fail("SAFE pipeline executed without a validator")
