"""Tests for M1.5 execution contracts: caller trust (#153), permission ceilings & audits (#154), and immutable request argument boundaries (#155)."""

from __future__ import annotations

from typing import Any, List
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from hypothesis import given
from hypothesis import settings as hyp_settings
from hypothesis import strategies as st
from pydantic import ValidationError

from ether.core.session import ExecutionCompleted
from ether.gateway.gate import (
    ActionGateway,
    ActionValidationError,
    GatePolicy,
    redact_audit_text,
    validate_argument_vector,
)
from ether.graph.store import GraphStore
from ether.mcp.security import OperationType, SecurityMiddleware
from ether.mcp.server import create_mcp_server
from ether.registry.manifest import Manifest
from ether.schemas.power import (
    ActionRequest,
    ActionSource,
    CallerIdentity,
    Capability,
    DelegationContext,
    ExecutionConstraints,
    GateMode,
    ImmutableExecutionRequest,
    InterfaceType,
    PermissionGrant,
    PrincipalType,
    TrustSource,
)
from ether.services.execution import SupervisedExecutionService


def _make_mock_registry():
    registry = MagicMock()
    manifest = Manifest.model_validate(
        {
            "meta": {
                "name": "nmap",
                "category": "network",
                "version": "1.0.0",
                "description": "Synthetic test tool",
            },
            "input": {"accepts": ["network.host", "network.service"]},
            "output": {"produces": ["network.service"]},
            "flags": {"allowed": ["-p", "-sV", "-v", "--", "-oX", "--password"]},
            "profiles": {"fast": ["-p", "80"]},
        }
    )

    def _get_tool(name: str):
        if name == "nmap":
            return {"manifest": manifest, "adapter": MagicMock()}
        return None

    registry.get_tool.side_effect = _get_tool
    return registry


class RecordingFakeExecutionSession:
    """Synthetic recording fake for ExecutionSession (no subprocesses)."""

    def __init__(self) -> None:
        self.dispatched_actions: List[ActionRequest] = []
        self.runner = MagicMock()

    async def dispatch(self, action: ActionRequest, **kwargs: Any) -> UUID:
        self.dispatched_actions.append(action)
        return action.action_id

    async def subscribe(self, action_id: UUID):
        yield ExecutionCompleted(action_id=action_id, exit_code=0)

    def get_output_history(self, action_id: UUID) -> List[str]:
        return []


# ---------------------------------------------------------------------------
# #153: Caller Identity, Trust Sources, and Anti-Forgery
# ---------------------------------------------------------------------------


@pytest.mark.fast
@pytest.mark.asyncio
async def test_missing_and_unverified_identity_rejected_before_writes():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")

        # 1. Gateway rejects missing caller
        strict_gw = ActionGateway(_make_mock_registry(), store=store)
        fake_exec = RecordingFakeExecutionSession()
        service = SupervisedExecutionService(strict_gw, store, execution_session=fake_exec)

        res_missing = await service.execute_tool("nmap", "192.0.2.10", session_id=sess_id)
        assert res_missing["is_error"] is True
        assert res_missing["error"] == "SCOPE_BLOCKED"
        assert fake_exec.dispatched_actions == []
        assert await store.get_all_nodes(sess_id) == []

        # 2. Unverified caller is rejected
        gw = ActionGateway(_make_mock_registry(), store=store)
        service2 = SupervisedExecutionService(gw, store, execution_session=fake_exec)
        unverified = CallerIdentity.unverified("spoofed-user", interface=InterfaceType.CLI)
        res_unverified = await service2.execute_tool(
            "nmap", "192.0.2.10", session_id=sess_id, caller=unverified
        )
        assert res_unverified["is_error"] is True
        assert res_unverified["error"] == "SCOPE_BLOCKED"
        assert fake_exec.dispatched_actions == []
        assert await store.get_all_nodes(sess_id) == []
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_forged_remote_and_delegated_human_privileges_rejected():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        gw = ActionGateway(_make_mock_registry(), store=store)

        # Remote interface claiming local trust source must be rejected
        forged_remote = CallerIdentity(
            principal_id="remote-attacker",
            principal_type=PrincipalType.HUMAN,
            interface=InterfaceType.MCP_HTTP,
            trust_source=TrustSource.LOCAL_OS_USER,
            authenticated=True,
        )
        assert forged_remote.is_verified is False
        with pytest.raises(ActionValidationError, match="remote"):
            await gw.validate_action(
                ActionRequest(
                    session_id=uuid4(),
                    tool_name="nmap",
                    caller=forged_remote,
                )
            )

        # Agent claiming ActionSource.USER cannot execute explicit shell
        agent_caller = CallerIdentity.local_stdio("agent-1", principal_type=PrincipalType.AGENT)
        with pytest.raises(ActionValidationError, match="shell execution is not authorized"):
            await gw.validate_action(
                ActionRequest(
                    session_id=uuid4(),
                    tool_name="id",
                    is_explicit_shell=True,
                    triggered_by=ActionSource.USER,
                    caller=agent_caller,
                )
            )

        # Delegated human cannot exercise direct human shell privileges
        delegated_human = CallerIdentity.local_cli(
            "alice",
            delegation=DelegationContext(
                delegator_id="orchestrator",
                delegator_type=PrincipalType.AGENT,
                reason="automated-step",
            ),
        )
        assert delegated_human.is_human_direct is False
        with pytest.raises(ActionValidationError, match="shell execution is not authorized"):
            await gw.validate_action(
                ActionRequest(
                    session_id=uuid4(),
                    tool_name="id",
                    is_explicit_shell=True,
                    triggered_by=ActionSource.USER,
                    caller=delegated_human,
                )
            )
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_valid_local_and_mcp_identities_accepted_and_unauth_remote_rejected():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")

        # Local trust sources without hosted login
        for caller in (
            CallerIdentity.local_cli("alice"),
            CallerIdentity.local_sdk("sdk-app"),
            CallerIdentity.local_stdio("stdio-agent"),
            CallerIdentity.internal_job("nightly-scan"),
        ):
            assert caller.is_verified is True
            gw = ActionGateway(_make_mock_registry(), store=store)
            fake_exec = RecordingFakeExecutionSession()
            svc = SupervisedExecutionService(gw, store, execution_session=fake_exec)
            res = await svc.execute_tool("nmap", "192.0.2.11", session_id=sess_id, caller=caller)
            assert res["is_error"] is False
            assert fake_exec.dispatched_actions[-1].caller == caller

        # MCP remote HTTP without AuthContext must reject
        mw = SecurityMiddleware("test-secret")
        server = create_mcp_server(store, registry=_make_mock_registry(), security_middleware=mw)
        server.sse_app()  # marks remote transport active
        # Call execute_tool directly without SecurityMiddleware setting AuthContext
        tool_fn = None
        for tool in server._tool_manager.list_tools():
            if tool.name == "execute_tool":
                tool_fn = tool.fn
                break
        assert tool_fn is not None
        raw_resp = await tool_fn(tool_name="nmap", target="192.0.2.12", session_id=sess_id)
        assert '"is_error":true' in raw_resp
        assert '"SCOPE_BLOCKED"' in raw_resp

        # Valid HMAC AuthContext maps to verified MCP_HTTP CallerIdentity
        auth_ctx = await mw.authenticate_request(
            headers={
                "authorization": f"Bearer {mw.issue_token('svc-a', [OperationType.TOOL_EXECUTE])}"
            },
            client_cert=None,
            operation=OperationType.TOOL_EXECUTE,
        )
        mcp_caller = auth_ctx.to_caller_identity()
        assert mcp_caller.is_verified is True
        assert mcp_caller.interface == InterfaceType.MCP_HTTP
        assert mcp_caller.trust_source == TrustSource.HMAC_BEARER
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# #154: Non-Widening Permission Ceilings, GateModes, and Redacted Audits
# ---------------------------------------------------------------------------


@pytest.mark.fast
@pytest.mark.asyncio
async def test_permission_grants_never_widen_and_isolated_mode_rejected():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        deployment_grant = PermissionGrant(
            operations=frozenset({Capability.READ, Capability.EXECUTE}),
            allowed_tools=frozenset({"nmap"}),
            max_timeout_seconds=30.0,
            allow_shell=False,
            allow_unrestricted_mode=False,
        )
        gw = ActionGateway(
            _make_mock_registry(),
            store=store,
            deployment_grant=deployment_grant,
        )
        caller = CallerIdentity.local_cli("alice")
        session_grant = PermissionGrant(
            operations=frozenset({Capability.EXECUTE}),
            allowed_tools=frozenset({"nmap", "gobuster"}),
            max_timeout_seconds=60.0,
        )
        # Request tries to widen operations, tools, timeout, shell, and unrestricted mode
        widening_request_grant = PermissionGrant(
            operations=frozenset({Capability.EXECUTE, Capability.SHELL, Capability.ADMIN}),
            allowed_tools=frozenset({"nmap", "sqlmap"}),
            max_timeout_seconds=300.0,
            allow_shell=True,
            allow_unrestricted_mode=True,
        )
        effective = gw.derive_effective_grant(
            caller,
            session_grant=session_grant,
            request_grant=widening_request_grant,
        )
        assert effective.operations == frozenset({Capability.EXECUTE})
        assert effective.allowed_tools == frozenset({"nmap"})
        assert effective.max_timeout_seconds == 30.0
        assert effective.allow_shell is False
        assert effective.allow_unrestricted_mode is False

        # Isolated mode is rejected until independently verified
        iso_gw = ActionGateway(_make_mock_registry(), store=store, gate_mode=GateMode.ISOLATED)
        status = iso_gw.get_isolation_status()
        assert status.validation_mode == GateMode.ISOLATED
        assert status.supervision_active is True
        assert status.isolation_verified is False

        with pytest.raises(ActionValidationError, match="Isolated execution mode is unavailable"):
            await iso_gw.validate_action(
                ActionRequest(session_id=uuid4(), tool_name="nmap", caller=caller)
            )
        audit = iso_gw.get_audit_records()[-1]
        assert audit.allowed is False
        assert audit.isolation_verified is False
        assert audit.validation_passed is False
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_audit_records_allow_deny_and_redact_secrets():
    redacted, categories = redact_audit_text(
        "Bearer supersecret123 v1.abc.def ETHER_API_KEY=xyz --password=hunter2"
    )
    assert "supersecret123" not in redacted
    assert "v1.abc.def" not in redacted
    assert "xyz" not in redacted
    assert "hunter2" not in redacted
    assert set(categories) == {"bearer_token", "hmac_token", "ether_env", "sensitive_flag"}

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        gw = ActionGateway(_make_mock_registry(), store=store)
        caller = CallerIdentity.local_sdk("sdk-worker", correlation_id="corr-123")
        sess_uuid = uuid4()

        # Allowed request
        req_ok = ImmutableExecutionRequest(
            caller=caller,
            session_id=sess_uuid,
            tool_name="nmap",
            target="192.0.2.5",
            args=("-p", "80"),
        )
        grant, allow_audit = await gw.authorize_request(req_ok)
        assert allow_audit.allowed is True
        assert allow_audit.correlation_id == "corr-123"
        assert allow_audit.principal_id == "sdk-worker"
        assert allow_audit.policy_version == gw.policy_version

        # Denied request (metadata target)
        req_deny = ImmutableExecutionRequest(
            caller=caller,
            session_id=sess_uuid,
            tool_name="nmap",
            target="169.254.169.254",
            args=("-p", "80"),
        )
        with pytest.raises(ActionValidationError):
            await gw.authorize_request(req_deny)
        deny_audit = gw.get_audit_records()[-1]
        assert deny_audit.allowed is False
        assert deny_audit.correlation_id == "corr-123"
        assert deny_audit.validation_passed is False
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# #155: Immutable Request & Exact Argument Boundary Preservation
# ---------------------------------------------------------------------------


@pytest.mark.fast
@pytest.mark.asyncio
async def test_immutable_request_and_exact_argument_boundaries():
    caller = CallerIdentity.local_sdk("sdk-worker")
    req = ImmutableExecutionRequest(
        caller=caller,
        session_id=uuid4(),
        tool_name="nmap",
        target="192.0.2.20",
        args=("-p", "80", "--", "", "hello   world", "tést—unicode", "-v", "-v"),
        constraints=ExecutionConstraints(timeout_seconds=45.0),
    )
    with pytest.raises(ValidationError):
        req.tool_name = "other"  # type: ignore[misc]

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")

        gw = ActionGateway(_make_mock_registry(), store=store, policy=GatePolicy.UNRESTRICTED)
        fake_exec = RecordingFakeExecutionSession()
        svc = SupervisedExecutionService(gw, store, execution_session=fake_exec)
        op_caller = CallerIdentity.local_cli("alice")

        # Pass exact boundary-sensitive flags list
        flags = ["-v", "", "hello   world", "tést—unicode", "-v", "--", "-p", "80"]
        res = await svc.execute_tool(
            "nmap",
            "192.0.2.20",
            arguments={"flags": flags},
            session_id=sess_id,
            caller=op_caller,
        )
        assert res["is_error"] is False
        dispatched = fake_exec.dispatched_actions[-1]
        assert dispatched.authorized_args == tuple(flags)
        assert dispatched.params["flags"] == flags

        # Ambiguous/malformed inputs must be rejected BEFORE store writes or dispatch
        before_count = len(fake_exec.dispatched_actions)
        for bad_args in (
            {"flags": '--unclosed "quote'},
            {"flags": ["ok", "bad\x00nul"]},
            {"flags": ["ok", "bad\nline"]},
            {"flags": [123]},
            {"flags": {"not": "a-list"}},
        ):
            bad_res = await svc.execute_tool(
                "nmap",
                "192.0.2.21",
                arguments=bad_args,
                session_id=sess_id,
                caller=caller,
            )
            assert bad_res["is_error"] is True
            assert len(fake_exec.dispatched_actions) == before_count
    finally:
        await store.close()


@pytest.mark.fast
@hyp_settings(max_examples=40, deadline=None)
@given(
    args=st.lists(
        st.text(
            alphabet=st.characters(blacklist_categories=("Cc", "Cs")),
            min_size=0,
            max_size=24,
        ),
        min_size=0,
        max_size=8,
    )
)
def test_property_validate_argument_vector_preserves_exact_boundaries(args: List[str]):
    """Property test: whitespace, empty values, Unicode, repetitions, and order are preserved."""
    result = validate_argument_vector(args)
    assert result == tuple(args)
    assert len(result) == len(args)
    for orig, out in zip(args, result, strict=True):
        assert orig == out


@pytest.mark.fast
@pytest.mark.asyncio
async def test_grant_intersection_and_unauthorized_dispatch():
    broad = PermissionGrant(allowed_cidrs=("192.0.2.0/24",))
    narrow = PermissionGrant(allowed_cidrs=("192.0.2.0/27",))
    other = PermissionGrant(allowed_cidrs=("198.51.100.0/24",))
    assert broad.intersect(narrow).allowed_cidrs == narrow.allowed_cidrs
    assert not broad.intersect(other).operations
    gateway = ActionGateway(_make_mock_registry())
    action = ActionRequest(session_id=uuid4(), tool_name="nmap", triggered_by=ActionSource.USER)
    with pytest.raises(ActionValidationError, match="Missing verified caller"):
        await gateway.validate_action(action)
    assert not gateway.get_audit_records()[-1].allowed
    caller = CallerIdentity.local_sdk()
    for grant in (
        PermissionGrant(allowed_destinations=frozenset()),
        other,
        PermissionGrant(allowed_paths=frozenset()),
    ):
        request = ImmutableExecutionRequest(
            caller=caller,
            session_id=action.session_id,
            tool_name="nmap",
            target="192.0.2.1",
            constraints=ExecutionConstraints(requested_grant=grant),
        )
        with pytest.raises(ActionValidationError):
            await gateway.authorize_request(request)
        assert not gateway.get_audit_records()[-1].allowed


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_and_service_error_contracts_pre_and_post_dispatch(monkeypatch, tmp_path):
    """Verify SDK and SupervisedExecutionService return full redacted error contracts."""
    import sqlite3
    from uuid import UUID

    from ether.core.session import ExecutionCompleted, ExecutionOutcomeReport
    from ether.schemas.power import JobStatusEnum
    from ether.sdk import Ether

    async with Ether.open(
        db_path=":memory:",
        data_dir=str(tmp_path / "sdk_errors"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        nmap_tool = sdk.registry.get_tool("nmap")
        if nmap_tool and nmap_tool.get("adapter") is not None:
            monkeypatch.setattr(nmap_tool["adapter"], "validate_install", lambda: True)
        # 1. Pre-dispatch AuthorizationRejected (unverified caller)
        forged = CallerIdentity.unverified("secret-actor", interface=InterfaceType.SDK)
        auth_err = await sdk.run("nmap", "192.0.2.1", caller=forged)
        assert auth_err["is_error"] is True
        assert auth_err["code"] == "SCOPE_BLOCKED"
        assert auth_err["error_category"] == "SCOPE_BLOCKED"
        assert auth_err["phase"] == "authorization"
        assert auth_err["next_step"]
        assert auth_err["remediation"]
        assert UUID(auth_err["correlation_id"])
        assert "secret-actor" not in auth_err["message"]

        # 2. Pre-dispatch input error (control chars in target)
        bad_input = await sdk.run("nmap", "192.0.2.1\x00bad")
        assert bad_input["is_error"] is True
        assert bad_input["code"] == "INVALID_ARGUMENT"
        assert bad_input["phase"] == "input"
        assert UUID(bad_input["correlation_id"]) != UUID(auth_err["correlation_id"])
        assert bad_input["next_step"]

        # 3. Pre-dispatch UnknownProfile / InvalidArguments
        bad_args = await sdk.run("nmap", "192.0.2.1", flags=["-sV\n--evil"])
        assert bad_args["is_error"] is True
        assert bad_args["code"] == "INVALID_ARGUMENT"
        assert bad_args["phase"] == "input"
        assert "--evil" not in bad_args["message"]

        # 4. Dispatch-boundary exception (sqlite3.Error) maps to PERSISTENCE_FAILED without leak
        async def _fail_dispatch(action):
            raise sqlite3.OperationalError("secret db failure /tmp/leaked.db")

        monkeypatch.setattr(sdk.exec_session, "dispatch", _fail_dispatch)
        disp_err = await sdk.run("nmap", "192.0.2.1")
        assert disp_err["is_error"] is True
        assert disp_err["code"] == "PERSISTENCE_FAILED"
        assert disp_err["phase"] == "persistence"
        assert UUID(disp_err["correlation_id"])
        assert "leaked.db" not in disp_err["message"]
        assert "leaked.db" not in disp_err["stderr_snippet"]

        # 5. Post-dispatch persistence failure preserves action_id, phase_outcomes, and redacts details
        async def _ok_dispatch(action):
            return action.action_id

        async def _ok_subscribe(action_id):
            yield ExecutionCompleted(action_id=action_id, exit_code=0, findings_count=2)

        monkeypatch.setattr(sdk.exec_session, "dispatch", _ok_dispatch)
        monkeypatch.setattr(sdk.exec_session, "subscribe", _ok_subscribe)
        monkeypatch.setattr(
            sdk.exec_session,
            "get_outcome_report",
            lambda action_id: ExecutionOutcomeReport(
                action_id=action_id,
                terminal_status=JobStatusEnum.DONE,
                process_outcome="completed",
                capture_outcome="completed",
                interpretation_outcome="completed",
                persistence_outcome="failed",
                findings_persisted=0,
            ),
        )
        post_err = await sdk.run("nmap", "192.0.2.1")
        assert post_err["is_error"] is True
        assert post_err["code"] == "PERSISTENCE_FAILED"
        assert post_err["error_category"] == "PERSISTENCE_FAILED"
        assert post_err["phase"] == "persistence"
        assert post_err["next_step"]
        assert UUID(post_err["correlation_id"])
        assert post_err["action_id"]
        assert post_err["findings_count"] == 0
        assert post_err["phase_outcomes"]["persistence"] == "failed"

        # 6. SDK pipeline InvalidPipeline & AuthorizationRejected
        pipe_bad = await sdk.pipeline("nonexistent_pipeline_stage")
        assert pipe_bad["is_error"] is True
        assert pipe_bad["code"] == "INVALID_ARGUMENT"
        assert pipe_bad["error"] == "InvalidPipeline"
        assert pipe_bad["phase"] == "input"
        assert UUID(pipe_bad["correlation_id"])
        assert pipe_bad["next_step"]

        pipe_auth = await sdk.pipeline("nmap(target=192.0.2.1)", caller=forged)
        assert pipe_auth["is_error"] is True
        assert pipe_auth["code"] == "SCOPE_BLOCKED"
        assert pipe_auth["phase"] == "authorization"
        assert UUID(pipe_auth["correlation_id"])


@pytest.mark.fast
@pytest.mark.asyncio
async def test_cli_caller_identity_resolution_and_escalation_denial(tmp_path, monkeypatch, capsys):
    """Verify CLI caller resolution supports local/delegated/automated paths and never infers human privileges improperly."""
    from argparse import Namespace

    from ether.cli.commands.pipeline import handle_pipeline_run
    from ether.cli.commands.run import handle_run
    from ether.cli.context import (
        EXIT_RUNTIME_ERROR,
        CallerIdentityError,
        CliContext,
        resolve_cli_caller,
    )
    from ether.cli.router import async_main, build_parser

    for env_key in (
        "CI",
        "GITHUB_ACTIONS",
        "ETHER_AUTOMATED",
        "ETHER_PRINCIPAL_TYPE",
        "ETHER_PRINCIPAL_ID",
        "ETHER_DELEGATED_BY",
        "ETHER_DELEGATOR_TYPE",
        "ETHER_TRUST_SOURCE",
    ):
        monkeypatch.delenv(env_key, raising=False)

    # 1. Direct local OS user CLI (no hosted login, explicit LOCAL_OS_USER)
    parser = build_parser()
    direct_args = parser.parse_args(["run", "nmap", "192.0.2.1"])
    direct_ctx = CliContext.from_args(direct_args)
    assert direct_ctx.caller.interface == InterfaceType.CLI
    assert direct_ctx.caller.trust_source == TrustSource.LOCAL_OS_USER
    assert direct_ctx.caller.principal_type == PrincipalType.HUMAN
    assert direct_ctx.caller.is_verified is True
    assert direct_ctx.caller.is_human_direct is True

    # 2. Automated CLI via --automated and via CI env never infers human_direct
    auto_args = parser.parse_args(["--automated", "run", "nmap", "192.0.2.1"])
    auto_caller = resolve_cli_caller(auto_args)
    assert auto_caller.is_verified is True
    assert auto_caller.trust_source == TrustSource.LOCAL_OS_USER
    assert auto_caller.principal_type == PrincipalType.AGENT
    assert auto_caller.is_human_direct is False

    monkeypatch.setenv("CI", "true")
    ci_caller = resolve_cli_caller()
    assert ci_caller.is_verified is True
    assert ci_caller.trust_source == TrustSource.LOCAL_OS_USER
    assert ci_caller.principal_type == PrincipalType.INTERNAL_JOB
    assert ci_caller.is_human_direct is False
    monkeypatch.delenv("CI")

    # 3. Delegated CLI carries DelegationContext and drops direct human privileges
    del_args = parser.parse_args(
        [
            "--delegated-by",
            "orchestrator-1",
            "--delegator-type",
            "agent",
            "run",
            "nmap",
            "192.0.2.1",
        ]
    )
    del_caller = resolve_cli_caller(del_args)
    assert del_caller.is_verified is True
    assert del_caller.trust_source == TrustSource.LOCAL_OS_USER
    assert del_caller.delegation is not None
    assert del_caller.delegation.delegator_id == "orchestrator-1"
    assert del_caller.delegation.delegator_type == PrincipalType.AGENT
    assert del_caller.is_human_direct is False

    # 4. Automated + human claim and forged trust_source are rejected at CLI boundary
    with pytest.raises(CallerIdentityError, match="cannot claim a direct human"):
        resolve_cli_caller(
            parser.parse_args(
                ["--automated", "--principal-type", "human", "run", "nmap", "192.0.2.1"]
            )
        )
    with pytest.raises(CallerIdentityError, match="Untrusted or unsupported"):
        resolve_cli_caller(
            parser.parse_args(["--trust-source", "hmac_bearer", "run", "nmap", "192.0.2.1"])
        )

    # End-to-end CLI invocation with forged trust source returns SCOPE_BLOCKED
    code_forged = await async_main(
        [
            "--data-dir",
            str(tmp_path / "cli_forged"),
            "--db",
            str(tmp_path / "cli_forged.db"),
            "--trust-source",
            "unverified",
            "-j",
            "-q",
            "run",
            "nmap",
            "192.0.2.1",
        ]
    )
    assert code_forged == EXIT_RUNTIME_ERROR
    forged_out = capsys.readouterr().out
    assert '"SCOPE_BLOCKED"' in forged_out

    # Automated/delegated CLI cannot escalate to --policy unrestricted
    for flag_set in (["--automated"], ["--delegated-by", "agent-1"]):
        code_unres = await async_main(
            [
                "--data-dir",
                str(tmp_path / "cli_unres"),
                "--db",
                str(tmp_path / "cli_unres.db"),
                "--policy",
                "unrestricted",
                *flag_set,
                "-j",
                "-q",
                "run",
                "nmap",
                "192.0.2.1",
            ]
        )
        assert code_unres == EXIT_RUNTIME_ERROR
        err_out = capsys.readouterr().out
        assert '"SCOPE_BLOCKED"' in err_out

    # Missing/unverified caller on CliContext is rejected in handle_run and handle_pipeline_run
    bad_ctx = CliContext(
        data_dir=str(tmp_path / "cli_bad"),
        db_path=str(tmp_path / "cli_bad.db"),
        tools_dir=None,
        is_json=True,
        verbose=False,
        policy=GatePolicy.SAFE,
        is_quiet=True,
        caller=CallerIdentity.unverified("spoofed", interface=InterfaceType.CLI),
    )
    assert (
        await handle_run(Namespace(tool="nmap", target="192.0.2.1"), bad_ctx) == EXIT_RUNTIME_ERROR
    )
    assert '"SCOPE_BLOCKED"' in capsys.readouterr().out
    assert (
        await handle_pipeline_run(Namespace(expression="nmap(target=192.0.2.1)"), bad_ctx)
        == EXIT_RUNTIME_ERROR
    )
    assert '"SCOPE_BLOCKED"' in capsys.readouterr().out


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_mcp_and_pipeline_identity_matrix(tmp_path):
    """Exercise missing, forged, and valid identities across SDK, MCP, and pipeline requests."""
    import json

    from ether.mcp.security import _CURRENT_AUTH_CONTEXT, AuthContext
    from ether.sdk import Ether

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("MatrixWS")
        sess_id = await store.create_session(ws_id, "MatrixSess")
        reg = _make_mock_registry()

        # 1. Pipeline service: missing, forged, and delegated/automated vs human_direct
        safe_gw = ActionGateway(reg, store=store, policy=GatePolicy.SAFE)
        unres_gw = ActionGateway(reg, store=store, policy=GatePolicy.UNRESTRICTED)
        safe_svc = SupervisedExecutionService(
            safe_gw, store, execution_session=RecordingFakeExecutionSession()
        )
        unres_svc = SupervisedExecutionService(
            unres_gw, store, execution_session=RecordingFakeExecutionSession()
        )

        missing_pipe = await safe_svc.execute_pipeline("nmap(target=192.0.2.1)", session_id=sess_id)
        assert missing_pipe["is_error"] is True
        assert missing_pipe["error_category"] == "SCOPE_BLOCKED"

        forged_sdk = CallerIdentity(
            principal_id="forged-sdk",
            principal_type=PrincipalType.INTEGRATION,
            interface=InterfaceType.SDK,
            trust_source=TrustSource.LOCAL_OS_USER,
            authenticated=True,
        )
        assert forged_sdk.is_verified is False
        forged_pipe = await safe_svc.execute_pipeline(
            "nmap(target=192.0.2.1)", session_id=sess_id, caller=forged_sdk
        )
        assert forged_pipe["is_error"] is True
        assert forged_pipe["error_category"] == "SCOPE_BLOCKED"

        # Automated CLI caller cannot run UNRESTRICTED pipeline
        auto_cli = CallerIdentity.local_cli("ci-runner", principal_type=PrincipalType.INTERNAL_JOB)
        unres_auto = await unres_svc.execute_pipeline(
            "nmap(target=192.0.2.1)", session_id=sess_id, caller=auto_cli
        )
        assert unres_auto["is_error"] is True
        assert unres_auto["error_category"] == "SCOPE_BLOCKED"

        # 2. SDK: forged caller rejected on both run() and pipeline()
        async with Ether.open(
            db_path=str(tmp_path / "sdk_matrix.db"),
            data_dir=str(tmp_path / "sdk_matrix"),
            policy=GatePolicy.SAFE,
        ) as sdk:
            run_forged = await sdk.run("nmap", "192.0.2.1", caller=forged_sdk)
            assert run_forged["is_error"] is True
            assert run_forged["error_category"] == "SCOPE_BLOCKED"

            pipe_forged = await sdk.pipeline("nmap(target=192.0.2.1)", caller=forged_sdk)
            assert pipe_forged["is_error"] is True
            assert pipe_forged["error_category"] == "SCOPE_BLOCKED"

        # 3. MCP: unauthenticated remote and forged AuthContext rejected on execute_tool & execute_pipeline
        mw = SecurityMiddleware("matrix-secret")
        server = create_mcp_server(
            store, registry=reg, security_middleware=mw, default_session_id=sess_id
        )
        server._remote_transport_active = True

        unauth_pipe = await server.call_tool(
            "execute_pipeline", {"expression": "nmap(target=192.0.2.1)", "session_id": sess_id}
        )
        unauth_pipe_payload = json.loads(unauth_pipe.content[0].text)
        assert unauth_pipe_payload["is_error"] is True
        assert unauth_pipe_payload["error_category"] == "SCOPE_BLOCKED"

        forged_ctx = AuthContext(
            subject="spoofed-http",
            scopes=frozenset({"*"}),
            transport="http",
            auth_method="bogus_method",
        )
        tok = _CURRENT_AUTH_CONTEXT.set(forged_ctx)
        try:
            forged_mcp_tool = await server.call_tool(
                "execute_tool", {"tool_name": "nmap", "target": "192.0.2.1", "session_id": sess_id}
            )
            assert json.loads(forged_mcp_tool.content[0].text)["error_category"] == "SCOPE_BLOCKED"

            forged_mcp_pipe = await server.call_tool(
                "execute_pipeline", {"expression": "nmap(target=192.0.2.1)", "session_id": sess_id}
            )
            assert json.loads(forged_mcp_pipe.content[0].text)["error_category"] == "SCOPE_BLOCKED"
        finally:
            _CURRENT_AUTH_CONTEXT.reset(tok)
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# #154 Full Capability Boundary Enforcement (Files, Quotas, Evidence, Admin)
# ---------------------------------------------------------------------------


@pytest.mark.fast
@pytest.mark.asyncio
async def test_non_widening_ceilings_across_all_four_grant_layers_and_quotas(tmp_path):
    """Prove deployment, caller, session, and request grants never widen across any dimension."""
    base_dir = tmp_path / "workspace"
    sub_dir = base_dir / "evidence"
    other_dir = tmp_path / "outside"
    base_dir.mkdir()
    sub_dir.mkdir()
    other_dir.mkdir()

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_allowed = await store.create_session(ws_id, "allowed")
        sess_other = await store.create_session(ws_id, "other")

        deployment_grant = PermissionGrant(
            operations=frozenset(
                {Capability.READ, Capability.EXECUTE, Capability.EXPORT, Capability.EVIDENCE_ADD}
            ),
            allowed_tools=frozenset({"nmap", "gobuster"}),
            allowed_sessions=frozenset({sess_allowed, sess_other}),
            allowed_cidrs=("192.0.2.0/24",),
            allowed_destinations=frozenset({"192.0.2.10", "192.0.2.20"}),
            allowed_paths=frozenset({str(base_dir)}),
            max_timeout_seconds=60.0,
            max_requests_per_session=5,
            max_concurrent_jobs=2,
            max_output_bytes=4096,
            allow_shell=False,
            allow_unrestricted_mode=False,
        )
        gw = ActionGateway(_make_mock_registry(), store=store, deployment_grant=deployment_grant)

        # Remote agent with narrow MCP scopes (only telemetry:read + tool:execute)
        caller = CallerIdentity(
            principal_id="remote-agent",
            principal_type=PrincipalType.AGENT,
            interface=InterfaceType.MCP_HTTP,
            trust_source=TrustSource.HMAC_BEARER,
            authenticated=True,
            scopes=("tool:execute",),
            correlation_id="corr-ceiling-1",
        )
        session_grant = PermissionGrant(
            operations=frozenset({Capability.EXECUTE, Capability.ADMIN, Capability.SEAL}),
            allowed_tools=frozenset({"nmap"}),
            allowed_sessions=frozenset({sess_allowed}),
            allowed_cidrs=("192.0.2.0/26",),
            allowed_destinations=frozenset({"192.0.2.10"}),
            allowed_paths=frozenset({str(sub_dir)}),
            max_timeout_seconds=30.0,
            max_requests_per_session=3,
            max_concurrent_jobs=1,
            max_output_bytes=2048,
        )
        # Request attempts to widen every single field
        widening_request = PermissionGrant(
            operations=frozenset(Capability),
            allowed_tools=frozenset({"nmap", "sqlmap"}),
            allowed_sessions=frozenset({sess_allowed, sess_other}),
            allowed_cidrs=("0.0.0.0/0",),
            allowed_destinations=frozenset({"192.0.2.10", "198.51.100.1"}),
            allowed_paths=frozenset({str(tmp_path)}),
            max_timeout_seconds=999.0,
            max_requests_per_session=100,
            max_concurrent_jobs=50,
            max_output_bytes=10_000_000,
            allow_shell=True,
            allow_unrestricted_mode=True,
        )

        effective = gw.derive_effective_grant(
            caller,
            session_id=sess_allowed,
            session_grant=session_grant,
            request_grant=widening_request,
        )
        # Only Capability.EXECUTE survives deployment & caller & session & request
        assert effective.operations == frozenset({Capability.EXECUTE})
        assert effective.allowed_tools == frozenset({"nmap"})
        assert effective.allowed_sessions == frozenset({sess_allowed})
        assert effective.allowed_cidrs == ("192.0.2.0/26",)
        assert effective.allowed_destinations == frozenset({"192.0.2.10"})
        # Path-tree intersection narrows base_dir + sub_dir -> sub_dir
        assert effective.allowed_paths == frozenset({str(sub_dir)})
        assert effective.max_timeout_seconds == 30.0
        assert effective.max_requests_per_session == 3
        assert effective.max_concurrent_jobs == 1
        assert effective.max_output_bytes == 2048
        assert effective.allow_shell is False
        assert effective.allow_unrestricted_mode is False

        # Disjoint path grant collapses allowed_paths to empty frozenset
        disjoint = deployment_grant.intersect(
            PermissionGrant(allowed_paths=frozenset({str(other_dir)}))
        )
        assert disjoint.allowed_paths == frozenset()

        # Other session is rejected
        denied_other = gw.derive_effective_grant(
            caller,
            session_id=sess_other,
            session_grant=session_grant,
            request_grant=widening_request,
        )
        assert denied_other.operations == frozenset()
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_file_and_artifact_path_ceilings_enforced_with_audits(tmp_path):
    """Enforce allowed_paths and symlink protection across evidence export and artifact ingest."""
    import json

    from ether.graph.provenance import ProvenanceStore
    from ether.services.artifacts import ArtifactAuthContext, ArtifactIngestLimits, ingest_artifact
    from ether.services.evidence_lifecycle import (
        EvidenceLifecycleAuthContext,
        export_session_evidence_summary,
    )

    allowed_root = tmp_path / "allowed"
    outside_root = tmp_path / "outside"
    data_dir = allowed_root / "data"
    allowed_root.mkdir()
    outside_root.mkdir()
    data_dir.mkdir()

    artifact_in = allowed_root / "scan.json"
    artifact_in.write_text(
        json.dumps(
            {
                "artifact_type": "ether.artifact.v1",
                "format_version": "1.0",
                "records": [
                    {
                        "schema_type": "network.host",
                        "pik": {"ip": "192.0.2.50"},
                        "data": {"hostname": "web-01"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    outside_artifact = outside_root / "secret.json"
    outside_artifact.write_text(artifact_in.read_text(encoding="utf-8"), encoding="utf-8")
    symlink_artifact = allowed_root / "link.json"
    symlink_artifact.symlink_to(outside_artifact)

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")
        prov = ProvenanceStore(store)
        await prov.initialize()

        gw = ActionGateway(
            _make_mock_registry(),
            store=store,
            deployment_grant=PermissionGrant(
                operations=frozenset({Capability.EVIDENCE_ADD, Capability.EXPORT, Capability.READ}),
                allowed_paths=frozenset({str(allowed_root)}),
                max_output_bytes=65536,
            ),
        )
        caller = CallerIdentity.local_sdk("importer-1", correlation_id="corr-files-1")
        art_auth = ArtifactAuthContext(
            can_read_artifact=True,
            can_write_graph=True,
            allowed_roots=[str(allowed_root), str(outside_root)],
            allowed_sessions=frozenset({sess_id}),
        )

        # 1. Path outside gateway allowed_paths is rejected even if ArtifactAuthContext allows it
        with pytest.raises(ActionValidationError, match="allowed_paths"):
            await ingest_artifact(
                store,
                prov,
                sess_id,
                outside_artifact,
                auth=art_auth,
                limits=ArtifactIngestLimits(max_bytes=4096),
                gateway=gw,
                caller=caller,
                request_grant=PermissionGrant(allowed_paths=frozenset({str(outside_root)})),
            )
        deny_rec = gw.get_audit_records()[-1]
        assert deny_rec.allowed is False
        assert deny_rec.operation == Capability.EVIDENCE_ADD
        assert deny_rec.correlation_id == "corr-files-1"
        assert deny_rec.principal_id == "importer-1"
        assert deny_rec.policy_version == gw.policy_version
        assert deny_rec.isolation_verified is False

        # 2. Symlink inside allowed_root pointing outside is rejected
        with pytest.raises(ActionValidationError, match="Symlink"):
            await ingest_artifact(
                store,
                prov,
                sess_id,
                symlink_artifact,
                auth=art_auth,
                limits=ArtifactIngestLimits(max_bytes=4096),
                gateway=gw,
                caller=caller,
            )
        assert gw.get_audit_records()[-1].allowed is False

        # 3. Valid path inside allowed_root succeeds and audits ALLOW
        res = await ingest_artifact(
            store,
            prov,
            sess_id,
            artifact_in,
            auth=art_auth,
            limits=ArtifactIngestLimits(max_bytes=4096),
            gateway=gw,
            caller=caller,
        )
        assert res.valid_records == 1
        allow_rec = gw.get_audit_records()[-1]
        assert allow_rec.allowed is True
        assert allow_rec.operation == Capability.EVIDENCE_ADD
        assert allow_rec.validation_passed is True
        assert allow_rec.supervision_active is True
        assert allow_rec.isolation_verified is False

        # 4. Evidence export: output_path outside gateway allowed_paths is rejected before writing
        ev_dir = data_dir / "evidence" / sess_id
        ev_dir.mkdir(parents=True)
        ev_auth = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            allowed_sessions=frozenset({sess_id}),
            allowed_roots=[str(allowed_root), str(outside_root)],
        )
        bad_export_path = outside_root / "leak.json"
        with pytest.raises(ActionValidationError, match="allowed_paths"):
            await export_session_evidence_summary(
                store,
                sess_id,
                auth=ev_auth,
                data_dir=str(data_dir),
                evidence_dir=ev_dir,
                output_path=bad_export_path,
                gateway=gw,
                caller=caller,
            )
        assert not bad_export_path.exists()
        assert gw.get_audit_records()[-1].allowed is False
        assert gw.get_audit_records()[-1].operation == Capability.EXPORT

        # 5. Valid export inside allowed_root succeeds and writes file + ALLOW audit
        good_export_path = allowed_root / "summary.json"
        export_obj = await export_session_evidence_summary(
            store,
            sess_id,
            auth=ev_auth,
            data_dir=str(data_dir),
            evidence_dir=ev_dir,
            output_path=good_export_path,
            gateway=gw,
            caller=caller,
        )
        assert export_obj.session_id == sess_id
        assert good_export_path.exists()
        assert gw.get_audit_records()[-1].allowed is True
        assert gw.get_audit_records()[-1].operation == Capability.EXPORT
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_quota_limits_enforced_for_requests_concurrency_and_output_bytes():
    """Enforce max_requests_per_session, max_concurrent_jobs, and max_output_bytes ceilings."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")

        gw = ActionGateway(
            _make_mock_registry(),
            store=store,
            deployment_grant=PermissionGrant(
                max_requests_per_session=2,
                max_concurrent_jobs=1,
                max_output_bytes=1024,
                max_timeout_seconds=30.0,
            ),
        )
        fake_exec = RecordingFakeExecutionSession()
        active_count = 0
        fake_exec.get_active_jobs_count = lambda sid=None: active_count  # type: ignore[attr-defined]
        svc = SupervisedExecutionService(gw, store, execution_session=fake_exec)
        caller = CallerIdentity.local_sdk("quota-worker", correlation_id="corr-quota-1")

        # 1. First two executions succeed
        for idx in range(2):
            res = await svc.execute_tool(
                "nmap",
                f"192.0.2.{10 + idx}",
                session_id=sess_id,
                timeout_seconds=10.0,
                caller=caller,
                requested_grant=PermissionGrant(max_requests_per_session=99),  # cannot widen
            )
            assert res["is_error"] is False
        assert len(fake_exec.dispatched_actions) == 2

        # 2. Third execution exceeds max_requests_per_session=2
        res_quota = await svc.execute_tool(
            "nmap",
            "192.0.2.12",
            session_id=sess_id,
            timeout_seconds=10.0,
            caller=caller,
        )
        assert res_quota["is_error"] is True
        assert res_quota["error"] == "SCOPE_BLOCKED"
        assert len(fake_exec.dispatched_actions) == 2
        assert gw.get_audit_records()[-1].allowed is False

        # 3. Concurrency ceiling in a fresh session
        sess2 = await store.create_session(ws_id, "S2")
        active_count = 1
        res_conc = await svc.execute_tool(
            "nmap",
            "192.0.2.20",
            session_id=sess2,
            timeout_seconds=10.0,
            caller=caller,
        )
        assert res_conc["is_error"] is True
        assert res_conc["error"] == "SCOPE_BLOCKED"
        assert gw.get_audit_records()[-1].allowed is False

        # 4. Output bytes ceiling enforced by authorize_operation
        with pytest.raises(ActionValidationError, match="exceeds ceiling"):
            await gw.authorize_operation(
                caller=caller,
                operation=Capability.EXPORT,
                session_id=sess2,
                requested_output_bytes=2048,
            )
        assert gw.get_audit_records()[-1].allowed is False
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_evidence_and_admin_capabilities_enforced_independently(tmp_path):
    """Enforce READ, EXPORT, EVIDENCE_ADD, SEAL, and ADMIN independently across SDK/lifecycle."""
    from ether.sdk import Ether
    from ether.services.evidence_lifecycle import (
        EvidenceLifecycleAuthContext,
        expire_session_evidence,
        preview_session_retention,
    )

    data_dir = tmp_path / "ev_admin_data"
    data_dir.mkdir()
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")
        ev_dir = data_dir / "evidence" / sess_id
        ev_dir.mkdir(parents=True)

        # Gateway allows READ + EXPORT + SEAL, but NOT ADMIN
        gw = ActionGateway(
            _make_mock_registry(),
            store=store,
            deployment_grant=PermissionGrant(
                operations=frozenset({Capability.READ, Capability.EXPORT, Capability.SEAL}),
                allowed_paths=frozenset({str(data_dir)}),
            ),
        )
        # 1. Retention preview (Capability.READ) succeeds
        ev_auth = EvidenceLifecycleAuthContext(
            can_preview_retention=True,
            can_expire_evidence=True,
            reason="retention-test",
            allowed_sessions=frozenset({sess_id}),
            allowed_roots=[str(data_dir)],
        )
        local_op = CallerIdentity.local_cli("alice", correlation_id="corr-admin-1")
        preview = await preview_session_retention(
            store,
            sess_id,
            auth=ev_auth,
            data_dir=str(data_dir),
            evidence_dir=ev_dir,
            gateway=gw,
            caller=local_op,
        )
        assert preview.session_id == sess_id
        assert gw.get_audit_records()[-1].allowed is True
        assert gw.get_audit_records()[-1].operation == Capability.READ

        # 2. SDK read methods enforce Capability.READ and reject callers lacking READ
        sdk = Ether(
            store=store,
            registry=_make_mock_registry(),
            gateway=gw,
            settings=MagicMock(telemetry=MagicMock(default_query_limit=50)),
            session_id=sess_id,
            caller=local_op,
        )
        rows = await sdk.query(session_id=sess_id)
        assert rows == []
        with pytest.raises(ActionValidationError, match="lacks capability 'read'"):
            await sdk.query(
                session_id=sess_id,
                request_grant=PermissionGrant(operations=frozenset({Capability.DISCOVERY})),
            )
        assert gw.get_audit_records()[-1].allowed is False
        assert gw.get_audit_records()[-1].operation == Capability.READ

        # 3. Session sealing (Capability.SEAL) fails when session_grant omits SEAL
        with pytest.raises(ActionValidationError, match="lacks capability 'seal'"):
            await sdk.close_session(
                sess_id,
                session_grant=PermissionGrant(operations=frozenset({Capability.READ})),
            )
        assert await store.is_session_closed(sess_id) is False
        assert gw.get_audit_records()[-1].allowed is False
        assert gw.get_audit_records()[-1].operation == Capability.SEAL

        # 4. Session sealing succeeds when Capability.SEAL is granted
        await sdk.close_session(sess_id)
        assert await store.is_session_closed(sess_id) is True
        assert gw.get_audit_records()[-1].allowed is True
        assert gw.get_audit_records()[-1].operation == Capability.SEAL

        # 5. Evidence expiry (Capability.ADMIN) fails when deployment_grant omits ADMIN
        with pytest.raises(ActionValidationError, match="lacks capability 'admin'"):
            await expire_session_evidence(
                store,
                sess_id,
                auth=ev_auth,
                data_dir=str(data_dir),
                evidence_dir=ev_dir,
                gateway=gw,
                caller=local_op,
            )
        assert gw.get_audit_records()[-1].allowed is False
        assert gw.get_audit_records()[-1].operation == Capability.ADMIN

        # 6. Admin gateway allows Capability.ADMIN for local operator, denies for remote agent
        admin_gw = ActionGateway(
            _make_mock_registry(),
            store=store,
            policy=GatePolicy.UNRESTRICTED,
            deployment_grant=PermissionGrant(
                operations=frozenset({Capability.ADMIN, Capability.READ}),
                allowed_paths=frozenset({str(data_dir)}),
                allow_unrestricted_mode=True,
            ),
        )
        remote_agent = CallerIdentity(
            principal_id="agent-remote",
            principal_type=PrincipalType.AGENT,
            interface=InterfaceType.MCP_HTTP,
            trust_source=TrustSource.HMAC_BEARER,
            authenticated=True,
            scopes=("telemetry:read", "session:mutate"),
            correlation_id="corr-admin-remote",
        )
        with pytest.raises(ActionValidationError, match="operator/unrestricted"):
            await expire_session_evidence(
                store,
                sess_id,
                auth=ev_auth,
                data_dir=str(data_dir),
                evidence_dir=ev_dir,
                gateway=admin_gw,
                caller=remote_agent,
            )
        assert admin_gw.get_audit_records()[-1].allowed is False

        expiry_res = await expire_session_evidence(
            store,
            sess_id,
            auth=ev_auth,
            data_dir=str(data_dir),
            evidence_dir=ev_dir,
            gateway=admin_gw,
            caller=local_op,
        )
        assert expiry_res.session_id == sess_id
        assert admin_gw.get_audit_records()[-1].allowed is True
        assert admin_gw.get_audit_records()[-1].operation == Capability.ADMIN
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# #155: Post-Transformation Enforcement & Subprocess Recording Fake
# ---------------------------------------------------------------------------


class _FakeStream:
    async def read(self, _n: int = 65536) -> bytes:
        return b""


class _FakeSubprocess:
    def __init__(self) -> None:
        self.stdout = _FakeStream()
        self.stderr = _FakeStream()
        self.returncode = 0
        self.pid = 42424

    async def wait(self) -> int:
        return 0

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass


@pytest.mark.fast
@pytest.mark.asyncio
async def test_post_transformation_vector_preserved_through_executor_subprocess(
    monkeypatch, tmp_path
):
    """Verify final argument vector after adapter transformations reaches subprocess intact."""
    import asyncio
    from typing import Dict

    from ether.core.executor import Executor
    from ether.core.session import ExecutionSession
    from ether.registry.adapter import ToolAdapter
    from ether.registry.registry import ToolRegistry
    from ether.schemas.base import BaseFinding
    from ether.schemas.network import NetworkHost
    from tools.nmap.adapter import _build_stage2_flags, _strip_version_flags
    from tools.stealth_scan.adapter import StealthScanAdapter

    monkeypatch.setenv("PATH", "/nonexistent")

    recorded_execs: list[tuple[str, ...]] = []

    async def fake_create_subprocess_exec(*cmd, **kwargs):
        recorded_execs.append(tuple(cmd))
        return _FakeSubprocess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    vector = ("-v", "", "   ", "hello   world", "tést—unicode", "-v", "--", "-p", "80")
    host = NetworkHost.create(ip="192.0.2.20")

    # 1. ToolAdapter.normalize_flags & expand_flag_macros preserve empty, whitespace, Unicode, order, repetitions
    class BoundaryAdapter(ToolAdapter):
        name = "boundary_tool"

        def validate_install(self) -> bool:
            return True

        def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
            flags = self.expand_flag_macros(self.normalize_flags(params), target)
            return ["boundary_tool", *flags]

        async def parse_output(self, raw_stdout: str, target: BaseFinding, context=None):
            if False:
                yield target

    adapter = BoundaryAdapter()
    assert adapter.normalize_flags({"flags": list(vector)}) == list(vector)

    # StealthScanAdapter must not re-split list flags via shlex
    stealth = StealthScanAdapter()
    stealth_cmd = stealth.build_command(host, {"flags": ["--mode", "syn", "--ports", "80,443"]})
    assert stealth_cmd == ["stealth_scan", "--mode", "syn", "--ports", "80,443", "192.0.2.20"]

    # 2. Direct Executor.run_tool with authorized_args delivers exact boundary vector
    executor = Executor()
    async for _ in executor.run_tool(
        adapter,
        host,
        {"flags": list(vector)},
        task_id="t-boundary",
        authorized_args=vector,
    ):
        pass
    assert recorded_execs[-1] == ("boundary_tool", *vector)

    # 3. Full ExecutionSession -> Executor -> subprocess path with NmapAdapter (including -sV + broad ports)
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")
        reg = ToolRegistry("tools")
        reg.load_tools()
        nmap_adapter = reg.get_tool("nmap")["adapter"]
        monkeypatch.setattr(nmap_adapter, "validate_install", lambda: True)
        gw = ActionGateway(reg, store=store, policy=GatePolicy.SAFE)
        exec_sess = ExecutionSession.create(
            store, gateway=gw, registry=reg, data_dir=str(tmp_path / "sess")
        )
        svc = SupervisedExecutionService(gw, store, execution_session=exec_sess)
        op_caller = CallerIdentity.local_cli("alice")

        # Nmap two-stage flags (-sV + broad -p 1-1000) must NOT be rewritten when authorized_args is set
        nmap_flags = ["-sV", "-p", "1-1000"]
        res = await svc.execute_tool(
            "nmap",
            "192.0.2.20",
            arguments={"flags": nmap_flags},
            session_id=sess_id,
            caller=op_caller,
        )
        assert res["is_error"] is False, res
        dispatched_cmd = recorded_execs[-1]
        assert dispatched_cmd[0] == "nmap"
        # Exact contiguous authorized_args preserved inside nmap command
        assert any(
            dispatched_cmd[i : i + len(nmap_flags)] == tuple(nmap_flags)
            for i in range(1, len(dispatched_cmd) - len(nmap_flags) + 1)
        )
        # Stage 1/Stage 2 mutations of authorized_args would be rejected if attempted directly
        for mutated in (_strip_version_flags(nmap_flags), _build_stage2_flags(nmap_flags, [80])):
            before = len(recorded_execs)
            with pytest.raises(PermissionError, match="do not preserve authorized_args"):
                async for _ in executor.run_tool(
                    nmap_adapter,
                    host,
                    {"flags": mutated},
                    task_id="t-stage-mutated",
                    authorized_args=tuple(nmap_flags),
                ):
                    pass
            assert len(recorded_execs) == before
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_post_transformation_mismatch_rejected_before_process_creation(monkeypatch):
    """Verify any post-transformation boundary drift or flag injection is rejected before subprocess."""
    import asyncio
    from typing import Dict

    from ether.core.executor import Executor
    from ether.registry.adapter import ToolAdapter
    from ether.schemas.base import BaseFinding
    from ether.schemas.network import NetworkHost

    monkeypatch.setenv("PATH", "/nonexistent")

    spawned: list[tuple[str, ...]] = []

    async def fake_create_subprocess_exec(*cmd, **kwargs):
        spawned.append(tuple(cmd))
        return _FakeSubprocess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    host = NetworkHost.create(ip="192.0.2.30")
    executor = Executor()
    authorized = ("-v", "", "hello   world", "tést—unicode", "-v", "--", "-p", "80")

    class MutatingAdapter(ToolAdapter):
        name = "mutating_tool"

        def __init__(self, transform):
            self._transform = transform

        def validate_install(self) -> bool:
            return True

        def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
            return self._transform(list(params.get("flags", [])))

        async def parse_output(self, raw_stdout: str, target: BaseFinding, context=None):
            if False:
                yield target

    bad_transforms = [
        # Drops empty value ""
        lambda f: ["mutating_tool", *[x for x in f if x != ""]],
        # Splits whitespace inside element
        lambda f: ["mutating_tool", *[part for x in f for part in (x.split() if x else [""])]],
        # Deduplicates repeated "-v"
        lambda f: ["mutating_tool", *dict.fromkeys(f)],
        # Reorders arguments
        lambda f: ["mutating_tool", *reversed(f)],
        # Drops "--" option boundary
        lambda f: ["mutating_tool", *[x for x in f if x != "--"]],
        # Alters Unicode
        lambda f: ["mutating_tool", *[x.replace("é", "e") for x in f]],
        # Injects unauthorized flag after authorized_args
        lambda f: ["mutating_tool", *f, "--unauthorized"],
        # Injects unauthorized flag before authorized_args
        lambda f: ["mutating_tool", "--script=evil", *f],
        # Injects control character (NUL/LF)
        lambda f: ["mutating_tool", *f[:-1], f[-1] + "\n--evil"],
    ]

    for transform in bad_transforms:
        with pytest.raises(PermissionError):
            async for _ in executor.run_tool(
                MutatingAdapter(transform),
                host,
                {"flags": list(authorized)},
                task_id="t-reject",
                authorized_args=authorized,
            ):
                pass
        assert spawned == []

    # Shell execution must also be rejected when authorized_args is enforced
    with pytest.raises(PermissionError, match="Shell execution is disallowed"):
        async for _ in executor.run_tool(
            MutatingAdapter(lambda f: ["mutating_tool", *f]),
            host,
            {"flags": list(authorized)},
            task_id="t-shell-reject",
            use_shell=True,
            authorized_args=authorized,
        ):
            pass
    assert spawned == []
