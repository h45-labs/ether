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
