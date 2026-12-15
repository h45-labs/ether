"""Shared hermetic parity tests (#164) across CLI, SDK, and MCP interfaces."""

from __future__ import annotations

import json
import sys

import pytest

from ether.cli.context import EXIT_MISSING_DEP, EXIT_RUNTIME_ERROR, EXIT_SUCCESS
from ether.cli.router import main
from ether.gateway.gate import GatePolicy
from ether.graph.store import GraphStore
from ether.mcp.server import create_mcp_server
from ether.registry.adapter import clear_binary_cache
from ether.schemas.power import CallerIdentity, InterfaceType, PrincipalType, TrustSource
from ether.sdk import Ether


def _install_stub_nuclei(tmp_path, monkeypatch, request):
    binary = tmp_path / "nuclei"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        'sys.stdout.write("<fixture>inert output</fixture>\\n")\n'
        'sys.stderr.write("fixture diagnostics\\n")\n',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    clear_binary_cache()
    request.addfinalizer(clear_binary_cache)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_parity_success_cli_sdk_mcp(tmp_path, monkeypatch, request, capsys):
    """Verify identical synthetic success across CLI, SDK, and MCP with temporary stores."""
    _install_stub_nuclei(tmp_path, monkeypatch, request)
    target = "http://192.0.2.1/"

    # 1. CLI
    cli_data = tmp_path / "cli_data"
    cli_db = tmp_path / "cli.db"
    code = main(
        [
            "--data-dir",
            str(cli_data),
            "--db",
            str(cli_db),
            "-j",
            "-q",
            "run",
            "nuclei",
            target,
        ]
    )
    assert code == EXIT_SUCCESS
    cli_res = json.loads(capsys.readouterr().out)

    # 2. SDK
    sdk_data = tmp_path / "sdk_data"
    sdk_db = tmp_path / "sdk.db"
    async with Ether.open(
        db_path=str(sdk_db), data_dir=str(sdk_data), policy=GatePolicy.SAFE
    ) as sdk:
        assert sdk.caller.interface == InterfaceType.SDK
        assert sdk.caller.principal_type == PrincipalType.INTEGRATION
        assert sdk.caller.is_verified is True
        sdk_res = await sdk.run("nuclei", target)

    # 3. MCP (local stdio)
    mcp_data = tmp_path / "mcp_data"
    mcp_store = GraphStore(str(tmp_path / "mcp.db"))
    await mcp_store.initialize()
    try:
        _, mcp_sess = await mcp_store.get_or_create_default_session()
        server = create_mcp_server(mcp_store, default_session_id=mcp_sess, data_dir=str(mcp_data))
        mcp_call = await server.call_tool("execute_tool", {"tool_name": "nuclei", "target": target})
        mcp_res = json.loads(mcp_call.content[0].text)
    finally:
        await mcp_store.close()

    for res in (cli_res, sdk_res, mcp_res):
        assert res["is_error"] is False
        assert res["status"] == "completed"
        assert res["tool_name"] == "nuclei"
        assert res["findings_count"] == 0
        assert res["action_id"]
        assert res["session_id"]


@pytest.mark.fast
@pytest.mark.asyncio
async def test_parity_scope_blocked_denial_cli_sdk_mcp(tmp_path, capsys):
    """Verify cloud metadata SSRF target is denied equivalently across CLI, SDK, and MCP."""
    target = "169.254.169.254"

    # 1. CLI
    cli_db = tmp_path / "cli_deny.db"
    code = main(
        [
            "--data-dir",
            str(tmp_path / "cli_deny"),
            "--db",
            str(cli_db),
            "-j",
            "-q",
            "run",
            "nmap",
            target,
        ]
    )
    assert code == EXIT_RUNTIME_ERROR
    cli_res = json.loads(capsys.readouterr().out)

    # 2. SDK
    sdk_db = tmp_path / "sdk_deny.db"
    async with Ether.open(
        db_path=str(sdk_db), data_dir=str(tmp_path / "sdk_deny"), policy=GatePolicy.SAFE
    ) as sdk:
        sdk_res = await sdk.run("nmap", target)
        assert await sdk.store.get_all_nodes(sdk.session_id or "") == []

    # 3. MCP
    mcp_store = GraphStore(str(tmp_path / "mcp_deny.db"))
    await mcp_store.initialize()
    try:
        _, mcp_sess = await mcp_store.get_or_create_default_session()
        server = create_mcp_server(
            mcp_store, default_session_id=mcp_sess, data_dir=str(tmp_path / "mcp_deny")
        )
        mcp_call = await server.call_tool("execute_tool", {"tool_name": "nmap", "target": target})
        mcp_res = json.loads(mcp_call.content[0].text)
        assert await mcp_store.get_all_nodes(mcp_sess) == []
    finally:
        await mcp_store.close()

    for res in (cli_res, sdk_res, mcp_res):
        assert res["is_error"] is True
        assert res["error_category"] == "SCOPE_BLOCKED"
        assert res["phase"] == "authorization"
        assert res["exit_code"] == 1
        assert res["next_step"]
        assert target not in res["message"]


@pytest.mark.fast
@pytest.mark.asyncio
async def test_parity_unknown_tool_cli_sdk_mcp(tmp_path, capsys):
    """Verify unregistered tool rejection matches across CLI, SDK, and MCP."""
    tool = "nonexistent_tool_xyz"
    target = "192.0.2.1"

    code = main(
        [
            "--data-dir",
            str(tmp_path / "cli_missing"),
            "--db",
            str(tmp_path / "cli_missing.db"),
            "-j",
            "-q",
            "run",
            tool,
            target,
        ]
    )
    assert code == EXIT_MISSING_DEP
    cli_res = json.loads(capsys.readouterr().out)

    async with Ether.open(
        db_path=str(tmp_path / "sdk_missing.db"),
        data_dir=str(tmp_path / "sdk_missing"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        sdk_res = await sdk.run(tool, target)

    mcp_store = GraphStore(str(tmp_path / "mcp_missing.db"))
    await mcp_store.initialize()
    try:
        _, mcp_sess = await mcp_store.get_or_create_default_session()
        server = create_mcp_server(
            mcp_store, default_session_id=mcp_sess, data_dir=str(tmp_path / "mcp_missing")
        )
        mcp_call = await server.call_tool("execute_tool", {"tool_name": tool, "target": target})
        mcp_res = json.loads(mcp_call.content[0].text)
    finally:
        await mcp_store.close()

    for res in (cli_res, sdk_res, mcp_res):
        assert res["is_error"] is True
        assert res["error_category"] == "BINARY_MISSING"
        assert res["error"] == "ToolNotFound"
        assert res["exit_code"] == EXIT_MISSING_DEP


@pytest.mark.fast
@pytest.mark.asyncio
async def test_parity_identity_and_remote_transport_authorization(tmp_path):
    """Verify interface identities cannot escalate privilege and unauthenticated remote MCP is blocked."""
    # Legitimate caller identity separation
    cli_id = CallerIdentity.local_cli()
    sdk_id = CallerIdentity.local_sdk()
    mcp_id = CallerIdentity.local_stdio()
    assert cli_id.interface == InterfaceType.CLI and cli_id.principal_type == PrincipalType.HUMAN
    assert (
        sdk_id.interface == InterfaceType.SDK and sdk_id.principal_type == PrincipalType.INTEGRATION
    )
    assert (
        mcp_id.interface == InterfaceType.MCP_STDIO and mcp_id.principal_type == PrincipalType.AGENT
    )
    assert mcp_id.trust_source == TrustSource.LOCAL_STDIO

    # Unauthenticated remote MCP transport must be rejected
    mcp_store = GraphStore(":memory:")
    await mcp_store.initialize()
    try:
        _, sess_id = await mcp_store.get_or_create_default_session()
        server = create_mcp_server(mcp_store, default_session_id=sess_id, data_dir=str(tmp_path))
        server._remote_transport_active = True
        res = await server.call_tool("execute_tool", {"tool_name": "nmap", "target": "192.0.2.1"})
        payload = json.loads(res.content[0].text)
        assert payload["is_error"] is True
        assert payload["error_category"] == "SCOPE_BLOCKED"
        assert payload["error"] in ("SCOPE_BLOCKED", "AuthorizationRejected")
        assert await mcp_store.get_all_nodes(sess_id) == []

        # Invalid action UUID cancellation parity
        abort_res = await server.call_tool("abort_action", {"action_id": "not-a-uuid"})
        abort_payload = json.loads(abort_res.content[0].text)
        assert abort_payload["code"] == "SCOPE_BLOCKED"
        local = create_mcp_server(mcp_store, default_session_id=sess_id, data_dir=str(tmp_path))
        invalid = await local.call_tool("abort_action", {"action_id": "not-a-uuid"})
        assert json.loads(invalid.content[0].text)["error"] == "InvalidActionId"
    finally:
        await mcp_store.close()

    # Unverified caller on SDK must be rejected
    async with Ether.open(
        db_path=str(tmp_path / "sdk_unverified.db"),
        data_dir=str(tmp_path / "sdk_unverified"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        forged = CallerIdentity.unverified("spoofed", interface=InterfaceType.SDK)
        sdk_err = await sdk.run("nmap", "192.0.2.1", caller=forged)
        assert sdk_err["is_error"] is True
        assert sdk_err["error_category"] == "SCOPE_BLOCKED"
        assert await sdk.store.get_all_nodes(sdk.session_id or "") == []
