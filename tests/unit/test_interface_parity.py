"""Shared hermetic parity tests (#164) across CLI, SDK, and MCP interfaces."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from types import SimpleNamespace

import pytest

from ether.cli.commands.run import handle_run
from ether.cli.context import EXIT_MISSING_DEP, EXIT_RUNTIME_ERROR, EXIT_SUCCESS, CliContext
from ether.cli.router import async_main
from ether.config import EtherSettings
from ether.gateway.gate import GatePolicy
from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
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
    code = await async_main(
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
    code = await async_main(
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

    code = await async_main(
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


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _install_stub_subfinder(tmp_path, monkeypatch, request, pid_file, ready_file):
    binary = tmp_path / "subfinder"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"with open({str(pid_file)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write(str(os.getpid()))\n"
        "sys.stdout.write('api.example.com\\n')\n"
        "sys.stdout.flush()\n"
        f"with open({str(ready_file)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write('ready')\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    clear_binary_cache()
    request.addfinalizer(clear_binary_cache)


async def _wait_for_file(path, wait_sec: float = 3.0) -> str:
    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        if path.exists():
            content = path.read_text(encoding="utf-8").strip()
            if content:
                return content
        await asyncio.sleep(0.02)
    raise TimeoutError(f"Timed out waiting for {path}")


@pytest.mark.asyncio
async def test_parity_execution_timeout_vs_wait_timeout_cli_sdk_mcp(
    tmp_path, monkeypatch, request, capsys
):
    """Verify execution timeout vs wait timeout distinction, partial diff, and zero orphans across CLI, SDK, MCP."""
    target = "example.com"

    # --- Part 1: Subprocess execution timeout (timeout_seconds=0.35) ---
    for iface in ("cli", "sdk", "mcp"):
        pid_file = tmp_path / f"exec_to_{iface}.pid"
        ready_file = tmp_path / f"exec_to_{iface}.ready"
        _install_stub_subfinder(tmp_path, monkeypatch, request, pid_file, ready_file)

        if iface == "cli":
            code = await async_main(
                [
                    "--data-dir",
                    str(tmp_path / "cli_exec_to"),
                    "--db",
                    str(tmp_path / "cli_exec_to.db"),
                    "-j",
                    "-q",
                    "run",
                    "subfinder",
                    target,
                    "--timeout",
                    "0.35",
                ]
            )
            assert code == EXIT_RUNTIME_ERROR
            res = json.loads(capsys.readouterr().out)
        elif iface == "sdk":
            async with Ether.open(
                db_path=str(tmp_path / "sdk_exec_to.db"),
                data_dir=str(tmp_path / "sdk_exec_to"),
                policy=GatePolicy.SAFE,
            ) as sdk:
                res = await sdk.run("subfinder", target, timeout_seconds=0.35)
        else:
            mcp_store = GraphStore(str(tmp_path / "mcp_exec_to.db"))
            await mcp_store.initialize()
            try:
                _, mcp_sess = await mcp_store.get_or_create_default_session()
                server = create_mcp_server(
                    mcp_store,
                    default_session_id=mcp_sess,
                    data_dir=str(tmp_path / "mcp_exec_to"),
                )
                call = await server.call_tool(
                    "execute_tool",
                    {"tool_name": "subfinder", "target": target, "timeout_seconds": 0.35},
                )
                res = json.loads(call.content[0].text)
            finally:
                await mcp_store.close()

        assert res["is_error"] is True
        assert res["error_category"] == "COMMAND_TIMEOUT"
        assert res["timeout_type"] == "execution_timeout"
        assert res["findings_count"] >= 1
        assert res["diff"]["total_delta_count"] >= 1
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert not _pid_alive(pid)

    # --- Part 2: Wait timeout (wait_timeout_seconds=0.45, timeout_seconds=10.0) + abort ---
    # CLI wait timeout (cleans up local session on exit -> no orphan)
    cli_pid = tmp_path / "wait_cli.pid"
    cli_ready = tmp_path / "wait_cli.ready"
    _install_stub_subfinder(tmp_path, monkeypatch, request, cli_pid, cli_ready)
    code = await async_main(
        [
            "--data-dir",
            str(tmp_path / "cli_wait"),
            "--db",
            str(tmp_path / "cli_wait.db"),
            "-j",
            "-q",
            "run",
            "subfinder",
            target,
            "--timeout",
            "10",
            "--wait-timeout",
            "0.45",
        ]
    )
    assert code == EXIT_SUCCESS
    cli_wait_res = json.loads(capsys.readouterr().out)
    assert cli_wait_res["is_error"] is False
    assert cli_wait_res["status"] == "running"
    assert cli_wait_res["timeout_type"] == "wait_timeout"
    assert cli_wait_res["findings_count"] >= 1
    assert cli_wait_res["diff"]["total_delta_count"] >= 1
    assert not _pid_alive(int(cli_pid.read_text(encoding="utf-8").strip()))

    # SDK wait timeout -> background alive -> explicit sdk.abort() -> partial diff + no orphan
    sdk_pid = tmp_path / "wait_sdk.pid"
    sdk_ready = tmp_path / "wait_sdk.ready"
    _install_stub_subfinder(tmp_path, monkeypatch, request, sdk_pid, sdk_ready)
    async with Ether.open(
        db_path=str(tmp_path / "sdk_wait.db"),
        data_dir=str(tmp_path / "sdk_wait"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        sdk_wait_res = await sdk.run(
            "subfinder", target, timeout_seconds=10.0, wait_timeout_seconds=0.45
        )
        assert sdk_wait_res["is_error"] is False
        assert sdk_wait_res["status"] == "running"
        assert sdk_wait_res["timeout_type"] == "wait_timeout"
        assert sdk_wait_res["findings_count"] >= 1
        assert sdk_wait_res["diff"]["total_delta_count"] >= 1
        pid = int(sdk_pid.read_text(encoding="utf-8").strip())
        assert _pid_alive(pid)

        abort_res = await sdk.abort(sdk_wait_res["action_id"])
        assert abort_res["aborted"] is True
        assert abort_res["findings_count"] >= 1
        assert abort_res["diff"]["total_delta_count"] >= 1
        assert not _pid_alive(pid)

    # MCP wait timeout -> background alive -> explicit abort_action -> partial diff + no orphan
    mcp_pid = tmp_path / "wait_mcp.pid"
    mcp_ready = tmp_path / "wait_mcp.ready"
    _install_stub_subfinder(tmp_path, monkeypatch, request, mcp_pid, mcp_ready)
    mcp_store = GraphStore(str(tmp_path / "mcp_wait.db"))
    await mcp_store.initialize()
    try:
        _, mcp_sess = await mcp_store.get_or_create_default_session()
        server = create_mcp_server(
            mcp_store,
            default_session_id=mcp_sess,
            data_dir=str(tmp_path / "mcp_wait"),
        )
        wait_call = await server.call_tool(
            "execute_tool",
            {
                "tool_name": "subfinder",
                "target": target,
                "timeout_seconds": 10.0,
                "wait_timeout_seconds": 0.45,
            },
        )
        mcp_wait_res = json.loads(wait_call.content[0].text)
        assert mcp_wait_res["is_error"] is False
        assert mcp_wait_res["status"] == "running"
        assert mcp_wait_res["timeout_type"] == "wait_timeout"
        assert mcp_wait_res["findings_count"] >= 1
        assert mcp_wait_res["diff"]["total_delta_count"] >= 1
        pid = int(mcp_pid.read_text(encoding="utf-8").strip())
        assert _pid_alive(pid)

        abort_call = await server.call_tool(
            "abort_action", {"action_id": mcp_wait_res["action_id"]}
        )
        abort_payload = json.loads(abort_call.content[0].text)
        assert abort_payload["aborted"] is True
        assert abort_payload["findings_count"] >= 1
        assert abort_payload["diff"]["total_delta_count"] >= 1
        assert not _pid_alive(pid)
    finally:
        await mcp_store.close()


@pytest.mark.asyncio
async def test_parity_direct_cancellation_cli_sdk_mcp(tmp_path, monkeypatch, request):
    """Verify direct asyncio task cancellation across CLI, SDK, and MCP leaves no orphans and persists partial diff."""
    target = "example.com"

    # 1. CLI handle_run direct cancellation
    cli_pid = tmp_path / "cancel_cli.pid"
    cli_ready = tmp_path / "cancel_cli.ready"
    _install_stub_subfinder(tmp_path, monkeypatch, request, cli_pid, cli_ready)
    cli_db = tmp_path / "cancel_cli.db"
    cfg = EtherSettings.load(data_dir=str(tmp_path / "cancel_cli_data"))
    ctx = CliContext(
        settings=cfg,
        data_dir=str(tmp_path / "cancel_cli_data"),
        db_path=str(cli_db),
        tools_dir=None,
        policy=GatePolicy.SAFE,
        is_json=True,
        is_quiet=True,
        verbose=False,
        caller=CallerIdentity.local_cli("test"),
    )
    args = SimpleNamespace(
        tool="subfinder",
        target=target,
        flags=None,
        profile=None,
        timeout=10.0,
        wait_timeout=None,
        session_id=None,
    )
    cli_task = asyncio.create_task(handle_run(args, ctx))
    await _wait_for_file(cli_ready)
    await asyncio.sleep(0.35)
    cli_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cli_task
    assert not _pid_alive(int(cli_pid.read_text(encoding="utf-8").strip()))

    check_store = GraphStore(str(cli_db))
    await check_store.initialize()
    try:
        _, cli_sess = await check_store.get_or_create_default_session()
        actions = await check_store.timeline.query_recent_actions(cli_sess, limit=1)
        assert actions
        cli_diff = await GraphTelemetryCompiler(check_store, cli_sess).compute_graph_diff(
            action_id=actions[0]["action_id"]
        )
        assert cli_diff["total_delta_count"] >= 1
    finally:
        await check_store.close()

    # 2. SDK sdk.run direct cancellation
    sdk_pid = tmp_path / "cancel_sdk.pid"
    sdk_ready = tmp_path / "cancel_sdk.ready"
    _install_stub_subfinder(tmp_path, monkeypatch, request, sdk_pid, sdk_ready)
    async with Ether.open(
        db_path=str(tmp_path / "cancel_sdk.db"),
        data_dir=str(tmp_path / "cancel_sdk_data"),
        policy=GatePolicy.SAFE,
    ) as sdk:
        sdk_task = asyncio.create_task(sdk.run("subfinder", target, timeout_seconds=10.0))
        await _wait_for_file(sdk_ready)
        await asyncio.sleep(0.35)
        sdk_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await sdk_task
        assert not _pid_alive(int(sdk_pid.read_text(encoding="utf-8").strip()))
        sdk_actions = await sdk.store.timeline.query_recent_actions(sdk.session_id or "", limit=1)
        assert sdk_actions
        sdk_diff = await sdk.diff(action_id=sdk_actions[0]["action_id"])
        assert sdk_diff["total_delta_count"] >= 1

    # 3. MCP execute_tool direct cancellation
    mcp_pid = tmp_path / "cancel_mcp.pid"
    mcp_ready = tmp_path / "cancel_mcp.ready"
    _install_stub_subfinder(tmp_path, monkeypatch, request, mcp_pid, mcp_ready)
    mcp_store = GraphStore(str(tmp_path / "cancel_mcp.db"))
    await mcp_store.initialize()
    try:
        _, mcp_sess = await mcp_store.get_or_create_default_session()
        server = create_mcp_server(
            mcp_store,
            default_session_id=mcp_sess,
            data_dir=str(tmp_path / "cancel_mcp_data"),
        )
        mcp_task = asyncio.create_task(
            server.call_tool(
                "execute_tool",
                {"tool_name": "subfinder", "target": target, "timeout_seconds": 10.0},
            )
        )
        await _wait_for_file(mcp_ready)
        await asyncio.sleep(0.35)
        mcp_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await mcp_task
        assert not _pid_alive(int(mcp_pid.read_text(encoding="utf-8").strip()))
        mcp_actions = await mcp_store.timeline.query_recent_actions(mcp_sess, limit=1)
        assert mcp_actions
        mcp_diff = await GraphTelemetryCompiler(mcp_store, mcp_sess).compute_graph_diff(
            action_id=mcp_actions[0]["action_id"]
        )
        assert mcp_diff["total_delta_count"] >= 1
    finally:
        await mcp_store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_cli_kill_emits_partial_diff(tmp_path, capsys):
    """Verify 'ether kill <action_id>' marks the action closed and emits its partial graph diff."""
    from uuid import UUID, uuid4

    from ether.schemas.network import NetworkHost
    from ether.schemas.power import ActionRequest, ActionSource

    db_path = str(tmp_path / "cli_kill.db")
    data_dir = str(tmp_path / "cli_kill_data")
    action_uuid = uuid4()
    action_id = str(action_uuid)
    store = GraphStore(db_path)
    await store.initialize()
    try:
        _, sess_id = await store.get_or_create_default_session()
        req = ActionRequest(
            caller=CallerIdentity.local_cli("test"),
            action_id=action_uuid,
            session_id=UUID(sess_id),
            tool_name="subfinder",
            triggered_by=ActionSource.USER,
        )
        await store.append_event(
            sess_id,
            req,
            {"status": "running"},
            "Started subfinder",
        )
        await store.upsert_findings_batch(
            sess_id,
            [NetworkHost.create(ip="192.0.2.10")],
            action_id=action_id,
        )
    finally:
        await store.close()

    code = await async_main(["--data-dir", data_dir, "--db", db_path, "-j", "kill", action_id])
    assert code == EXIT_SUCCESS
    payload = json.loads(capsys.readouterr().out)
    assert payload["aborted"] is True
    assert payload["action_id"] == action_id
    assert payload["findings_count"] == 1
    assert payload["diff"]["total_delta_count"] == 1
