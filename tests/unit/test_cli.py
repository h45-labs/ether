"""Unit tests for Ether headless CLI router and subcommands."""

import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import aiosqlite
import pytest

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS
from ether.cli.router import async_main, main
from ether.graph.store import GraphStore
from ether.schemas.credential import CredentialFound
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.power import ActionRequest
from ether.schemas.web import WebEndpoint, WebVulnerability


@pytest.mark.asyncio
@pytest.mark.fast
@pytest.mark.parametrize("command", [("graph", "tree"), ("report",)])
async def test_cli_graph_views_use_one_committed_view(tmp_path, monkeypatch, capsys, command):
    db_path = str(tmp_path / "graph.db")
    store = GraphStore(db_path)
    await store.initialize()
    try:
        _, session_id = await store.get_or_create_default_session()
        host_id = await store.upsert_finding(session_id, NetworkHost.create(ip="192.0.2.1"))
    finally:
        await store.close()

    committed = False
    fetchall = aiosqlite.Cursor.fetchall

    async def commit_service_after_node_read(cursor):
        nonlocal committed
        rows = await fetchall(cursor)
        if not committed and rows and "schema_type" in rows[0].keys():
            committed = True
            writer = GraphStore(db_path)
            await writer.initialize()
            try:
                await writer.upsert_finding(
                    session_id, NetworkService.create(host_ip="192.0.2.1", port=443)
                )
            finally:
                await writer.close()
        return rows

    argv = [*command, session_id, "--data-dir", str(tmp_path), "--db", db_path, "--json"]
    with monkeypatch.context() as patch:
        patch.setattr(aiosqlite.Cursor, "fetchall", commit_service_after_node_read)
        assert await async_main(argv) == EXIT_SUCCESS
    during = json.loads(capsys.readouterr().out)
    assert committed
    assert [node["id"] for node in during["nodes"]] == [host_id]
    assert during["total_nodes"] == 1
    assert during["edges"] == []
    assert during["total_edges"] == 0

    assert await async_main(argv) == EXIT_SUCCESS
    after = json.loads(capsys.readouterr().out)
    assert after["total_nodes"] == 2
    assert after["total_edges"] == 1
    assert after["edges"][0]["source_id"] == host_id


@pytest.mark.asyncio
@pytest.mark.fast
async def test_cli_graph_views_preserve_filters_masking_and_formats(tmp_path, capsys):
    db_path = str(tmp_path / "graph.db")
    secret = "example-password"
    store = GraphStore(db_path)
    await store.initialize()
    try:
        workspace_id, _ = await store.get_or_create_default_session()
        session_id = await store.create_session(workspace_id, "Selected graph")
        await store.upsert_finding(session_id, NetworkHost.create(ip="192.0.2.1"))
        service = NetworkService.create(host_ip="192.0.2.1", port=443)
        service.ttl_seconds = 60
        stale_id = await store.upsert_finding(session_id, service)
        credential_id = await store.upsert_finding(
            session_id,
            CredentialFound.create(context="example", username="alice", password=secret),
        )
        await store.reconcile_state_decay(session_id, now=datetime.now(UTC) + timedelta(minutes=5))
    finally:
        await store.close()

    selection = [session_id, "--data-dir", str(tmp_path), "--db", db_path]
    for command in (["graph", "tree"], ["report"]):
        argv = [*command, *selection]
        assert await async_main([*argv, "--json"]) == EXIT_SUCCESS
        masked = capsys.readouterr().out
        assert secret not in masked
        payload = json.loads(masked)
        assert payload["session_id"] == session_id
        assert payload["total_nodes"] == 2
        assert payload["total_edges"] == 1
        assert payload["edges"][0]["target_id"] == stale_id
        assert stale_id not in {node["id"] for node in payload["nodes"]}
        credential = next(node for node in payload["nodes"] if node["id"] == credential_id)
        assert credential["data"]["password"] == "********"

        assert await async_main([*argv, "--json", "--unmask"]) == EXIT_SUCCESS
        unmasked = json.loads(capsys.readouterr().out)
        credential = next(node for node in unmasked["nodes"] if node["id"] == credential_id)
        assert credential["data"]["password"] == secret

    assert (
        await async_main(["graph", "tree", *selection, "--include-stale", "--json"]) == EXIT_SUCCESS
    )
    tree = json.loads(capsys.readouterr().out)
    assert tree["total_nodes"] == 3
    assert tree["total_edges"] == 1
    assert stale_id in {node["id"] for node in tree["nodes"]}

    assert await async_main(["graph", "tree", *selection, "--include-stale"]) == EXIT_SUCCESS
    tree_text = capsys.readouterr().out
    assert f"Session {session_id} (3 nodes, 1 edges)" in tree_text
    assert "└── [related] network.service" in tree_text

    assert await async_main(["report", *selection, "--format", "json"]) == EXIT_SUCCESS
    report = json.loads(capsys.readouterr().out)
    assert report["session_name"] == "Selected graph"
    assert report["status"] == "active"

    assert await async_main(["report", *selection]) == EXIT_SUCCESS
    report_md = capsys.readouterr().out
    assert report_md.startswith("# Ether Engagement Report — Selected graph\n")
    assert "- **Status:** `active`" in report_md
    assert "## credential.found (1)" in report_md
    assert "network.service" not in report_md


@pytest.mark.asyncio
@pytest.mark.fast
async def test_cli_ps_lists_recent_actions_before_applying_limit(tmp_path, capsys):
    db_path = str(tmp_path / "graph.db")
    store = GraphStore(db_path)
    await store.initialize()
    try:
        _, session_id = await store.get_or_create_default_session()
        old_action = ActionRequest(session_id=UUID(session_id), tool_name="old-tool")
        new_action = ActionRequest(session_id=UUID(session_id), tool_name="diagnostic-tool")
        await store.append_event(session_id, old_action, {"status": "running"}, "Old action")
        await store.append_event(
            session_id, new_action, {"error": "fixture error", "output": "raw output"}, "New action"
        )
        await store.upsert_finding(
            session_id, NetworkHost.create(ip="192.0.2.1"), action_id=str(new_action.action_id)
        )
    finally:
        await store.close()

    argv = ["ps", "-s", session_id, "--data-dir", str(tmp_path), "--db", db_path, "--limit", "1"]
    assert await async_main(argv) == EXIT_SUCCESS
    table = capsys.readouterr().out
    assert str(new_action.action_id) in table
    assert "diagnostic-tool" in table and "failed" in table
    assert "old-tool" not in table

    assert await async_main([*argv, "--json"]) == EXIT_SUCCESS
    result = json.loads(capsys.readouterr().out)
    assert result["session_id"] == session_id
    assert result["total"] == 1
    [action] = result["actions"]
    assert action["action_id"] == str(new_action.action_id)
    assert action["tool_name"] == "diagnostic-tool"
    assert action["status"] == "failed"
    assert "raw output" not in json.dumps(action)


@pytest.mark.asyncio
@pytest.mark.fast
async def test_cli_markdown_report_includes_finding_details_and_edges(tmp_path, capsys):
    db_path = str(tmp_path / "graph.db")
    store = GraphStore(db_path)
    await store.initialize()
    try:
        _, session_id = await store.get_or_create_default_session()
        url = "https://example.test/"
        endpoint_id = await store.upsert_finding(
            session_id, WebEndpoint.create(url, status_code=200, banner="Example server <local>")
        )
        finding_id = await store.upsert_finding(
            session_id,
            WebVulnerability.create(url, "sample", title="Fixture finding", severity="low"),
        )
    finally:
        await store.close()

    assert (
        await async_main(
            [
                "report",
                "-s",
                session_id,
                "--data-dir",
                str(tmp_path),
                "--db",
                db_path,
                "--format",
                "md",
            ]
        )
        == EXIT_SUCCESS
    )
    report = capsys.readouterr().out
    assert "**Title:** Fixture finding" in report
    assert "**Severity:** low" in report
    assert "**Banner:** Example server &lt;local&gt;" in report
    assert "**Status code:** 200" in report
    assert f"`{endpoint_id[:12]}` → `{finding_id[:12]}` (has\\_web\\_vuln)" in report


def test_cli_help(capsys):
    """Verify that --help exits with 0 and prints usage."""
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "Ether: Headless reactive process supervisor" in captured.out
    assert "doctor" in captured.out
    assert "tool" in captured.out
    assert "run" in captured.out


def test_cli_version(capsys):
    """Verify that --version exits with 0 and prints version."""
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "Ether v" in captured.out


@pytest.mark.fast
@pytest.mark.parametrize(
    ("pyproject", "expected"),
    [(b'[project]\nname = "ether-core"\nversion = "9.8.7"\n', "9.8.7"), (b"\xff", "0+unknown")],
    ids=["checkout-version", "unreadable-version"],
)
def test_cli_version_from_source_without_installed_metadata(tmp_path, pyproject, expected):
    repo = Path(__file__).resolve().parents[2]
    shutil.copytree(repo / "src" / "ether", tmp_path / "src" / "ether")
    (tmp_path / "pyproject.toml").write_bytes(pyproject)
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            """
import importlib.metadata
import sys
from unittest.mock import patch

lookup = importlib.metadata.version

def version(name):
    if name == 'ether-core':
        raise importlib.metadata.PackageNotFoundError(name)
    return lookup(name)

sys.path.insert(0, 'src')
with patch('importlib.metadata.version', version):
    from ether.cli.router import async_main, main
    main(['--version'])
""",
        ],
        cwd=tmp_path,
        env={"HOME": str(tmp_path), "ETHER_DATA_DIR": str(tmp_path / ".ether")},
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.stdout == f"Ether v{expected}\n"


def test_cli_doctor(tmp_path, capsys):
    """Verify 'ether doctor' runs and outputs terminal report."""
    db_file = str(tmp_path / "doctor_cli.db")
    exit_code = main(["doctor", "--db", db_file])
    assert exit_code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "Ether System & Environmental Diagnostic Report" in captured.out
    assert "Python Runtime:" in captured.out


def test_cli_doctor_json(tmp_path, capsys):
    """Verify 'ether doctor --json' produces machine-readable JSON."""
    db_file = str(tmp_path / "doctor_cli_json.db")
    exit_code = main(["doctor", "--db", db_file, "--json"])
    assert exit_code == EXIT_SUCCESS
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["healthy"] is True
    assert "system_info" in data
    assert "checks" in data


def test_cli_tool_list_and_info(capsys):
    """Verify 'ether tool list' and 'ether tool info'."""
    # Table list
    code = main(["tool", "list"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "TOOL" in captured.out
    assert "nmap" in captured.out

    # JSON list
    code = main(["tool", "list", "--json"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    tools_payload = json.loads(captured.out)
    assert tools_payload["is_error"] is False
    assert tools_payload["status"] == "ok"
    assert tools_payload["exit_code"] == EXIT_SUCCESS
    tools = tools_payload["tools"]
    assert isinstance(tools, list)
    assert any(t["name"] == "nmap" and t.get("tier") == "subprocess" for t in tools)

    # Info
    code = main(["tool", "info", "nmap", "--json"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    info = json.loads(captured.out)
    assert info["is_error"] is False
    assert info["status"] == "ok"
    assert info["name"] == "nmap"
    assert info["binary"] == "nmap"
    assert info["tier"] == "subprocess"


@pytest.mark.asyncio
async def test_cli_session_and_graph_commands(tmp_path, capsys):
    """Verify session create, list, graph list-nodes, and export commands."""
    db_file = str(tmp_path / "session_cli.db")

    # 1. Create Session
    code = await async_main(["session", "create", "CliInvestigation", "--db", db_file, "--json"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    sess_data = json.loads(captured.out)
    sess_id = sess_data["session_id"]
    assert sess_id is not None

    # 2. List Sessions
    code = await async_main(["session", "list", "--db", db_file, "--json"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    sessions_payload = json.loads(captured.out)
    assert sessions_payload["is_error"] is False
    sessions = sessions_payload["sessions"]
    assert any(s["id"] == sess_id for s in sessions)

    # 3. Insert a finding node directly to verify graph query & export
    store = GraphStore(db_file)
    await store.initialize()
    host = NetworkHost.create(ip="10.10.10.10", hostname="cli-target.lab")
    await store.upsert_finding(sess_id, host)
    await store.close()

    # 4. List Nodes
    code = await async_main(["graph", "list-nodes", sess_id, "--db", db_file, "--json"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    nodes_payload = json.loads(captured.out)
    assert nodes_payload["is_error"] is False
    nodes = nodes_payload["nodes"]
    assert len(nodes) >= 1
    assert any(n["pik"].get("ip") == "10.10.10.10" for n in nodes)

    # 5. Export Graph
    export_json = str(tmp_path / "export.json")
    code = await async_main(["graph", "export", sess_id, "-o", export_json, "--db", db_file])
    assert code == EXIT_SUCCESS
    capsys.readouterr()  # clear buffer
    with open(export_json, "r") as f:
        exported = json.load(f)
    assert exported["session_id"] == sess_id
    assert len(exported["nodes"]) >= 1

    # 6. Telemetry Snapshot
    code = await async_main(["telemetry", "snapshot", sess_id, "--db", db_file])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    snap = json.loads(captured.out)
    assert snap["session_id"] == sess_id
    assert snap["graph_summary"]["total_nodes"] >= 1

    # 7. Session Verify Audit
    code = await async_main(["session", "verify-audit", sess_id, "--db", db_file, "--json"])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    audit_data = json.loads(captured.out)
    assert audit_data["session_id"] == sess_id
    assert audit_data["valid"] is True


def test_cli_run_blocks_cloud_metadata(tmp_path, capsys):
    """Verify 'ether run' preflight gate blocks cloud metadata under safe policy."""
    db_file = str(tmp_path / "metadata_block.db")
    # 169.254.169.254 is AWS/cloud link-local metadata IP
    code = main(["run", "nmap", "169.254.169.254", "--db", db_file])
    assert code == EXIT_RUNTIME_ERROR
    captured = capsys.readouterr()
    assert (
        "Preflight validation failed" in captured.err
        or "SSRF_CLOUD_METADATA_PROHIBITED" in captured.err
    )


@pytest.mark.asyncio
async def test_cli_graph_encrypted_export_and_import(tmp_path, capsys):
    """Verify 'ether graph export --encrypt' and 'ether graph import' roundtrip."""
    db_source = str(tmp_path / "source.db")
    db_target = str(tmp_path / "target.db")
    enc_archive = str(tmp_path / "session_export.enc")
    passphrase = "Ultra-Secure-Argon2-Passphrase!"

    # 1. Populate source DB
    store = GraphStore(db_source)
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()
    h = NetworkHost.create(ip="172.16.0.5", hostname="encrypted-host.corp")
    await store.upsert_finding(sess_id, h)
    await store.close()

    # 2. Encrypted Export
    code = await async_main(
        [
            "graph",
            "export",
            sess_id,
            "-o",
            enc_archive,
            "--encrypt",
            "--passphrase",
            passphrase,
            "--db",
            db_source,
        ]
    )
    assert code == EXIT_SUCCESS
    capsys.readouterr()

    # Verify encrypted archive starts with magic header
    with open(enc_archive, "rb") as f:
        data = f.read()
    assert data.startswith(b"ETHER_SECURE_ARC")

    # 3. Import into new target DB
    code = await async_main(
        [
            "graph",
            "import",
            enc_archive,
            "--passphrase",
            passphrase,
            "--db",
            db_target,
            "--json",
        ]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    import_result = json.loads(captured.out)
    assert import_result["imported_nodes"] >= 1

    # 4. Verify target DB has the decrypted node
    target_store = GraphStore(db_target)
    await target_store.initialize()
    nodes = await target_store.get_all_nodes(import_result["session_id"])
    assert len(nodes) >= 1
    piks = [json.loads(n["pik_json"]).get("ip") for n in nodes if "pik_json" in n]
    assert "172.16.0.5" in piks
    await target_store.close()


def test_cli_mcp_parser_and_help(capsys):
    """Verify 'ether mcp --help' surfaces MCP CLI options."""
    with pytest.raises(SystemExit) as exc:
        main(["mcp", "--help"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "--transport" in captured.out
    assert "--session-id" in captured.out
    assert "--port" in captured.out


@pytest.mark.asyncio
async def test_cli_graph_list_nodes_include_stale_and_prune(tmp_path, capsys):
    """Verify 'ether graph list-nodes --include-stale' and 'ether graph prune'."""
    db_file = str(tmp_path / "graph_stale_cli.db")
    store = GraphStore(db_file)
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    h1 = NetworkHost.create(ip="10.0.0.1")
    h2 = NetworkHost.create(ip="10.0.0.2")
    h1_id = await store.upsert_finding(sess_id, h1)
    await store.upsert_finding(sess_id, h2)

    # Decay h1 to stale with an old last_seen_at
    async with store._get_conn() as db:
        await db.execute(
            "UPDATE nodes SET status = 'stale', last_seen_at = '2020-01-01 00:00:00' WHERE id = ?",
            (h1_id,),
        )
        await db.commit()
    await store.close()

    # 1. Default list-nodes without --include-stale (JSON)
    code = await async_main(["graph", "list-nodes", sess_id, "--json", "--db", db_file])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    nodes = json.loads(captured.out)["nodes"]
    assert len(nodes) == 1
    assert nodes[0]["pik"]["ip"] == "10.0.0.2"

    # 2. list-nodes with --include-stale (JSON)
    code = await async_main(
        ["graph", "list-nodes", sess_id, "--include-stale", "--json", "--db", db_file]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    nodes_all = json.loads(captured.out)["nodes"]
    assert len(nodes_all) == 2

    # 3. Prune stale nodes
    code = await async_main(
        ["graph", "prune", sess_id, "--max-age", "3600", "--json", "--db", db_file]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    prune_res = json.loads(captured.out)
    assert prune_res["pruned_nodes"] == 1

    # 4. list-nodes with --include-stale now only has 1 node left
    code = await async_main(
        ["graph", "list-nodes", sess_id, "--include-stale", "--json", "--db", db_file]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    nodes_remaining = json.loads(captured.out)["nodes"]
    assert len(nodes_remaining) == 1
    assert nodes_remaining[0]["pik"]["ip"] == "10.0.0.2"


@pytest.mark.asyncio
async def test_cli_graph_search(tmp_path, capsys):
    """Verify 'ether graph search' tabular and JSON output."""
    db_file = str(tmp_path / "search_cli.db")
    store = GraphStore(db_file)
    await store.initialize()
    ws_id, sess_id = await store.get_or_create_default_session()

    h = NetworkHost.create(ip="10.10.10.5", hostname="db-primary.internal", os="Debian Linux")
    await store.upsert_finding(sess_id, h)
    await store.close()

    # 1. Search Table output
    code = await async_main(
        ["graph", "search", sess_id, "Debian Linux database host", "--db", db_file]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "SCORE" in captured.out
    assert "NODE ID" in captured.out
    assert "10.10.10.5" in captured.out

    # 2. Search JSON output
    code = await async_main(
        ["graph", "search", sess_id, "Debian Linux database host", "--json", "--db", db_file]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    results = json.loads(captured.out)["results"]
    assert len(results) >= 1
    assert results[0]["schema_type"] == "network.host"
    assert "similarity" in results[0]
    assert results[0]["similarity"] > 0.0

    # 3. Search with no matches / min_score 0.99
    code = await async_main(
        ["graph", "search", sess_id, "unrelated query", "-m", "0.99", "--db", db_file]
    )
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "No semantic matches found" in captured.out


@pytest.mark.asyncio
async def test_cli_run_preflight_error_rendering(tmp_path, capsys):
    """Verify preflight failures include a safe remedy and omit the destination."""
    from types import SimpleNamespace

    from ether.cli.commands.run import handle_run
    from ether.cli.context import CliContext, GatePolicy

    ctx = CliContext(
        data_dir=str(tmp_path),
        db_path=str(tmp_path / "preflight.db"),
        tools_dir=None,
        is_json=False,
        verbose=False,
        policy=GatePolicy.SAFE,
    )
    args = SimpleNamespace(tool="nmap", target="169.254.169.254", flags=[], session_id=None)
    code = await handle_run(args, ctx)
    assert code == EXIT_RUNTIME_ERROR
    captured = capsys.readouterr()
    assert "Preflight validation failed" in captured.err
    assert "169.254.169.254" not in captured.err
    assert "rejected by policy" in captured.err
    assert "Remedy:" in captured.err


def test_cli_logs_crashes(tmp_path, capsys):
    """Verify 'ether logs --crashes' renders crash['block'] without KeyError."""
    from types import SimpleNamespace

    from ether import paths
    from ether.cli.commands.logs import handle_logs
    from ether.cli.context import CliContext, GatePolicy

    log_path = paths.get_system_log_path(str(tmp_path))
    import os

    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("2026-11-25 10:00:00 [CRITICAL] FATAL UNHANDLED EXCEPTION\n")
        f.write("Traceback (most recent call last):\n")
        f.write("ValueError: simulated boom\n")

    ctx = CliContext(
        data_dir=str(tmp_path),
        db_path=str(tmp_path / "logs.db"),
        tools_dir=None,
        is_json=False,
        verbose=False,
        policy=GatePolicy.SAFE,
    )
    args = SimpleNamespace(crashes=True, limit=50)
    code = handle_logs(args, ctx)
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "Recent Crash [2026-11-25 10:00:00]:" in captured.out
    assert "ValueError: simulated boom" in captured.out


def test_cli_tool_list_coroutine_uninstalled(tmp_path, capsys, monkeypatch):
    """Verify 'ether tool list' reports 'no' when a coroutine adapter fails validate_install()."""
    from types import SimpleNamespace

    from ether.cli.commands.tool import handle_tool_list
    from ether.cli.context import CliContext, GatePolicy

    fake_meta = SimpleNamespace(
        execution_tier="coroutine",
        binary="native",
        category="dns",
        description="Fake coroutine tool",
    )
    fake_manifest = SimpleNamespace(meta=fake_meta)
    fake_adapter = SimpleNamespace(validate_install=lambda: False)

    class FakeRegistry:
        def list_tools(self):
            return ["fake_coro"]

        def get_tool(self, name):
            return {"manifest": fake_manifest, "adapter": fake_adapter}

    ctx = CliContext(
        data_dir=str(tmp_path),
        db_path=str(tmp_path / "tool.db"),
        tools_dir=None,
        is_json=False,
        verbose=False,
        policy=GatePolicy.SAFE,
    )
    monkeypatch.setattr(CliContext, "get_registry", lambda self: FakeRegistry())
    code = handle_tool_list(SimpleNamespace(), ctx)
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "fake_coro" in captured.out
    assert "no" in captured.out
    assert "yes" not in captured.out


@pytest.mark.asyncio
async def test_cli_session_close_json_and_data_dir(tmp_path, capsys):
    """Verify handle_session_close passes context.data_dir and outputs int compressed_logs."""
    from types import SimpleNamespace

    from ether.cli.commands.session import handle_session_close
    from ether.cli.context import CliContext, GatePolicy
    from ether.common.forensic_log import ForensicLogManager

    db_file = str(tmp_path / "sess_close.db")
    store = GraphStore(db_file)
    await store.initialize()
    _, sess_id = await store.get_or_create_default_session()
    await store.close()

    # Create a raw .log spool inside tmp_path (custom data_dir)
    sess_dir = ForensicLogManager.get_session_dir(sess_id, str(tmp_path))
    log_file = sess_dir / "act12345.log"
    log_file.write_text("sample log output\n", encoding="utf-8")

    ctx = CliContext(
        data_dir=str(tmp_path),
        db_path=db_file,
        tools_dir=None,
        is_json=True,
        verbose=False,
        policy=GatePolicy.SAFE,
    )
    code = await handle_session_close(SimpleNamespace(session_id=sess_id), ctx)
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["status"] == "CLOSED"
    assert isinstance(payload["compressed_logs"], int)
    assert payload["compressed_logs"] == 1
    assert (sess_dir / "act12345.log.gz").is_file()


@pytest.mark.asyncio
async def test_cli_graph_list_nodes_credential_masking(tmp_path, capsys):
    """Verify 'ether graph list-nodes' masks credential.found secrets unless --unmask is passed."""
    db_file = str(tmp_path / "cred_mask.db")
    store = GraphStore(db_file)
    await store.initialize()
    _, sess_id = await store.get_or_create_default_session()
    cred = CredentialFound.create(
        context="ssh://10.0.0.5",
        username="admin",
        password="SuperSecretPassword123!",
        host_ip="10.0.0.5",
    )
    await store.upsert_finding(sess_id, cred)
    await store.close()

    # 1. Default (masked)
    code = await async_main(["graph", "list-nodes", sess_id, "--json", "--db", db_file])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    assert "SuperSecretPassword123!" not in captured.out
    nodes = json.loads(captured.out)["nodes"]
    cred_node = next(n for n in nodes if n["schema_type"] == "credential.found")
    assert cred_node["data"]["password"] == "********"

    # 2. With --unmask
    code = await async_main(["graph", "list-nodes", sess_id, "--unmask", "--json", "--db", db_file])
    assert code == EXIT_SUCCESS
    captured = capsys.readouterr()
    nodes_unmasked = json.loads(captured.out)["nodes"]
    cred_node_unmasked = next(n for n in nodes_unmasked if n["schema_type"] == "credential.found")
    assert cred_node_unmasked["data"]["password"] == "SuperSecretPassword123!"
