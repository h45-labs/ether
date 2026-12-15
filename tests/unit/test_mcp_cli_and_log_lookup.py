"""Targeted regression tests for MCP CLI settings, data_dir forwarding, and safe log lookup."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from ether.cli.commands.mcp import handle_mcp
from ether.cli.context import EXIT_SUCCESS, CliContext
from ether.cli.router import build_parser
from ether.graph.store import GraphStore
from ether.mcp.server import create_mcp_server


@pytest.mark.fast
@pytest.mark.asyncio
async def test_handle_mcp_forwards_context_data_dir(tmp_path: Path, monkeypatch):
    """Verify handle_mcp passes context.data_dir to create_mcp_server (#83)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    data_dir = tmp_path / "custom_data"
    (data_dir / "logs").mkdir(parents=True)
    db_path = tmp_path / "db.sqlite"

    parser = build_parser()
    args = parser.parse_args(["mcp", "--data-dir", str(data_dir), "--db", str(db_path)])
    ctx = CliContext.from_args(args)

    captured = {}

    class FakeServer:
        async def run_stdio_async(self):
            captured["started"] = "stdio"

    def fake_create(**kwargs):
        captured.update(kwargs)
        return FakeServer()

    with patch("ether.cli.commands.mcp.create_mcp_server", side_effect=fake_create):
        rc = await handle_mcp(args, ctx)

    assert rc == EXIT_SUCCESS
    assert captured["data_dir"] == str(data_dir)
    assert captured["started"] == "stdio"


@pytest.mark.fast
@pytest.mark.asyncio
async def test_handle_mcp_forwards_env_data_dir(tmp_path: Path, monkeypatch):
    """Verify ETHER_DATA_DIR is forwarded via context.data_dir to create_mcp_server (#83)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    env_data_dir = tmp_path / "env_data"
    (env_data_dir / "logs").mkdir(parents=True)
    monkeypatch.setenv("ETHER_DATA_DIR", str(env_data_dir))
    db_path = tmp_path / "db.sqlite"

    parser = build_parser()
    args = parser.parse_args(["mcp", "--db", str(db_path)])
    ctx = CliContext.from_args(args)

    captured = {}

    class FakeServer:
        async def run_stdio_async(self):
            pass

    def fake_create(**kwargs):
        captured.update(kwargs)
        return FakeServer()

    with patch("ether.cli.commands.mcp.create_mcp_server", side_effect=fake_create):
        rc = await handle_mcp(args, ctx)

    assert rc == EXIT_SUCCESS
    assert captured["data_dir"] == str(env_data_dir)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_mcp_parser_omitted_flags_apply_settings_toml(tmp_path: Path, monkeypatch):
    """Verify omitted --transport/--host/--port fall back to EtherSettings.mcp (#102)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        '[mcp]\ntransport = "sse"\nhost = "0.0.0.0"\nport = 9999\nauth_token = "tok-123"\n',
        encoding="utf-8",
    )
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db_path = tmp_path / "db.sqlite"

    parser = build_parser()
    args = parser.parse_args(
        ["mcp", "--config", str(cfg), "--data-dir", str(data_dir), "--db", str(db_path)]
    )
    assert args.transport is None
    assert args.host is None
    assert args.port is None

    ctx = CliContext.from_args(args)
    called = {}

    class FakeServer:
        async def run_stdio_async(self):
            called["mode"] = ("stdio",)

        async def run_sse_async(self, host, port):
            called["mode"] = ("sse", host, port)

    with patch("ether.cli.commands.mcp.create_mcp_server", return_value=FakeServer()):
        rc = await handle_mcp(args, ctx)

    assert rc == EXIT_SUCCESS
    assert called["mode"] == ("sse", "0.0.0.0", 9999)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_mcp_parser_explicit_flags_override_settings_toml(tmp_path: Path, monkeypatch):
    """Verify explicit CLI flags override [mcp] values in config.toml (#102)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        '[mcp]\ntransport = "sse"\nhost = "0.0.0.0"\nport = 9999\nauth_token = "tok-123"\n',
        encoding="utf-8",
    )
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db_path = tmp_path / "db.sqlite"

    parser = build_parser()
    args = parser.parse_args(
        [
            "mcp",
            "--config",
            str(cfg),
            "--data-dir",
            str(data_dir),
            "--db",
            str(db_path),
            "--transport",
            "stdio",
            "--host",
            "127.0.0.1",
            "--port",
            "8123",
        ]
    )
    ctx = CliContext.from_args(args)
    called = {}

    class FakeServer:
        async def run_stdio_async(self):
            called["mode"] = ("stdio",)

        async def run_sse_async(self, host, port):
            called["mode"] = ("sse", host, port)

    with patch("ether.cli.commands.mcp.create_mcp_server", return_value=FakeServer()):
        rc = await handle_mcp(args, ctx)

    assert rc == EXIT_SUCCESS
    assert called["mode"] == ("stdio",)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_read_action_log_escapes_glob_metacharacters(tmp_path: Path, monkeypatch):
    """Verify read_action_log does not match unrelated logs via glob metacharacters (#103)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    sdir = tmp_path / "logs" / "sessions" / "unrelated-session"
    sdir.mkdir(parents=True)
    (sdir / "nmap_12345678.log").write_text("SECRET_UNRELATED_LOG_LINE\n", encoding="utf-8")

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        srv = create_mcp_server(store=store, data_dir=str(tmp_path))

        for bad_id in ("*", "?", "[0-9]*", "*/*", "../unrelated-session/nmap_12345678", ""):
            res = await srv.call_tool("read_action_log", {"action_id": bad_id})
            assert res.is_error is False
            payload = json.loads(res.content[0].text)
            assert payload["log"] == ""
            assert "SECRET_UNRELATED_LOG_LINE" not in res.content[0].text

        valid_res = await srv.call_tool(
            "read_action_log", {"action_id": "12345678-0000-0000-0000-000000000000"}
        )
        assert valid_res.is_error is False
        valid_payload = json.loads(valid_res.content[0].text)
        assert "SECRET_UNRELATED_LOG_LINE" in valid_payload["log"]
    finally:
        await store.close()
