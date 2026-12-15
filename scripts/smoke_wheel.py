"""Exercise the installed CLI and stdio MCP server from a clean directory."""

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

from mcp import StdioServerParameters
from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

import ether
from ether.registry.loader import _find_bundled_tools_root
from ether.registry.registry import ToolRegistry


async def inspect_mcp_server(cli: Path, env: dict[str, str]) -> tuple[str, set[str]]:
    params = StdioServerParameters(command=str(cli), args=["mcp"], env=env, cwd=Path.cwd())
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        info = await session.initialize()
        server_info = getattr(info, "server_info", None) or info.serverInfo
        return server_info.version, {tool.name for tool in (await session.list_tools()).tools}


def main() -> None:
    cli = Path(sys.executable).with_name("ether")
    bundle = _find_bundled_tools_root()
    lock = bundle / "bundle_lock.json"
    assert bundle == Path(ether.__file__).resolve().parent / "_bundled_tools"
    assert bundle.is_relative_to(sys.prefix)
    assert lock.is_file()
    assert importlib.util.find_spec("tools") is None, "Wheel installed a top-level tools package"

    # Inject an unrelated tools module after checking the wheel's own layout.
    decoy = Path.cwd() / "decoy"
    (decoy / "tools").mkdir(parents=True)
    (decoy / "tools" / "__init__.py").write_text("raise AssertionError('shadow tools imported')\n")
    sys.path.insert(0, str(decoy))
    home = Path.cwd() / "home"
    home.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "PYTHONPATH": str(decoy),
    }

    metadata_version = version("ether-core")
    cli_version = subprocess.run(
        [cli, "--version"], check=True, capture_output=True, text=True, env=env, timeout=20
    )
    assert cli_version.stdout.strip() == f"Ether v{metadata_version}", cli_version.stdout
    assert ether.__version__ == metadata_version

    mcp_version, tools = asyncio.run(asyncio.wait_for(inspect_mcp_server(cli, env), timeout=20))
    assert mcp_version == metadata_version, mcp_version
    assert {"query_graph", "manage_session"} <= tools

    strict_env = {**env, "ETHER_PLUGIN_TRUST_MODE": "strict"}
    listing = subprocess.run(
        [cli, "tool", "list"],
        check=True,
        capture_output=True,
        text=True,
        env=strict_env,
        timeout=20,
    )
    assert "dnspython" in listing.stdout, listing.stdout

    registry = ToolRegistry()
    registry.load_tools()
    assert registry.tools_dir == bundle
    expected = set(json.loads(lock.read_text(encoding="utf-8"))["adapters"])
    assert set(registry.list_tools()) == expected
    for name in sorted(expected):
        entry = registry.get_tool(name)
        assert entry is not None and entry["adapter"] is not None, (name, registry.load_errors)
    assert importlib.util.find_spec("ether._bundled_tools.dnspython.cli") is not None

    doctor = subprocess.run(
        [cli, "--json", "doctor"],
        check=True,
        capture_output=True,
        text=True,
        env=strict_env,
        timeout=20,
    )
    diagnosed = {
        check["details"]["tool"]
        for check in json.loads(doctor.stdout)["checks"]
        if check["category"] == "Tools"
    }
    assert diagnosed == expected

    missing = lock.with_suffix(".missing")
    lock.rename(missing)
    try:
        broken = subprocess.run(
            [cli, "mcp"],
            input="",
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        assert broken.returncode != 0 and "Operation failed." in broken.stderr, broken

        broken_verbose = subprocess.run(
            [cli, "--verbose", "mcp"],
            input="",
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        assert broken_verbose.returncode != 0 and "bundle_lock.json" in broken_verbose.stderr, (
            broken_verbose
        )
    finally:
        missing.rename(lock)

    sdk_smoke = Path(__file__).resolve().with_name("smoke_sdk_compatibility.py")
    subprocess.run([sys.executable, "-I", str(sdk_smoke)], check=True, env=env, timeout=30)


if __name__ == "__main__":
    main()
