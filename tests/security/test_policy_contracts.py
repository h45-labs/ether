"""Mechanical coverage complements the behavioral denial controls."""

import ast
import tomllib
from pathlib import Path

import pytest

from ether.gateway.gate import _destination_tokens

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.tier0
def test_registered_delimiters_are_checked():
    for path in (ROOT / "tools").glob("*/manifest.toml"):
        flags = tomllib.loads(path.read_text()).get("flags", {})
        for delimiter in flags.get("compound_delimiters", ["=", ":", ","]):
            assert "192.0.2.4" in _destination_tokens(f"--target{delimiter}192.0.2.4"), path


@pytest.mark.tier0
def test_outbound_adapter_contracts():
    """Catch missing checks. Runtime tests prove which address is used."""
    for path in (ROOT / "tools").glob("*/adapter.py"):
        tree = ast.parse(path.read_text())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        sockets = [
            c
            for c in calls
            if ast.unparse(c.func) in {"asyncio.open_connection", "dns.asyncquery.inbound_xfr"}
        ]
        if not sockets:
            continue
        guards = [
            c
            for c in calls
            if ast.unparse(c.func) in {"checked_address", "ScopeValidator.check_destination"}
        ]
        for socket in sockets:
            assert any(g.lineno < socket.lineno for g in guards), path
        for guard in guards:
            if ast.unparse(guard.func) == "checked_address":
                assert len(guard.args) == 2 and ast.unparse(guard.args[1]) == "context", path
            else:
                keys = {kw.arg: ast.unparse(kw.value) for kw in guard.keywords}
                assert "scope" in keys and keys.get("pin") in ("True", "not is_unrestricted"), path
