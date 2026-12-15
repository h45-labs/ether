"""Offline checks for stored evidence, adapter boundaries and contributor examples."""

import ast
import re
import tomllib
from pathlib import Path

import pytest

from ether.registry.manifest import Manifest
from ether.schemas.network import NetworkHost
from tools.whois.adapter import WhoisAdapter

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.tier0
def test_bundled_adapters_do_not_import_siblings():
    for path in (ROOT / "tools").glob("*/adapter.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom):
                assert node.level < 2, path
                assert not (node.module or "").startswith("tools."), path


def test_authoring_examples_use_supported_execution_tiers():
    doc = (ROOT / "docs/how-to/author-adapters.md").read_text()
    examples = [
        tomllib.loads(x) for x in re.findall(r"```toml\n(.*?)```", doc, re.S) if "[meta]" in x
    ]
    assert {Manifest(**x).execution.tier for x in examples} == {"subprocess", "coroutine"}
    assert all("tier" not in x["meta"] and "tier" in x["execution"] for x in examples)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "OrgName: Example\r\nCIDR: 192.0.2.0/24, 2001:db8::/32, invalid\r\nCIDR: 192.0.2.0/24",
            [("192.0.2.0/24", "Example"), ("2001:db8::/32", "Example")],
        ),
        ("netname: Test\nCIDR: 198.51.100.0/24", [("198.51.100.0/24", "Test")]),
        ("OrgName: Example\nNetRange: 192.0.2.0 - 192.0.2.255", []),
        ("CIDR: Unknown\nCIDR: 192.0.2.0/99", []),
        ("Organization: Example", []),
    ],
)
async def test_netblock_identity(text, expected):
    rows = [
        f
        async for f in WhoisAdapter().parse_output(text, NetworkHost.create(ip="192.0.2.1"))
        if f.schema_type == "network.netblock"
    ]
    assert [(f.pik["cidr"], f.data["organization"]) for f in rows] == expected
