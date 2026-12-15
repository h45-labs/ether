"""Isolated allow/deny and bypass tests for FlagFirewall typed manifest contracts (#68)."""

from __future__ import annotations

from typing import Any, List
from unittest.mock import MagicMock

import pytest

from ether.core.session import ExecutionCompleted
from ether.gateway.flags import FlagFirewall, FlagFirewallError
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.graph.store import GraphStore
from ether.registry.manifest import FlagContract, FlagsConfig, Manifest, ToolMeta
from ether.registry.registry import ToolRegistry
from ether.schemas.power import CallerIdentity
from ether.services.execution import SupervisedExecutionService


def _synthetic_registry(tool_name: str, flags_cfg: FlagsConfig) -> Any:
    manifest = Manifest(
        meta=ToolMeta(name=tool_name, description="Synthetic test tool"),
        input={"accepts": ["network.host"]},
        output={"produces": ["network.service"]},
        flags=flags_cfg,
    )
    reg = MagicMock()
    reg.get_tool.side_effect = lambda name: (
        {"manifest": manifest, "adapter": MagicMock()} if name == tool_name else None
    )
    return reg


@pytest.mark.fast
def test_synthetic_typed_contracts_arity_and_ranges():
    """Typed manifest contracts enforce arity, numeric ranges, enums, and zero-arity switches."""
    cfg = FlagsConfig(
        allowed=["--threads", "--delay", "--port", "-p", "--format", "-sV", "--ip", "--cidr"],
        value_types={
            "--threads": "int:1:64",
            "--delay": "float:0.1:5.0",
            "--port": "port",
            "-p": "port_spec",
            "--format": "enum:json,xml,text",
            "-sV": "none",
            "--ip": "ip",
            "--cidr": "cidr",
        },
    )
    fw = FlagFirewall(registry=_synthetic_registry("synth", cfg))

    # Accepted forms
    assert fw.validate_arguments(
        "synth",
        ["-sV", "--threads", "16", "--delay=2.5", "--port=8443", "-p80,443", "--format", "json"],
        GatePolicy.SAFE,
    ) == ["-sV", "--threads", "16", "--delay=2.5", "--port=8443", "-p80,443", "--format", "json"]
    assert fw.validate_arguments(
        "synth", ["--ip", "192.0.2.1", "--cidr=192.0.2.0/24"], GatePolicy.SAFE
    ) == ["--ip", "192.0.2.1", "--cidr=192.0.2.0/24"]

    # Rejected: out-of-range int/float/port
    for bad in (
        ["--threads", "0"],
        ["--threads=65"],
        ["--threads=abc"],
        ["--threads=1.5"],
        ["--delay", "0.05"],
        ["--delay=5.1"],
        ["--delay=nan"],
        ["--delay=inf"],
        ["--port", "0"],
        ["--port=65536"],
        ["--port=abc"],
        ["-p", "0"],
        ["-p", "70000"],
        ["-p", "100-50"],
        ["-p80,abc"],
        ["--format", "yaml"],
        ["--ip", "not-an-ip"],
        ["--cidr", "999.999.0.0/24"],
    ):
        with pytest.raises(FlagFirewallError):
            fw.validate_arguments("synth", bad, GatePolicy.SAFE)

    # Rejected: zero-arity switch given inline value or used to smuggle positional
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("synth", ["-sV=1"], GatePolicy.SAFE)
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("synth", ["-sV", "not-a-target"], GatePolicy.SAFE)

    # Rejected: missing value for arity-1 flag
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("synth", ["--threads"], GatePolicy.SAFE)
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("synth", ["--threads", "-sV"], GatePolicy.SAFE)


@pytest.mark.fast
def test_synthetic_allow_joined_false_rejects_joined_short_form():
    """FlagContract(allow_joined=False) blocks joined short forms while allowing space/equals."""
    cfg = FlagsConfig(
        allowed=["-p"],
        value_types={
            "-p": FlagContract(type="port", arity=1, min=1, max=65535, allow_joined=False)
        },
    )
    fw = FlagFirewall(registry=_synthetic_registry("strict_port", cfg))

    assert fw.validate_arguments("strict_port", ["-p", "8443"], GatePolicy.SAFE) == ["-p", "8443"]
    assert fw.validate_arguments("strict_port", ["-p=8443"], GatePolicy.SAFE) == ["-p=8443"]
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("strict_port", ["-p8443"], GatePolicy.SAFE)


@pytest.mark.fast
def test_macro_expansion_before_validation():
    """{target}, {domain}, {url}, and {wordlist} macros expand before typed validation."""
    reg = ToolRegistry()
    reg.load_tools()
    fw = FlagFirewall(registry=reg)

    # subfinder: {domain} expansion
    assert fw.validate_arguments(
        "subfinder", ["-d", "{domain}", "-silent"], GatePolicy.SAFE, target="api.example.com"
    ) == ["-d", "api.example.com", "-silent"]

    # Unexpanded {domain} without target/domain context must fail
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("subfinder", ["-d", "{domain}"], GatePolicy.SAFE)

    # ffuf: {url} + {wordlist:common_dirs} expansion (uses embedded minimal.txt, never ~/.ether)
    expanded = fw.validate_arguments(
        "ffuf",
        ["-u", "{url}/FUZZ", "-w", "{wordlist:common_dirs}"],
        GatePolicy.SAFE,
        target="https://example.com",
    )
    assert expanded[0] == "-u"
    assert expanded[1] == "https://example.com/FUZZ"
    assert expanded[2] == "-w"
    assert expanded[3].endswith("minimal.txt")

    # Path traversal inside {wordlist:...} must be rejected
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments(
            "ffuf",
            ["-u", "{url}/FUZZ", "-w", "{wordlist:../../etc/passwd}"],
            GatePolicy.SAFE,
            target="https://example.com",
        )

    # nikto: {target} expansion
    assert fw.validate_arguments(
        "nikto", ["-h", "{target}", "-p", "80,443"], GatePolicy.SAFE, target="192.0.2.10"
    ) == ["-h", "192.0.2.10", "-p", "80,443"]

    # Shell metacharacter smuggled inside macro target must be blocked
    with pytest.raises(FlagFirewallError):
        fw.validate_arguments("nikto", ["-h", "{target}"], GatePolicy.SAFE, target="192.0.2.10;id")


@pytest.mark.fast
def test_positional_target_strict_allow_and_deny():
    """Positional tokens must be well-formed IPs, CIDRs, HTTP(S) URLs, or DNS hosts."""
    reg = ToolRegistry()
    reg.load_tools()
    fw = FlagFirewall(registry=reg)

    for good in (
        "192.0.2.1",
        "192.0.2.0/24",
        "2001:db8::1",
        "https://example.com/login",
        "sub.example.com",
        "example.com:8443",
    ):
        assert fw.validate_arguments("nmap", ["-sV", good], GatePolicy.SAFE) == ["-sV", good]

    for bad in (
        "80",
        "443",
        "0x7f000001",
        "2130706433",
        "/etc/passwd",
        "file:///etc/passwd",
        "ftp://example.com",
        "foo..bar.com",
        "example.com:notaport",
        "example.com:70000",
        "not-a-target",
        "https://exa mple.com",
    ):
        with pytest.raises(FlagFirewallError):
            fw.validate_arguments("nmap", ["-sV", bad], GatePolicy.SAFE)


@pytest.mark.fast
def test_existing_tool_manifests_allow_and_deny_bypass_forms():
    """Verify real tools/*/manifest.toml contracts across =, joined, and space-separated forms."""
    reg = ToolRegistry()
    reg.load_tools()
    fw = FlagFirewall(registry=reg)

    # nmap
    assert fw.validate_arguments(
        "nmap", ["-sV", "-Pn", "-T4", "-p80,443", "--top-ports=100", "192.0.2.1"], GatePolicy.SAFE
    ) == ["-sV", "-Pn", "-T4", "-p80,443", "--top-ports=100", "192.0.2.1"]
    for bad in (
        ["--script=vuln"],
        ["--top-ports=99999"],
        ["-T9"],
        ["-p80,443", "not-a-target"],
        ["-T4", "not-a-target"],
    ):
        with pytest.raises(FlagFirewallError):
            fw.validate_arguments("nmap", bad, GatePolicy.SAFE)

    # tls_probe
    assert fw.validate_arguments("tls_probe", ["--port=8443"], GatePolicy.SAFE) == ["--port=8443"]
    assert fw.validate_arguments("tls_probe", ["-p", "443"], GatePolicy.SAFE) == ["-p", "443"]
    for bad in (["--port=0"], ["--port=70000"], ["-p", "abc"], ["--port=8443", "not-a-target"]):
        with pytest.raises(FlagFirewallError):
            fw.validate_arguments("tls_probe", bad, GatePolicy.SAFE)

    # sqlmap
    assert fw.validate_arguments(
        "sqlmap",
        ["-u", "https://example.com/item?id=1", "--batch", "--level=1", "--risk=1"],
        GatePolicy.SAFE,
    ) == ["-u", "https://example.com/item?id=1", "--batch", "--level=1", "--risk=1"]
    for bad in (["--level=6"], ["--risk=4"], ["-u", "ftp://example.com"]):
        with pytest.raises(FlagFirewallError):
            fw.validate_arguments("sqlmap", bad, GatePolicy.SAFE)

    # masscan (-oJ - stdout dash)
    assert fw.validate_arguments(
        "masscan", ["-p80,443,8080", "--rate=1000", "-oJ", "-", "192.0.2.0/24"], GatePolicy.SAFE
    ) == ["-p80,443,8080", "--rate=1000", "-oJ", "-", "192.0.2.0/24"]
    for bad in (["--rate=0"], ["-oN", "out.txt"]):
        with pytest.raises(FlagFirewallError):
            fw.validate_arguments("masscan", bad, GatePolicy.SAFE)


class _RecordingSession:
    def __init__(self) -> None:
        self.dispatched: List[Any] = []
        self.runner = MagicMock()

    async def dispatch(self, action: Any, **kwargs: Any) -> Any:
        self.dispatched.append(action)
        return action.action_id

    async def subscribe(self, action_id: Any):
        yield ExecutionCompleted(action_id=action_id, exit_code=0)

    def get_output_history(self, action_id: Any) -> List[str]:
        return []


@pytest.mark.asyncio
@pytest.mark.fast
async def test_gateway_macro_authorization_and_dispatch_preservation(monkeypatch):
    """Authorized args remain intact through dispatch while SAFE policy validates expanded macros (#155)."""
    reg = ToolRegistry()
    reg.load_tools()
    for name in ("subfinder", "nmap"):
        tool = reg.get_tool(name)
        if tool and tool.get("adapter") is not None:
            monkeypatch.setattr(tool["adapter"], "validate_install", lambda: True)
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("W")
        sess_id = await store.create_session(ws_id, "S")
        gw = ActionGateway(reg, store=store, policy=GatePolicy.SAFE)
        fake_session = _RecordingSession()
        svc = SupervisedExecutionService(gw, store, execution_session=fake_session)
        caller = CallerIdentity.local_cli("alice")

        # 1. Macro profile/flags pass SAFE validation and preserve exact authorized_args
        flags = ["-d", "{domain}", "-silent"]
        res = await svc.execute_tool(
            "subfinder",
            "example.com",
            arguments={"flags": flags},
            session_id=sess_id,
            caller=caller,
        )
        assert res["is_error"] is False
        dispatched = fake_session.dispatched[-1]
        assert dispatched.authorized_args == tuple(flags)
        assert dispatched.params["flags"] == flags

        # 2. Compound/joined flags pass SAFE and preserve exact authorized_args
        nmap_flags = ["-sV", "-T4", "-p80,443", "--top-ports=100"]
        res2 = await svc.execute_tool(
            "nmap",
            "192.0.2.10",
            arguments={"flags": nmap_flags},
            session_id=sess_id,
            caller=caller,
        )
        assert res2["is_error"] is False
        dispatched2 = fake_session.dispatched[-1]
        assert dispatched2.authorized_args == tuple(nmap_flags)
        assert dispatched2.params["flags"] == nmap_flags

        # 3. Bypass attempt (boolean flag + bad positional) rejected BEFORE dispatch
        before = len(fake_session.dispatched)
        bad_res = await svc.execute_tool(
            "nmap",
            "192.0.2.10",
            arguments={"flags": ["-sV", "not-a-target"]},
            session_id=sess_id,
            caller=caller,
        )
        assert bad_res["is_error"] is True
        assert len(fake_session.dispatched) == before
    finally:
        await store.close()
