"""In-process multi-instance isolation and sync-async bridge removal tests (#60)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import ether.cli.router as cli_router
import ether.common.embeddings as embeddings_mod
import ether.gateway.gate as gate_mod
import ether.gateway.network as network_mod
import ether.gateway.preflight as preflight_mod
from ether import Ether
from ether.common.embeddings import VectorEmbeddingEngine, create_embedding_engine
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.gateway.network import LhostResolver
from ether.gateway.preflight import PreflightVerifier
from ether.gateway.scope import EngagementScope
from ether.graph.store import GraphStore
from ether.registry.registry import ToolRegistry
from ether.schemas.network import NetworkHost


@pytest.mark.tier0
def test_no_mutable_globals_or_sync_async_bridges():
    """Verify target modules have no mutable singleton globals or ThreadPoolExecutor bridges."""
    assert not hasattr(network_mod, "_lhost_cache")
    assert not hasattr(embeddings_mod, "_default_engine")
    assert "sys.modules" not in Path(gate_mod.__file__).read_text(encoding="utf-8")

    preflight_src = Path(preflight_mod.__file__).read_text(encoding="utf-8")
    assert "ThreadPoolExecutor" not in preflight_src
    assert "asyncio.run" not in preflight_src

    router_src = Path(cli_router.__file__).read_text(encoding="utf-8")
    assert "ThreadPoolExecutor" not in router_src
    assert router_src.count("asyncio.run(") == 1


@pytest.mark.fast
def test_lhost_resolver_per_instance_isolation():
    """Two LhostResolver / ActionGateway instances maintain independent LHOST caches."""
    resolver_a = LhostResolver(ttl=60.0)
    resolver_b = LhostResolver(ttl=60.0)

    with patch("ether.gateway.network.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="tun0 UP 10.10.14.11/24\n")
        assert resolver_a.resolve() == ("10.10.14.11", "tun0")

        mock_run.return_value = MagicMock(returncode=0, stdout="eth0 UP 192.168.50.20/24\n")
        assert resolver_b.resolve() == ("192.168.50.20", "eth0")

        # resolver_a retains its own cached LHOST while resolver_b retains its own
        assert resolver_a.resolve() == ("10.10.14.11", "tun0")
        assert resolver_b.resolve() == ("192.168.50.20", "eth0")

    reg = ToolRegistry()
    gw_a = ActionGateway(registry=reg, lhost_resolver=resolver_a)
    gw_b = ActionGateway(registry=reg, lhost_resolver=resolver_b)

    vars_a = gw_a.resolve_variables({"ip": "192.0.2.10"})
    vars_b = gw_b.resolve_variables({"ip": "192.0.2.20"})
    assert vars_a["LHOST"] == "10.10.14.11"
    assert vars_a["IFACE"] == "tun0"
    assert vars_b["LHOST"] == "192.168.50.20"
    assert vars_b["IFACE"] == "eth0"


@pytest.mark.fast
@pytest.mark.asyncio
async def test_embedding_engine_and_graph_store_concurrent_isolation():
    """Two GraphStore instances with separate EmbeddingEngines run concurrently without sharing state."""
    eng_a = create_embedding_engine()
    eng_b = VectorEmbeddingEngine(dimension=384)
    assert eng_a is not eng_b

    calls_a: list[str] = []
    calls_b: list[str] = []
    orig_a = eng_a.embed_text
    orig_b = eng_b.embed_text

    def tracked_a(text: str) -> list[float]:
        calls_a.append(text)
        return orig_a(text)

    def tracked_b(text: str) -> list[float]:
        calls_b.append(text)
        return orig_b(text)

    eng_a.embed_text = tracked_a  # type: ignore[method-assign]
    eng_b.embed_text = tracked_b  # type: ignore[method-assign]

    store_a = GraphStore(":memory:", embedding_engine=eng_a)
    store_b = GraphStore(":memory:", embedding_engine=eng_b)
    await asyncio.gather(store_a.initialize(), store_b.initialize())
    try:
        (_, sess_a), (_, sess_b) = await asyncio.gather(
            store_a.get_or_create_default_session(),
            store_b.get_or_create_default_session(),
        )
        await asyncio.gather(
            store_a.upsert_finding(sess_a, NetworkHost.create(ip="192.0.2.1", os="Linux")),
            store_b.upsert_finding(sess_b, NetworkHost.create(ip="198.51.100.2", os="FreeBSD")),
        )

        nodes_a, nodes_b = await asyncio.gather(
            store_a.get_all_nodes(sess_a),
            store_b.get_all_nodes(sess_b),
        )
        assert [n["pik"]["ip"] for n in nodes_a] == ["192.0.2.1"]
        assert [n["pik"]["ip"] for n in nodes_b] == ["198.51.100.2"]

        res_a, res_b = await asyncio.gather(
            store_a.semantic_search(sess_a, "Linux"),
            store_b.semantic_search(sess_b, "FreeBSD"),
        )
        assert any("Linux" in c for c in calls_a)
        assert any("FreeBSD" in c for c in calls_b)
        assert isinstance(res_a, list)
        assert isinstance(res_b, list)
    finally:
        await asyncio.gather(store_a.close(), store_b.close())


@pytest.mark.fast
@pytest.mark.asyncio
async def test_preflight_verifier_in_running_loop_success_denial_failure():
    """PreflightVerifier.verify() runs inside an active event loop without sync-async bridges."""
    reg = ToolRegistry()
    reg.load_tools()

    # Success path: valid public IP with injected DNS resolver
    verifier_allowed = PreflightVerifier(
        registry=reg,
        policy=GatePolicy.SAFE,
        scope=EngagementScope(allow_loopback=True),
        dns_resolver=lambda host: ["192.0.2.50"],
    )
    ok_report = verifier_allowed.verify("dnspython", target="allowed.example")
    assert ok_report.is_valid

    # Denial path: cloud metadata & unresolvable domain
    verifier_strict = PreflightVerifier(
        registry=reg,
        policy=GatePolicy.SAFE,
        scope=EngagementScope(allow_loopback=False),
        dns_resolver=lambda host: [],
    )
    denied_meta = verifier_strict.verify("nmap", target="169.254.169.254")
    assert not denied_meta.is_valid
    assert any(i.category == "security" for i in denied_meta.errors)

    denied_dns = verifier_strict.verify("dnspython", target="unresolvable.example")
    assert not denied_dns.is_valid
    assert any(i.category == "security" for i in denied_dns.errors)

    # Failure path: missing tool binary
    missing_report = verifier_strict.verify("nonexistent_binary_tool_xyz", target="192.0.2.1")
    assert not missing_report.is_valid
    assert any(i.category == "binary" for i in missing_report.errors)


@pytest.mark.fast
@pytest.mark.asyncio
async def test_two_concurrent_ether_instances_isolated(tmp_path: Path):
    """Two concurrent Ether SDK instances remain isolated across success, denial, and failure."""
    dir_a = tmp_path / "inst_a"
    dir_b = tmp_path / "inst_b"
    dir_a.mkdir()
    dir_b.mkdir()

    res_a = LhostResolver(ttl=60.0)
    res_b = LhostResolver(ttl=60.0)
    eng_a = create_embedding_engine()
    eng_b = create_embedding_engine()

    async with (
        Ether.open(
            db_path=":memory:",
            data_dir=str(dir_a),
            policy=GatePolicy.SAFE,
            embedding_engine=eng_a,
            lhost_resolver=res_a,
        ) as ether_a,
        Ether.open(
            db_path=":memory:",
            data_dir=str(dir_b),
            policy=GatePolicy.UNRESTRICTED,
            embedding_engine=eng_b,
            lhost_resolver=res_b,
        ) as ether_b,
    ):
        assert ether_a.store is not ether_b.store
        assert ether_a.gateway is not ether_b.gateway
        assert ether_a.store.vector_index.embedding_engine is eng_a
        assert ether_b.store.vector_index.embedding_engine is eng_b

        # Success: independent graph writes in parallel
        await asyncio.gather(
            ether_a.store.upsert_finding(
                ether_a.session_id or "", NetworkHost.create(ip="192.0.2.10", os="Ubuntu")
            ),
            ether_b.store.upsert_finding(
                ether_b.session_id or "", NetworkHost.create(ip="198.51.100.20", os="Debian")
            ),
        )
        nodes_a, nodes_b = await asyncio.gather(
            ether_a.store.get_all_nodes(ether_a.session_id or ""),
            ether_b.store.get_all_nodes(ether_b.session_id or ""),
        )
        assert [n["pik"]["ip"] for n in nodes_a] == ["192.0.2.10"]
        assert [n["pik"]["ip"] for n in nodes_b] == ["198.51.100.20"]

        # Denial + Failure concurrently without cross-instance interference
        deny_res, fail_res = await asyncio.gather(
            ether_a.run("nmap", "169.254.169.254"),
            ether_b.run("nonexistent_tool_xyz", "192.0.2.1"),
        )
        assert deny_res["is_error"] is True
        assert deny_res["error_category"] == "SCOPE_BLOCKED"
        assert fail_res["is_error"] is True
        assert fail_res["error_category"] == "BINARY_MISSING"
