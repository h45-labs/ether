"""Offline allow/deny contracts for execution and transport boundaries."""

import asyncio
import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import httpx
import pytest

from ether.common.context import ExecutionContext
from ether.common.exceptions import PolicyViolationError
from ether.common.scope import EngagementScope, ScopeValidator
from ether.gateway.gate import ActionGateway, ActionValidationError
from ether.graph.store import GraphStore
from ether.mcp.security import OperationType, SecurityMiddleware
from ether.mcp.server import MCPServer, create_mcp_server
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.power import ActionRequest, ActionSource, CallerIdentity
from tools.dnspython.adapter import DnsPythonAdapter
from tools.mysql_probe.adapter import MysqlProbeAdapter
from tools.postgres_probe.adapter import PostgresProbeAdapter
from tools.redis_probe.adapter import RedisProbeAdapter
from tools.tls_probe.adapter import TlsProbeAdapter

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("factory", [name for name in dir(MCPServer) if name.endswith("_app")])
@pytest.mark.parametrize("custom", [True, False])
async def test_http_factories(factory, custom):
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        mw = SecurityMiddleware("fixture", allowed_origins=["https://app.test"])
        server = create_mcp_server(
            store, **({"security_middleware": mw} if custom else {"auth_token": "fixture"})
        )
        app = getattr(server, factory)()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:

            async def status(token="", **extra):
                return (
                    await client.get(
                        "/absent", headers={"authorization": "Bearer " + token, **extra}
                    )
                ).status_code

            assert (await client.get("/absent")).status_code == 401
            assert await status(mw.issue_token("a", [OperationType.GRAPH_QUERY], -60)) == 401
            assert await status(mw.issue_token("b", [OperationType.TELEMETRY_READ])) == 403
            token = mw.issue_token("a", [OperationType.GRAPH_QUERY]) if custom else "fixture"
            if custom:
                assert await status(token, origin="https://other.test") == 403
            assert await status(token) == 404
    finally:
        await store.close()


async def test_tenant_store_and_closed_session():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        a, b = [
            await store.create_session(await store.create_workspace(i), i) for i in ("one", "two")
        ]
        finding = NetworkHost.create(ip="192.0.2.3")
        node = await store.upsert_finding(a, finding)
        assert await store.get_node(a, node)
        assert await store.get_node(b, node) is None
        await store.close_session(a)
        with pytest.raises(PermissionError):
            await store.upsert_finding(a, finding)
        assert await store.upsert_finding(b, finding)
    finally:
        await store.close()


@pytest.mark.parametrize("sep", ["=", ":", ","])
async def test_gateway_values(sep, monkeypatch):
    registry = MagicMock()
    registry.get_tool.return_value = None
    gate = ActionGateway(registry, allowed_cidrs=["192.0.2.0/24"])
    lookup = AsyncMock(return_value=[(2, 1, 6, "", ("127.0.0.1", 0))])
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", lookup)

    async def check(value):
        return await gate.validate_action(
            ActionRequest(
                caller=CallerIdentity.local_cli("fixture"),
                session_id=uuid4(),
                tool_name="fixture",
                is_explicit_shell=True,
                triggered_by=ActionSource.USER,
                params={"flags": [f"-u{sep}{value}"]},
            )
        )

    assert await check("192.0.2.3")
    assert not gate.validate_target_scope(f"-u{sep}198.51.100.4")
    for value in ("198.51.100.4", "blocked.test", "0", "0.0.0.0"):
        with pytest.raises(ActionValidationError):
            await check(value)
    lookup.assert_awaited()
    assert ScopeValidator.parse_ip("0") == ScopeValidator.parse_ip("0.0.0.0")
    assert ScopeValidator.parse_ip("443") is None


@pytest.mark.parametrize(
    "adapter", [RedisProbeAdapter, MysqlProbeAdapter, PostgresProbeAdapter, TlsProbeAdapter]
)
async def test_socket_scope(adapter, monkeypatch):
    ctx = ExecutionContext("a", "s", scope=EngagementScope(allowed_cidrs=["192.0.2.0/24"]))
    connect = AsyncMock(side_effect=ConnectionRefusedError)
    monkeypatch.setattr(asyncio, "open_connection", connect)

    async def run(host):
        return [
            f
            async for f in adapter().execute_action(
                NetworkService.create(host_ip=host, port=443), {}, ctx
            )
        ]

    for ip in ("127.0.0.1", "198.51.100.1"):
        with pytest.raises(PolicyViolationError):
            await run(ip)
    connect.assert_not_called()
    monkeypatch.setattr(
        asyncio.get_running_loop(),
        "getaddrinfo",
        AsyncMock(return_value=[(2, 1, 6, "", ("192.0.2.5", 0))]),
    )
    await run("example.test")
    assert connect.call_args.args[0] == "192.0.2.5"
    if adapter is TlsProbeAdapter:
        assert connect.call_args.kwargs["server_hostname"] == "example.test"
        assert connect.call_args.kwargs["ssl"].verify_mode == ssl.CERT_REQUIRED


async def test_tls_inspection_only():
    ctx = ExecutionContext("a", "s", scope=EngagementScope(allow_loopback=True))
    target = NetworkService.create(host_ip="127.0.0.1", port=443)
    writer = MagicMock()
    writer.get_extra_info.return_value = None
    writer.wait_closed = AsyncMock()
    with patch("asyncio.open_connection", new=AsyncMock(return_value=(None, writer))) as conn:
        for verify in (False, True):
            assert not [
                f
                async for f in TlsProbeAdapter().execute_action(target, {"verify_tls": verify}, ctx)
            ]
            assert conn.call_args.kwargs["ssl"].check_hostname is verify
            writer.write.assert_not_called()


@pytest.mark.parametrize("ip", ["127.0.0.1", "198.51.100.1"])
async def test_dns_discovery_denial(ip, monkeypatch):
    pytest.importorskip("dns.asyncresolver")
    ctx = ExecutionContext("a", "s", scope=EngagementScope(allowed_cidrs=["192.0.2.0/24"]))
    monkeypatch.setattr(
        asyncio.get_running_loop(), "getaddrinfo", AsyncMock(return_value=[(2, 1, 6, "", (ip, 0))])
    )
    with (
        patch(
            "dns.asyncresolver.Resolver.resolve",
            new=AsyncMock(return_value=[SimpleNamespace(target="ns.test.")]),
        ),
        patch("dns.asyncquery.inbound_xfr") as xfr,
    ):
        with pytest.raises(PolicyViolationError):
            async for _ in DnsPythonAdapter().execute_action(
                NetworkHost.create(ip="192.0.2.1"), {"record_type": "AXFR"}, ctx
            ):
                pass
        xfr.assert_not_called()


async def test_verified_transport_pins_once_and_preserves_tls_identity(monkeypatch):
    import httpcore

    from ether.common.transport import PinnedTransport, SSRFPinnedError

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8888")
    lookup = AsyncMock(
        side_effect=[[(2, 1, 6, "", ("192.0.2.4", 0))], [(2, 1, 6, "", ("127.0.0.1", 0))]]
    )
    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", lookup)
    stream = MagicMock()
    stream.get_extra_info.return_value = ("192.0.2.4", 443)
    stream.aclose = AsyncMock()
    stream.start_tls = AsyncMock(side_effect=ssl.SSLCertVerificationError("mismatched certificate"))
    with patch.object(
        httpcore.AnyIOBackend, "connect_tcp", new=AsyncMock(return_value=stream)
    ) as connect:
        async with PinnedTransport.create_client() as client:
            assert not client.trust_env
            with pytest.raises(ssl.SSLCertVerificationError):
                await client.get("https://example.test", extensions={"sni_hostname": "other.test"})
            assert lookup.await_count == 1
            assert connect.call_args.kwargs["host"] == "192.0.2.4"
            tls = stream.start_tls.call_args.kwargs
            assert tls["server_hostname"] == "example.test"
            assert tls["ssl_context"].check_hostname
            assert tls["ssl_context"].verify_mode == ssl.CERT_REQUIRED
            stream.write.assert_not_called()
            with pytest.raises(SSRFPinnedError):
                await client.get("https://example.test")
            connect.assert_awaited_once()
            with pytest.raises(SSRFPinnedError):
                await client.get("https://[fe80::1%25lo]/")
    with pytest.raises(SSRFPinnedError):
        PinnedTransport.create_unverified_client()


async def test_concurrent_principals_do_not_share_grants():
    from ether.mcp.security import get_current_auth_context

    mw = SecurityMiddleware("fixture")

    async def echo(scope, receive, send):
        await asyncio.sleep(0)
        principal = get_current_auth_context()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": principal.subject.encode()})

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw.wrap_asgi(echo)), base_url="http://localhost"
    ) as client:

        async def request(subject):
            token = mw.issue_token(subject, [OperationType.GRAPH_QUERY])
            response = await client.get("/", headers={"authorization": "Bearer " + token})
            assert get_current_auth_context() is None
            return response.text

        assert await asyncio.gather(request("tenant-a"), request("tenant-b")) == [
            "tenant-a",
            "tenant-b",
        ]
        assert (await client.get("/")).status_code == 401


async def test_gateway_create_session_applies_execution_settings():
    from ether.config import EtherSettings, ExecutionSettings
    from ether.core.executor import Executor
    from ether.registry.registry import ToolRegistry

    settings = EtherSettings(
        execution=ExecutionSettings(
            privilege_drop_caps=True,
            privilege_use_netns=True,
            privilege_netns_allowed_cidrs=["192.0.2.0/24"],
            privilege_uds_path="/run/ether-worker.sock",
            tarpit_window_sec=42.0,
            tarpit_min_bps=99.0,
            stream_chunk_bytes=8192,
            loop_yield_sec=0.05,
        )
    )
    store = GraphStore(":memory:")
    await store.initialize()
    session = None
    custom_session = None
    try:
        registry = ToolRegistry(tools_dir=None, settings=settings)
        gateway = ActionGateway(registry=registry, store=store, settings=settings)

        session = gateway.create_session()
        assert isinstance(session.runner, Executor)
        assert session.runner.store is store
        assert session.runner._settings is settings
        assert session.runner._privilege_drop_caps is True
        assert session.runner._privilege_use_netns is True
        assert session.runner._netns_cidrs == ("192.0.2.0/24",)
        assert session.runner._privilege_uds_path == "/run/ether-worker.sock"
        assert session.runner._tarpit_window_sec == 42.0
        assert session.runner._tarpit_min_bps == 99.0
        assert session.runner._stream_chunk_bytes == 8192
        assert session.runner._loop_yield_sec == 0.05

        custom_runner = MagicMock()
        custom_runner.shutdown = AsyncMock()
        custom_session = gateway.create_session(command_runner=custom_runner)
        assert custom_session.runner is custom_runner
    finally:
        if session is not None:
            await session.shutdown()
        if custom_session is not None:
            await custom_session.shutdown()
        await store.close()
