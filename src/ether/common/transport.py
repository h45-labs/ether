"""DNS-pinned HTTP socket transport and redirect SSRF defense (ether.common.transport)."""

from __future__ import annotations

import ssl
import typing
import urllib.parse
from typing import Any, Optional

import httpcore
import httpx

from ether.common.scope import EngagementScope, ScopeValidator


class SSRFPinnedError(httpx.TransportError):
    """Raised when DNS resolution, IP pinning, or redirect validation violates EngagementScope."""


class _PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Custom httpcore network backend that pins TCP connections to pre-validated IPs."""

    def __init__(
        self,
        scope: EngagementScope,
        policy_is_unrestricted: bool = False,
        inner: Optional[httpcore.AsyncNetworkBackend] = None,
    ) -> None:
        self._scope = scope
        self._policy_is_unrestricted = policy_is_unrestricted
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,  # noqa: ASYNC109
        local_address: Optional[str] = None,
        socket_options: Optional[typing.Iterable[Any]] = None,
    ) -> httpcore.AsyncNetworkStream:
        if "%" in host and ":" in host:
            raise SSRFPinnedError("Scoped IPv6 URLs require an explicit interface policy")
        verdict = await ScopeValidator.check_destination(
            host,
            scope=self._scope,
            pin=True,
            policy_is_unrestricted=self._policy_is_unrestricted,
        )
        if not verdict.allowed:
            raise SSRFPinnedError(f"Pinned transport blocked '{host}': {verdict.reason}")

        address = verdict.normalized_target
        if not address or ScopeValidator.parse_ip(address) is None:
            raise SSRFPinnedError("No validated numeric address")
        stream = await self._inner.connect_tcp(
            host=address,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        peer = stream.get_extra_info("server_addr") or stream.get_extra_info("peername")
        if (
            not isinstance(peer, tuple)
            or not peer
            or ScopeValidator.parse_ip(str(peer[0]).split("%", 1)[0])
            != ScopeValidator.parse_ip(address)
        ):
            await stream.aclose()
            raise SSRFPinnedError("Socket peer did not match pinned IP")
        return stream

    async def connect_unix_socket(
        self,
        path: str,
        timeout: Optional[float] = None,  # noqa: ASYNC109
        socket_options: Optional[typing.Iterable[Any]] = None,
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(
            path=path, timeout=timeout, socket_options=socket_options
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


_ORIG_ASYNC_HTTP_TRANSPORT = httpx.AsyncHTTPTransport


class _CoreAsyncStream(httpx.AsyncByteStream):
    """Wrap an httpcore response stream as an httpx.AsyncByteStream."""

    def __init__(self, stream: typing.AsyncIterable[bytes]) -> None:
        self._stream = stream

    async def __aiter__(self) -> typing.AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        aclose_fn = getattr(self._stream, "aclose", None)
        if callable(aclose_fn):
            await aclose_fn()


class _PinnedPoolTransport(httpx.AsyncBaseTransport):
    """Clean AsyncBaseTransport wrapping a DNS-pinned httpcore.AsyncConnectionPool."""

    def __init__(self, pool: httpcore.AsyncConnectionPool) -> None:
        self._pool = pool

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme not in {"http", "https"}:
            raise SSRFPinnedError("Unsupported request scheme")
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions={k: v for k, v in request.extensions.items() if k != "sni_hostname"},
        )
        resp = await self._pool.handle_async_request(req)
        stream = typing.cast(typing.AsyncIterable[bytes], resp.stream)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_CoreAsyncStream(stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class PinnedTransport:
    """Factory for DNS-pinned, redirect-guarded httpx.AsyncClient instances."""

    @staticmethod
    def _create_pinned_parts(
        *,
        effective_scope: EngagementScope,
        ssl_context: Optional[ssl.SSLContext],
        policy_is_unrestricted: bool,
    ) -> tuple[_PinnedNetworkBackend, httpcore.AsyncConnectionPool, Any]:
        backend = _PinnedNetworkBackend(
            scope=effective_scope,
            policy_is_unrestricted=policy_is_unrestricted,
        )
        pool = httpcore.AsyncConnectionPool(
            network_backend=backend,
            ssl_context=ssl_context,
        )

        async def _redirect_guard(response: httpx.Response) -> None:
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if not location:
                    return
                resolved_url = urllib.parse.urljoin(str(response.url), location)
                verdict = await ScopeValidator.check_destination(
                    resolved_url,
                    scope=effective_scope,
                    policy_is_unrestricted=policy_is_unrestricted,
                )
                if not verdict.allowed:
                    raise SSRFPinnedError(
                        f"Redirect to '{resolved_url}' blocked by EngagementScope: {verdict.reason}"
                    )

        return backend, pool, _redirect_guard

    @staticmethod
    def create_client(
        scope: Optional[EngagementScope] = None,
        verify_tls: bool = True,
        timeout: float = 10.0,
        policy_is_unrestricted: bool = False,
        max_redirects: int = 5,
    ) -> httpx.AsyncClient:
        """Create an httpx.AsyncClient that pins DNS to validated IPs and guards redirects."""
        if not verify_tls:
            raise ValueError("Use create_unverified_client() for explicit TLS verification bypass.")
        effective_scope = scope or EngagementScope()
        _, pool, _redirect_guard = PinnedTransport._create_pinned_parts(
            effective_scope=effective_scope,
            ssl_context=ssl.create_default_context(),
            policy_is_unrestricted=policy_is_unrestricted,
        )
        transport = _PinnedPoolTransport(pool)
        return httpx.AsyncClient(
            transport=transport,
            verify=True,
            timeout=timeout,
            trust_env=False,
            follow_redirects=True,
            max_redirects=max_redirects,
            event_hooks={"response": [_redirect_guard]},
        )

    @staticmethod
    def create_unverified_client(
        scope: Optional[EngagementScope] = None,
        timeout: float = 10.0,
        policy_is_unrestricted: bool = False,
        max_redirects: int = 5,
    ) -> httpx.AsyncClient:
        """Create an unverified DNS-pinned httpx.AsyncClient (authorized UNRESTRICTED -k only)."""
        if not policy_is_unrestricted:
            raise SSRFPinnedError("TLS verification is required under SAFE")
        effective_scope = scope or EngagementScope()
        _, pool, _redirect_guard = PinnedTransport._create_pinned_parts(
            effective_scope=effective_scope,
            ssl_context=None,
            policy_is_unrestricted=policy_is_unrestricted,
        )
        transport = _PinnedPoolTransport(pool)
        return httpx.AsyncClient(
            transport=transport,
            verify=False,
            timeout=timeout,
            trust_env=False,
            follow_redirects=True,
            max_redirects=max_redirects,
            event_hooks={"response": [_redirect_guard]},
        )
