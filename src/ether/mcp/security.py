"""Enterprise MCP transport security middleware (HMAC scoped tokens, rate limit, CORS, mTLS)."""

from __future__ import annotations

import base64
import contextvars
import hashlib
import hmac
import json
import logging
import time
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, FrozenSet, Iterable, Mapping, Optional, Sequence, Union

logger = logging.getLogger(__name__)


class OperationType(str, Enum):
    """Scoped RBAC permission categories for MCP tool/resource operations."""

    TELEMETRY_READ = "telemetry:read"
    GRAPH_QUERY = "graph:query"
    TOOL_EXECUTE = "tool:execute"
    SESSION_MUTATE = "session:mutate"


ALL_SCOPES: FrozenSet[str] = frozenset(op.value for op in OperationType)
ToolOperationResolver = Union[OperationType, Callable[[Mapping[str, Any]], OperationType]]

MANAGE_SESSION_ACTION_OPERATIONS: Mapping[str, OperationType] = {
    "list": OperationType.TELEMETRY_READ,
    "info": OperationType.GRAPH_QUERY,
    "create": OperationType.SESSION_MUTATE,
}


def _resolve_manage_session_operation(arguments: Mapping[str, Any]) -> OperationType:
    action = str(arguments.get("action") or "").strip().lower()
    # Fail closed to highest session privilege for unknown or malformed actions.
    return MANAGE_SESSION_ACTION_OPERATIONS.get(action, OperationType.SESSION_MUTATE)


def _resolve_audit_drift_operation(arguments: Mapping[str, Any]) -> OperationType:
    if bool(arguments.get("record_findings")):
        return OperationType.SESSION_MUTATE
    return OperationType.GRAPH_QUERY


MCP_TOOL_OPERATIONS: Mapping[str, ToolOperationResolver] = {
    "query_graph": OperationType.GRAPH_QUERY,
    "inspect_entity": OperationType.GRAPH_QUERY,
    "get_diff": OperationType.TELEMETRY_READ,
    "search_findings_semantic": OperationType.GRAPH_QUERY,
    "execute_tool": OperationType.TOOL_EXECUTE,
    "abort_action": OperationType.TOOL_EXECUTE,
    "search_tools": OperationType.GRAPH_QUERY,
    "get_tool_info": OperationType.GRAPH_QUERY,
    "get_attack_path": OperationType.GRAPH_QUERY,
    "get_blast_radius": OperationType.GRAPH_QUERY,
    "get_crown_jewels": OperationType.GRAPH_QUERY,
    "manage_session": _resolve_manage_session_operation,
    "read_action_log": OperationType.TELEMETRY_READ,
    "get_deception_report": OperationType.GRAPH_QUERY,
    "audit_drift": _resolve_audit_drift_operation,
    "get_telemetry_snapshot": OperationType.TELEMETRY_READ,
    "execute_pipeline": OperationType.TOOL_EXECUTE,
    "verify_session_audit": OperationType.SESSION_MUTATE,
}


def resolve_tool_operation(
    tool_name: str,
    arguments: Optional[Mapping[str, Any]] = None,
) -> OperationType:
    """Resolve the required OperationType for an MCP tool, failing closed if unmapped."""
    resolver = MCP_TOOL_OPERATIONS.get(tool_name)
    if resolver is None:
        raise AuthError(
            f"MCP tool '{tool_name}' is not registered in the centralized RBAC policy.",
            status_code=403,
        )
    if isinstance(resolver, OperationType):
        return resolver
    return resolver(arguments or {})


_CURRENT_AUTH_CONTEXT: contextvars.ContextVar[Optional["AuthContext"]] = contextvars.ContextVar(
    "ether_mcp_auth_context", default=None
)


def get_current_auth_context() -> Optional["AuthContext"]:
    """Return the active AuthContext for the current async task, if any."""
    return _CURRENT_AUTH_CONTEXT.get()


def resolve_verified_caller(
    *,
    remote_transport_active: bool = False,
) -> tuple[Optional["AuthContext"], Any]:
    """Resolve and verify the active CallerIdentity from the MCP AuthContext."""
    from ether.schemas.power import CallerIdentity

    ctx = _CURRENT_AUTH_CONTEXT.get()
    if ctx is not None:
        caller = ctx.to_caller_identity()
    elif remote_transport_active:
        raise AuthError(
            "Unauthenticated remote MCP operation rejected.",
            status_code=401,
        )
    else:
        caller = CallerIdentity.local_stdio()

    if not caller.is_verified:
        raise AuthError(
            "Caller identity could not be verified.",
            status_code=401,
        )
    return ctx, caller


def authorize_mcp_operation(
    operation: OperationType,
    *,
    remote_transport_active: bool = False,
    session_id: Optional[str] = None,
) -> Any:
    """Enforce centralized RBAC and session-scope checks against verified identity."""
    ctx, caller = resolve_verified_caller(
        remote_transport_active=remote_transport_active,
    )
    if ctx is not None:
        if operation.value not in caller.scopes and "*" not in caller.scopes:
            raise AuthError(
                f"Token subject '{caller.principal_id}' lacks required scope '{operation.value}'.",
                status_code=403,
            )
        if session_id is not None and not ctx.can_access_session(str(session_id)):
            raise AuthError(
                f"Caller '{caller.principal_id}' is not authorized for session '{session_id}'.",
                status_code=403,
            )
    return caller


def authorize_session_access(
    session_id: str,
    *,
    remote_transport_active: bool = False,
) -> Any:
    """Verify caller identity is authorized to access the given session_id."""
    ctx, caller = resolve_verified_caller(
        remote_transport_active=remote_transport_active,
    )
    if ctx is not None and not ctx.can_access_session(str(session_id)):
        raise AuthError(
            f"Caller '{caller.principal_id}' is not authorized for session '{session_id}'.",
            status_code=403,
        )
    return caller


def require_operation(
    operation: OperationType,
    *,
    remote_transport_active: bool = False,
    session_id: Optional[str] = None,
) -> Any:
    """Enforce per-tool RBAC and optional session scope against verified identity."""
    return authorize_mcp_operation(
        operation,
        remote_transport_active=remote_transport_active,
        session_id=session_id,
    )


@dataclass(frozen=True)
class AuthContext:
    """Verified caller identity and granted permission scopes."""

    subject: str
    scopes: FrozenSet[str]
    transport: str = "http"
    client_ip: str = "127.0.0.1"
    mtls_fingerprint: Optional[str] = None
    auth_method: str = "hmac_bearer"
    principal_type: str = "agent"
    allowed_sessions: Optional[FrozenSet[str]] = None

    def has_scope(self, operation: OperationType) -> bool:
        return operation.value in self.scopes or "*" in self.scopes

    def can_access_session(self, session_id: str) -> bool:
        return self.allowed_sessions is None or str(session_id) in self.allowed_sessions

    def to_caller_identity(self) -> Any:
        """Convert verified transport AuthContext into an immutable CallerIdentity."""
        from ether.schemas.power import (
            CallerIdentity,
            InterfaceType,
            PrincipalType,
            TrustSource,
        )

        if self.transport == "stdio":
            is_unverified = self.auth_method == "unverified"
            return CallerIdentity(
                principal_id=self.subject,
                principal_type=PrincipalType.AGENT,
                interface=InterfaceType.MCP_STDIO,
                trust_source=TrustSource.UNVERIFIED if is_unverified else TrustSource.LOCAL_STDIO,
                authenticated=not is_unverified,
                scopes=tuple(sorted(self.scopes)),
            )

        trust_map = {
            "static_admin_token": TrustSource.STATIC_ADMIN_TOKEN,
            "hmac_bearer": TrustSource.HMAC_BEARER,
            "mtls": TrustSource.MTLS,
        }
        trust_source = trust_map.get(self.auth_method, TrustSource.UNVERIFIED)
        try:
            ptype = PrincipalType(self.principal_type)
        except ValueError:
            ptype = PrincipalType.AGENT
        return CallerIdentity(
            principal_id=self.subject,
            principal_type=ptype,
            interface=InterfaceType.MCP_HTTP,
            trust_source=trust_source,
            authenticated=True,
            scopes=tuple(sorted(self.scopes)),
            client_ip=self.client_ip,
            mtls_fingerprint=self.mtls_fingerprint,
        )


class AuthError(PermissionError):
    """Base authentication/authorization failure with HTTP status code."""

    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


class LeakyBucketRateLimiter:
    """Per-IP sliding-window / leaky-bucket brute-force defense."""

    def __init__(self, capacity: int = 60, refill_per_sec: float = 2.0) -> None:
        self.capacity = float(capacity)
        self.refill_per_sec = refill_per_sec
        self._buckets: dict[str, tuple[float, float]] = defaultdict(
            lambda: (self.capacity, time.monotonic())
        )

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        tokens, last_ts = self._buckets[client_ip]
        tokens = min(self.capacity, tokens + (now - last_ts) * self.refill_per_sec)
        if tokens < 1.0:
            self._buckets[client_ip] = (tokens, now)
            return False
        self._buckets[client_ip] = (tokens - 1.0, now)
        return True


class SecurityMiddleware:
    """Unified MCP transport authentication, RBAC scoping, CORS, rate-limiting, and mTLS."""

    def __init__(
        self,
        signing_secret: str | bytes,
        previous_secrets: Sequence[str | bytes] = (),
        allowed_origins: Sequence[str] = (),
        trusted_mtls_fingerprints: Sequence[str] = (),
        require_mtls: bool = False,
        rate_limiter: Optional[LeakyBucketRateLimiter] = None,
        static_admin_token: Optional[str] = None,
        allow_static_admin: bool = True,
        static_admin_scopes: Optional[Iterable[OperationType | str]] = None,
        static_admin_allowed_sessions: Optional[Iterable[str]] = None,
        previous_static_admin_tokens: Sequence[str] = (),
    ) -> None:
        self._secrets: list[bytes] = [
            s.encode("utf-8") if isinstance(s, str) else s
            for s in (signing_secret, *previous_secrets)
        ]
        self.allowed_origins = set(allowed_origins)
        self.trusted_mtls_fingerprints = {fp.lower() for fp in trusted_mtls_fingerprints}
        self.require_mtls = require_mtls
        self.rate_limiter = rate_limiter or LeakyBucketRateLimiter()
        self.allow_static_admin = allow_static_admin
        self.static_admin_token = static_admin_token if allow_static_admin else None
        self._static_admin_tokens: list[str] = []
        if allow_static_admin and static_admin_token:
            self._static_admin_tokens.append(static_admin_token)
            if previous_static_admin_tokens:
                self._static_admin_tokens.extend(
                    str(tok) for tok in previous_static_admin_tokens if tok
                )
            else:
                primary_secret_str = (
                    signing_secret.decode("utf-8", errors="ignore")
                    if isinstance(signing_secret, bytes)
                    else signing_secret
                )
                if static_admin_token == primary_secret_str:
                    for prev in previous_secrets:
                        prev_str = (
                            prev.decode("utf-8", errors="ignore")
                            if isinstance(prev, bytes)
                            else prev
                        )
                        if prev_str:
                            self._static_admin_tokens.append(prev_str)
        if static_admin_scopes is not None:
            self.static_admin_scopes: FrozenSet[str] = frozenset(
                s.value if isinstance(s, OperationType) else str(s) for s in static_admin_scopes
            )
        else:
            self.static_admin_scopes = ALL_SCOPES
        self.static_admin_allowed_sessions: Optional[FrozenSet[str]] = (
            frozenset(str(s) for s in static_admin_allowed_sessions)
            if static_admin_allowed_sessions is not None
            else None
        )

    def rotate_secret(
        self,
        new_signing_secret: str | bytes,
        *,
        new_static_admin_token: Optional[str] = None,
        keep_previous: int = 1,
    ) -> None:
        """Rotate signing secret and static admin token consistently with grace window."""
        keep = max(0, keep_previous)
        old_primary = self._secrets[0]
        new_secret_bytes = (
            new_signing_secret.encode("utf-8")
            if isinstance(new_signing_secret, str)
            else new_signing_secret
        )
        self._secrets = [new_secret_bytes, *(self._secrets[:keep] if keep else [])]

        if not self.allow_static_admin:
            return
        if new_static_admin_token is not None:
            self._static_admin_tokens = [
                new_static_admin_token,
                *(self._static_admin_tokens[:keep] if keep else []),
            ]
            self.static_admin_token = new_static_admin_token
        elif self.static_admin_token is not None:
            old_primary_str = old_primary.decode("utf-8", errors="ignore")
            if self.static_admin_token == old_primary_str:
                new_admin = (
                    new_signing_secret
                    if isinstance(new_signing_secret, str)
                    else new_signing_secret.decode("utf-8")
                )
                self._static_admin_tokens = [
                    new_admin,
                    *(self._static_admin_tokens[:keep] if keep else []),
                ]
                self.static_admin_token = new_admin

    @staticmethod
    def stdio_context(
        scopes: Iterable[str] = ALL_SCOPES,
        allowed_sessions: Optional[Iterable[str]] = None,
    ) -> AuthContext:
        """Implicit local-operator AuthContext for stdio transport."""
        return AuthContext(
            subject="local-stdio-operator",
            scopes=frozenset(scopes),
            transport="stdio",
            client_ip="127.0.0.1",
            auth_method="local_stdio",
            principal_type="agent",
            allowed_sessions=(
                frozenset(str(s) for s in allowed_sessions)
                if allowed_sessions is not None
                else None
            ),
        )

    def issue_token(
        self,
        subject: str,
        scopes: Iterable[OperationType | str],
        ttl_seconds: int = 3600,
        allowed_sessions: Optional[Iterable[str]] = None,
    ) -> str:
        """Issue an HMAC-SHA256 signed scoped bearer token."""
        scope_strs = [s.value if isinstance(s, OperationType) else str(s) for s in scopes]
        payload: dict[str, Any] = {
            "sub": subject,
            "scopes": scope_strs,
            "exp": int(time.time()) + ttl_seconds,
        }
        if allowed_sessions is not None:
            payload["allowed_sessions"] = sorted({str(s) for s in allowed_sessions})
        payload_b64 = (
            base64.urlsafe_b64encode(
                json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
            .decode("ascii")
            .rstrip("=")
        )
        sig = hmac.new(self._secrets[0], payload_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"v1.{payload_b64}.{sig_b64}"

    def _verify_hmac_token(self, token: str) -> Optional[dict[str, Any]]:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            return None
        payload_b64, sig_b64 = parts[1], parts[2]
        pad_sig = sig_b64 + "=" * (-len(sig_b64) % 4)
        try:
            provided_sig = base64.urlsafe_b64decode(pad_sig.encode("ascii"))
        except Exception:
            return None

        valid_sig = any(
            hmac.compare_digest(
                hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest(),
                provided_sig,
            )
            for secret in self._secrets
        )
        if not valid_sig:
            return None

        pad_payload = payload_b64 + "=" * (-len(payload_b64) % 4)
        try:
            payload = json.loads(
                base64.urlsafe_b64decode(pad_payload.encode("ascii")).decode("utf-8")
            )
        except Exception:
            return None

        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload

    def check_cors_origin(self, origin: Optional[str]) -> bool:
        """Validate Origin header against CORS whitelist when configured."""
        if not self.allowed_origins or not origin:
            return True
        return origin in self.allowed_origins

    async def authenticate_request(
        self,
        headers: Mapping[str, str],
        client_cert: Optional[bytes],
        operation: OperationType,
        client_ip: str = "127.0.0.1",
    ) -> AuthContext:
        """Authenticate and authorize an incoming MCP HTTP/SSE request."""
        if not self.rate_limiter.allow(client_ip):
            raise AuthError("Rate limit exceeded", status_code=429)

        norm_headers = {k.lower(): v for k, v in headers.items()}
        origin = norm_headers.get("origin")
        if not self.check_cors_origin(origin):
            raise AuthError(f"CORS origin '{origin}' not allowed", status_code=403)

        mtls_fp: Optional[str] = None
        if client_cert is not None:
            mtls_fp = hashlib.sha256(client_cert).hexdigest().lower()
            if self.trusted_mtls_fingerprints and mtls_fp not in self.trusted_mtls_fingerprints:
                raise AuthError("Untrusted mTLS client certificate", status_code=401)
        elif self.require_mtls:
            raise AuthError("mTLS client certificate required", status_code=401)

        auth_val = norm_headers.get("authorization", "").strip()
        if not auth_val.lower().startswith("bearer "):
            raise AuthError("Missing or invalid Bearer token", status_code=401)
        token = auth_val[7:].strip()

        static_match = False
        if self.allow_static_admin and self._static_admin_tokens:
            static_match = any(
                [hmac.compare_digest(token, cand) for cand in self._static_admin_tokens]
            )
        if static_match:
            ctx = AuthContext(
                subject="static-admin",
                scopes=self.static_admin_scopes,
                transport="http",
                client_ip=client_ip,
                mtls_fingerprint=mtls_fp,
                auth_method="static_admin_token",
                principal_type="integration",
                allowed_sessions=self.static_admin_allowed_sessions,
            )
        else:
            claims = self._verify_hmac_token(token)
            if claims is None:
                raise AuthError("Invalid or expired HMAC token", status_code=401)
            raw_scopes = claims.get("scopes", [])
            if not isinstance(raw_scopes, list):
                raise AuthError("Invalid scopes claim in HMAC token", status_code=401)
            raw_allowed_sessions = claims.get("allowed_sessions")
            allowed_sessions: Optional[FrozenSet[str]] = None
            if raw_allowed_sessions is not None:
                if not isinstance(raw_allowed_sessions, list):
                    raise AuthError("Invalid allowed_sessions claim in HMAC token", status_code=401)
                allowed_sessions = frozenset(str(s) for s in raw_allowed_sessions)
            ctx = AuthContext(
                subject=str(claims.get("sub", "")),
                scopes=frozenset(str(s) for s in raw_scopes),
                transport="http",
                client_ip=client_ip,
                mtls_fingerprint=mtls_fp,
                auth_method="hmac_bearer",
                principal_type=str(claims.get("principal_type", "agent")),
                allowed_sessions=allowed_sessions,
            )

        if not ctx.to_caller_identity().is_verified:
            raise AuthError("Caller identity could not be verified", status_code=401)

        if not ctx.has_scope(operation):
            raise AuthError(
                f"Insufficient scope: requires '{operation.value}'",
                status_code=403,
            )

        logger.info(
            "MCP authenticated subject=%s op=%s ip=%s",
            ctx.subject,
            operation.value,
            client_ip,
        )
        return ctx

    def wrap_asgi(
        self,
        app: Any,
        default_operation: OperationType = OperationType.GRAPH_QUERY,
    ) -> Any:
        """Wrap a Starlette/ASGI app with SecurityMiddleware enforcement."""
        middleware = self

        class _ASGIWrapper:
            async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
                if scope.get("type") == "http":
                    headers = {
                        k.decode("latin1"): v.decode("latin1") for k, v in scope.get("headers", [])
                    }
                    client = scope.get("client")
                    client_ip = client[0] if client else "127.0.0.1"
                    client_cert = scope.get("client_cert")
                    try:
                        ctx = await middleware.authenticate_request(
                            headers=headers,
                            client_cert=client_cert,
                            operation=default_operation,
                            client_ip=client_ip,
                        )
                    except AuthError as err:
                        from starlette.responses import Response

                        resp = Response(
                            content=f"Unauthorized: {err}\n"
                            if err.status_code == 401
                            else f"{err}\n",
                            status_code=err.status_code,
                            media_type="text/plain",
                            headers={"WWW-Authenticate": 'Bearer realm="ether-mcp"'}
                            if err.status_code == 401
                            else {},
                        )
                        await resp(scope, receive, send)
                        return
                    token = _CURRENT_AUTH_CONTEXT.set(ctx)
                    try:
                        await app(scope, receive, send)
                    finally:
                        _CURRENT_AUTH_CONTEXT.reset(token)
                    return
                await app(scope, receive, send)

        return _ASGIWrapper()
