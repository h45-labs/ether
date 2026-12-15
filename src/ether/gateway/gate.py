"""Validation and policy enforcement for tool actions."""

import asyncio
import ipaddress
import json
import re
from collections import deque
from enum import Enum
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Deque,
    Dict,
    FrozenSet,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from ether.common.exceptions import EtherError
from ether.gateway.network import LhostResolver, get_lhost_info
from ether.gateway.scope import (
    METADATA_HOSTNAMES,
    METADATA_IPS,
    EngagementScope,
    ScopeValidator,
)
from ether.graph.store import GraphStore
from ether.registry.assets import DEFAULT_WORDLIST_NAME, resolve_wordlist
from ether.registry.registry import ToolRegistry
from ether.schemas.base import BaseFinding
from ether.schemas.power import (
    ALL_CAPABILITIES,
    DEFAULT_RESTRICTED_CAPABILITIES,
    ActionRequest,
    ActionSource,
    AuthorizationAuditRecord,
    CallerIdentity,
    Capability,
    GateMode,
    ImmutableExecutionRequest,
    InterfaceType,
    IsolationStatus,
    PermissionGrant,
    PrincipalType,
)


def _resolve_lhost() -> Tuple[Optional[str], Optional[str]]:
    try:
        return get_lhost_info()
    except OSError:
        return None, None


BLOCKED_TARGETS = (
    METADATA_HOSTNAMES
    | METADATA_IPS
    | {
        "169.254.",  # IPv4 Link-Local / Cloud Metadata (AWS, Azure, GCP, DigitalOcean, Oracle)
        "2852039166",  # Decimal notation of 169.254.169.254
        "0xa9fea9fe",  # Hex notation of 169.254.169.254
    }
)


def _strip_token_delimiters(token: str) -> str:
    return token.strip("\"'`()<>,;{}[]")


def _destination_tokens(text: str) -> List[str]:
    """Separate option values while keeping URL schemes and IPv6 literals intact."""
    return (
        re.sub(r"(?<!\S)(--?[^\s=:,]+):(?!//)", r"\1 ", text)
        .translate(str.maketrans("=&;,", "    "))
        .split()
    )


def is_blocked_destination(text: str, allow_loopback: bool = True) -> bool:
    """Check if a string contains known restricted destinations like cloud metadata or loopback,
    routing IP/hostname checks through ScopeValidator.
    """
    if not text:
        return False
    lower_text = text.lower()
    for blocked in BLOCKED_TARGETS:
        if blocked in lower_text:
            return True

    # Tokenize input to detect embedded IP/host candidates via ScopeValidator
    tokens = _destination_tokens(lower_text)
    metadata_scope = EngagementScope(allow_loopback=allow_loopback)
    for raw_tok in tokens:
        tok = _strip_token_delimiters(raw_tok)
        if not tok:
            continue
        for pfx in ("-u", "-t", "-l", "--url", "--target", "--proxy", "--resolve"):
            if tok.startswith(pfx):
                tok = tok[len(pfx) :].lstrip("=:")
                break
        if (
            ":" in tok
            and not tok.startswith("http")
            and ScopeValidator.parse_ip(ScopeValidator.parse_host_candidate(tok)) is None
        ):
            sub_tokens = tok.split(":")
        else:
            sub_tokens = [tok]
        for sub_tok in sub_tokens:
            sub_tok = _strip_token_delimiters(sub_tok)
            if not sub_tok:
                continue
            host = ScopeValidator.parse_host_candidate(sub_tok)
            if not allow_loopback and (host == "localhost" or host.endswith(".localhost")):
                return True
            if (
                ScopeValidator.parse_ip(host) is not None
                or host in METADATA_HOSTNAMES
                or host == "nip.io"
                or host.endswith(".nip.io")
                or host == "localtest.me"
                or host.endswith(".localtest.me")
            ):
                verdict = ScopeValidator.is_in_scope(
                    sub_tok, metadata_scope, policy_is_unrestricted=False
                )
                if not verdict.allowed:
                    return True

    return False


class GatePolicy(str, Enum):
    """Policy mode governing gateway enforcement."""

    SAFE = "safe"  # Strict: blocks metadata, enforces CIDR, user shell only
    UNRESTRICTED = (
        "unrestricted"  # Unrestricted: allows any destination, autonomous shell, raw execution
    )


class ActionValidationError(EtherError):
    """Raised when an ActionRequest fails validation."""

    pass


_AUDIT_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[^\s,;]+"), "Bearer [REDACTED]"),
    ("hmac_token", re.compile(r"\bv1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "v1.[REDACTED]"),
    ("ether_env", re.compile(r"\bETHER_[A-Z0-9_]+=[^\s]+"), "ETHER_VAR=[REDACTED]"),
    (
        "sensitive_flag",
        re.compile(r"(?i)(--?(?:password|passwd|token|secret|api[-_]?key|auth))(?:=|\s+)([^\s]+)"),
        r"\1=[REDACTED]",
    ),
    (
        "auth_header",
        re.compile(r"(?i)(authorization\s*:\s*)([^\r\n,;]+)"),
        r"\1[REDACTED]",
    ),
)

_MCP_SCOPE_TO_CAPABILITIES: Dict[str, frozenset[Capability]] = {
    "telemetry:read": frozenset({Capability.DISCOVERY, Capability.READ}),
    "graph:query": frozenset({Capability.DISCOVERY, Capability.READ}),
    "tool:execute": frozenset({Capability.EXECUTE, Capability.EVIDENCE_ADD}),
    "session:mutate": frozenset({Capability.SEAL, Capability.EXPORT, Capability.EVIDENCE_ADD}),
}


def redact_audit_text(text: str) -> Tuple[str, Tuple[str, ...]]:
    """Redact credentials, tokens, and sensitive flag values from audit text."""
    if not text:
        return "", ()
    redacted_categories: List[str] = []
    result = text
    for category, pattern, replacement in _AUDIT_SECRET_PATTERNS:
        new_result, count = pattern.subn(replacement, result)
        if count > 0:
            redacted_categories.append(category)
            result = new_result
    return result, tuple(redacted_categories)


def validate_argument_vector(args: Sequence[Any]) -> Tuple[str, ...]:
    """Validate an argument sequence while preserving exact element boundaries."""
    validated: List[str] = []
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            raise ActionValidationError(
                f"Argument at index {idx} must be a string, got {type(item).__name__}."
            )
        if "\x00" in item or "\r" in item or "\n" in item:
            raise ActionValidationError(
                f"Argument at index {idx} contains disallowed control characters (NUL/CR/LF)."
            )
        validated.append(item)
    return tuple(validated)


class ActionGateway:
    """The validation and policy layer for Power Mode.

    Ensures that any ActionRequest is legitimate, targets valid entities,
    and respects the tool's input contract before execution.
    """

    POLICY_VERSION = "m1.5-v1"

    def __init__(
        self,
        registry: ToolRegistry,
        store: Optional[GraphStore] = None,
        allowed_cidrs: Optional[List[str]] = None,
        policy: GatePolicy = GatePolicy.SAFE,
        scope: Optional[EngagementScope] = None,
        settings: Optional[Any] = None,
        gate_mode: Optional[GateMode] = None,
        deployment_grant: Optional[PermissionGrant] = None,
        policy_version: str = POLICY_VERSION,
        lhost_resolver: Optional[Callable[[], Tuple[Optional[str], Optional[str]]]] = None,
    ):
        self.registry = registry
        self.store = store
        self.settings = settings
        self.policy = policy
        self.gate_mode = gate_mode or (
            GateMode.OPERATOR if policy == GatePolicy.UNRESTRICTED else GateMode.RESTRICTED
        )
        self.isolation_verified = False
        self.policy_version = policy_version
        self._explicit_deployment_grant = deployment_grant
        self._lhost_resolver: Callable[[], Tuple[Optional[str], Optional[str]]] = (
            lhost_resolver if lhost_resolver is not None else LhostResolver()
        )
        self._audit_log: Deque[AuthorizationAuditRecord] = deque(maxlen=1000)
        self._session_request_counts: Dict[str, int] = {}
        if scope is not None:
            self.scope = scope
        elif settings is not None:
            gw_cfg = getattr(settings, "gateway", None)
            self.scope = EngagementScope(
                allow_loopback=getattr(gw_cfg, "allow_loopback", False),
                allow_metadata=getattr(gw_cfg, "allow_metadata", False),
                allow_link_local=getattr(gw_cfg, "allow_link_local", False),
            )
        else:
            self.scope = EngagementScope()
        self._allowed_cidrs: Optional[List[Any]] = None
        effective_cidrs = (
            allowed_cidrs if allowed_cidrs is not None else (self.scope.allowed_cidrs or None)
        )
        if effective_cidrs:
            self.set_allowed_cidrs(effective_cidrs)

    def get_isolation_status(self) -> IsolationStatus:
        """Report validation mode, supervision state, and isolation verification independently."""
        return IsolationStatus(
            validation_mode=self.gate_mode,
            supervision_active=True,
            isolation_verified=self.isolation_verified,
            isolation_reason="verified" if self.isolation_verified else "unverified",
        )

    def get_audit_records(self) -> List[AuthorizationAuditRecord]:
        """Return recorded authorization decisions (oldest to newest)."""
        return list(self._audit_log)

    def _record_audit(
        self,
        *,
        caller: CallerIdentity,
        operation: Capability,
        allowed: bool,
        reason: str,
        validation_passed: bool,
        tool_name: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> AuthorizationAuditRecord:
        safe_reason, redacted_fields = redact_audit_text(reason)
        record = AuthorizationAuditRecord(
            correlation_id=caller.correlation_id,
            principal_id=caller.principal_id,
            principal_type=caller.principal_type,
            interface=caller.interface,
            trust_source=caller.trust_source,
            delegator_id=caller.delegation.delegator_id if caller.delegation else None,
            operation=operation,
            tool_name=tool_name
            if tool_name and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", tool_name)
            else None,
            session_id=session_id,
            policy_version=self.policy_version,
            gate_mode=self.gate_mode,
            allowed=allowed,
            reason=safe_reason if allowed else "authorization denied",
            validation_passed=validation_passed,
            supervision_active=True,
            isolation_verified=self.isolation_verified,
            redacted_fields=redacted_fields,
        )
        self._audit_log.append(record)
        return record

    def _deployment_grant(self) -> PermissionGrant:
        base_ops = (
            ALL_CAPABILITIES
            if self.policy == GatePolicy.UNRESTRICTED
            else DEFAULT_RESTRICTED_CAPABILITIES | {Capability.SHELL}
        )
        base = PermissionGrant(
            operations=base_ops,
            allowed_cidrs=tuple(self.scope.allowed_cidrs) if self.policy == GatePolicy.SAFE else (),
            allow_shell=True,
            allow_unrestricted_mode=self.policy == GatePolicy.UNRESTRICTED,
        )
        if self._explicit_deployment_grant is not None:
            return base.intersect(self._explicit_deployment_grant)
        return base

    @staticmethod
    def derive_caller_grant(caller: CallerIdentity) -> PermissionGrant:
        """Derive a caller's permission ceiling from verified identity attributes only."""
        if not caller.is_verified:
            return PermissionGrant(
                operations=frozenset(),
                allow_shell=False,
                allow_unrestricted_mode=False,
            )

        if caller.is_human_direct and not caller.is_remote:
            base_ops = DEFAULT_RESTRICTED_CAPABILITIES | {Capability.ADMIN, Capability.SHELL}
            allow_shell = True
            allow_unrestricted = True
        else:
            base_ops = DEFAULT_RESTRICTED_CAPABILITIES
            allow_shell = False
            allow_unrestricted = False

        if caller.scopes or caller.is_remote:
            scoped_ops: set[Capability] = set()
            for scope_str in caller.scopes:
                if scope_str == "*":
                    scoped_ops.update(DEFAULT_RESTRICTED_CAPABILITIES | {Capability.ADMIN})
                elif scope_str in _MCP_SCOPE_TO_CAPABILITIES:
                    scoped_ops.update(_MCP_SCOPE_TO_CAPABILITIES[scope_str])
            effective_ops = base_ops & frozenset(scoped_ops)
        else:
            effective_ops = base_ops

        return PermissionGrant(
            operations=effective_ops,
            allow_shell=allow_shell and (Capability.SHELL in effective_ops),
            allow_unrestricted_mode=allow_unrestricted,
        )

    def derive_effective_grant(
        self,
        caller: CallerIdentity,
        *,
        session_id: Optional[str] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> PermissionGrant:
        """Compute the non-widening intersection of deployment, caller, session, and request grants."""
        effective = self._deployment_grant().intersect(self.derive_caller_grant(caller))
        if session_grant is not None:
            effective = effective.intersect(session_grant)
        if request_grant is not None:
            effective = effective.intersect(request_grant)
        if session_id and effective.allowed_sessions is not None:
            if session_id not in effective.allowed_sessions:
                return PermissionGrant(
                    operations=frozenset(),
                    allowed_sessions=effective.allowed_sessions,
                    allow_shell=False,
                    allow_unrestricted_mode=False,
                )
        return effective

    @staticmethod
    def _validate_paths_against_grant(
        paths: Sequence[Union[str, Path]],
        allowed_paths: Optional[FrozenSet[str]],
    ) -> None:
        """Enforce non-widening allowed_paths ceiling without following symlinks."""
        if allowed_paths is None:
            return
        if not allowed_paths:
            raise ActionValidationError("No allowed_paths configured for file access.")
        roots = [Path(r).resolve(strict=False) for r in allowed_paths]
        for raw in paths:
            candidate = Path(raw)
            cur = candidate
            while True:
                if cur.is_symlink():
                    raise ActionValidationError(f"Symlink path component '{cur}' is not permitted.")
                parent = cur.parent
                if parent == cur:
                    break
                if cur.name in ("tmp", "var", "home", "Users") and parent == Path("/"):
                    break
                cur = parent
            resolved = candidate.resolve(strict=False)
            if not any(resolved == root or root in resolved.parents for root in roots):
                raise ActionValidationError(f"Path '{raw}' is outside allowed_paths ceiling.")

    def _check_quotas(
        self,
        effective_grant: PermissionGrant,
        *,
        session_id: Optional[str],
        requested_timeout_seconds: Optional[float] = None,
        requested_output_bytes: Optional[int] = None,
        active_jobs_count: Optional[int] = None,
        require_timeout_if_bounded: bool = False,
    ) -> None:
        """Validate execution and resource quotas against effective_grant ceilings."""
        if effective_grant.max_timeout_seconds is not None:
            if (require_timeout_if_bounded and requested_timeout_seconds is None) or (
                requested_timeout_seconds is not None
                and requested_timeout_seconds > effective_grant.max_timeout_seconds
            ):
                raise ActionValidationError(
                    f"Requested timeout {requested_timeout_seconds}s exceeds ceiling "
                    f"{effective_grant.max_timeout_seconds}s."
                )
        if (
            effective_grant.max_output_bytes is not None
            and requested_output_bytes is not None
            and requested_output_bytes > effective_grant.max_output_bytes
        ):
            raise ActionValidationError(
                f"Requested output size {requested_output_bytes} exceeds ceiling "
                f"{effective_grant.max_output_bytes} bytes."
            )
        if (
            effective_grant.max_concurrent_jobs is not None
            and active_jobs_count is not None
            and active_jobs_count >= effective_grant.max_concurrent_jobs
        ):
            raise ActionValidationError(
                f"Active jobs {active_jobs_count} reached concurrency ceiling "
                f"{effective_grant.max_concurrent_jobs}."
            )
        if effective_grant.max_requests_per_session is not None:
            if not session_id:
                raise ActionValidationError(
                    "Session ID required to enforce per-session request quota."
                )
            used = self._session_request_counts.get(session_id, 0)
            if used >= effective_grant.max_requests_per_session:
                raise ActionValidationError(
                    f"Session '{session_id}' exceeded request quota "
                    f"({effective_grant.max_requests_per_session})."
                )

    def _consume_session_quota(self, session_id: Optional[str]) -> None:
        if session_id:
            self._session_request_counts[session_id] = (
                self._session_request_counts.get(session_id, 0) + 1
            )

    async def authorize_operation(
        self,
        *,
        caller: Optional[CallerIdentity],
        operation: Capability,
        session_id: Optional[str] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
        requested_gate_mode: Optional[GateMode] = None,
        tool_name: Optional[str] = None,
        target: Optional[str] = None,
        paths: Sequence[Union[str, Path]] = (),
        requested_timeout_seconds: Optional[float] = None,
        requested_output_bytes: Optional[int] = None,
        active_jobs_count: Optional[int] = None,
        record_quota_usage: bool = True,
    ) -> Tuple[PermissionGrant, AuthorizationAuditRecord]:
        """Authorize any capability boundary (read, discovery, evidence, export, seal, admin, execute)."""
        audit_caller = caller or CallerIdentity.unverified(
            principal_id="missing-caller",
            interface=InterfaceType.INTERNAL,
            principal_type=PrincipalType.AGENT,
        )

        def _fail(msg: str) -> ActionValidationError:
            self._record_audit(
                caller=audit_caller,
                operation=operation,
                allowed=False,
                reason=msg,
                validation_passed=False,
                tool_name=tool_name,
                session_id=session_id,
            )
            return ActionValidationError(msg)

        if (
            self.gate_mode == GateMode.ISOLATED or requested_gate_mode == GateMode.ISOLATED
        ) and not self.isolation_verified:
            raise _fail("Isolated execution mode is unavailable until independently verified.")

        if caller is None:
            raise _fail("Missing verified caller identity.")
        if not caller.is_verified:
            if caller.is_remote:
                raise _fail("Unauthenticated or local-trust remote request rejected.")
            raise _fail("Unverified or unauthenticated caller identity.")

        effective_grant = self.derive_effective_grant(
            caller,
            session_id=session_id,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        if (
            self.policy == GatePolicy.UNRESTRICTED
            or self.gate_mode == GateMode.OPERATOR
            or requested_gate_mode == GateMode.OPERATOR
        ) and not effective_grant.allow_unrestricted_mode:
            raise _fail(
                f"Caller '{caller.principal_id}' is not authorized for operator/unrestricted mode."
            )

        if operation not in effective_grant.operations:
            raise _fail(f"Caller '{caller.principal_id}' lacks capability '{operation.value}'.")
        if effective_grant.allowed_sessions is not None and (
            not session_id or session_id not in effective_grant.allowed_sessions
        ):
            raise _fail(f"Session '{session_id}' is outside caller's authorized session ceiling.")
        if (
            tool_name is not None
            and effective_grant.allowed_tools is not None
            and tool_name not in effective_grant.allowed_tools
        ):
            raise _fail(f"Tool '{tool_name}' is outside caller's authorized tool ceiling.")

        if target is not None:
            if (
                effective_grant.allowed_destinations is not None
                and target not in effective_grant.allowed_destinations
            ):
                raise _fail("Destination outside permission ceiling.")
            if effective_grant.allowed_cidrs:
                verdict = await ScopeValidator.check_destination(
                    str(target),
                    scope=EngagementScope(allowed_cidrs=list(effective_grant.allowed_cidrs)),
                )
                if not verdict.allowed:
                    raise _fail(f"Destination outside permission CIDR ceiling ({verdict.reason}).")

        if paths:
            try:
                self._validate_paths_against_grant(paths, effective_grant.allowed_paths)
            except ActionValidationError as exc:
                raise _fail(str(exc)) from exc

        try:
            self._check_quotas(
                effective_grant,
                session_id=session_id,
                requested_timeout_seconds=requested_timeout_seconds,
                requested_output_bytes=requested_output_bytes,
                active_jobs_count=active_jobs_count,
                require_timeout_if_bounded=False,
            )
        except ActionValidationError as exc:
            raise _fail(str(exc)) from exc

        if record_quota_usage and effective_grant.max_requests_per_session is not None:
            self._consume_session_quota(session_id)

        record = self._record_audit(
            caller=caller,
            operation=operation,
            allowed=True,
            reason="authorized",
            validation_passed=True,
            tool_name=tool_name,
            session_id=session_id,
        )
        return effective_grant, record

    def preflight_verify(
        self,
        tool_name: str,
        target: str,
        flags: str = "",
    ):
        """Run preflight verification checks (binary availability, URL schemes, wordlists, and security gating)."""
        from ether.gateway.preflight import PreflightVerifier

        verifier = PreflightVerifier(
            registry=self.registry,
            policy=self.policy,
            scope=self.scope,
        )
        return verifier.verify(tool_name=tool_name, target=target, flags=flags)

    @staticmethod
    def _target_from_pik(pik: Dict[str, Any]) -> str:
        for key in ("url", "ip", "host_ip", "domain", "cidr", "target"):
            if pik.get(key):
                return str(pik[key])
        return ""

    async def _resolve_entity_target_str(self, action: ActionRequest) -> str:
        """Resolve an ActionRequest's target_entity_id to its underlying target string."""
        if action.target_entity_id and self.store:
            node = await self.store.get_node(str(action.session_id), action.target_entity_id)
            if node:
                pik = node.get("pik")
                if not isinstance(pik, dict):
                    try:
                        pik = json.loads(node.get("pik_json") or "{}")
                    except (TypeError, ValueError):
                        pik = {}
                if isinstance(pik, dict):
                    target = self._target_from_pik(pik)
                    if target:
                        return target
        return str(action.target_entity_id or action.params.get("target") or "")

    async def verify_action(
        self,
        action: ActionRequest,
        *,
        target_finding: Optional[BaseFinding] = None,
        session_grant: Optional[PermissionGrant] = None,
    ):
        """Validate an action request returning a structured PreflightReport rather than raising exceptions."""
        from ether.gateway.preflight import PreflightIssue, PreflightVerifier

        flags_val = action.params.get("flags") or ""
        if isinstance(flags_val, list):
            flags_val = " ".join(str(f) for f in flags_val)
        if target_finding is None:
            target_str = await self._resolve_entity_target_str(action)
        else:
            target_str = self._target_from_pik(target_finding.pik)
            target_types = PreflightVerifier(registry=self.registry).get_tool_target_types(
                action.tool_name
            )
            if "url" in target_types and not target_types.intersection({"ip", "cidr"}):
                tool = self.registry.get_tool(action.tool_name)
                if tool and tool.get("adapter"):
                    target_str = tool["adapter"].extract_url(target_finding) or target_str
        report = await asyncio.to_thread(
            self.preflight_verify,
            tool_name=action.tool_name,
            target=target_str,
            flags=flags_val,
        )

        try:
            if target_finding is None:
                await self.validate_action(action, session_grant=session_grant)
            else:
                await self.validate_action(
                    action, target_finding=target_finding, session_grant=session_grant
                )
        except ActionValidationError as e:
            report.issues.append(
                PreflightIssue(
                    category="security",
                    severity="error",
                    title="Action validation error",
                    description=str(e),
                    remediation_hint="Ensure target and parameters comply with policy and CIDR scope.",
                )
            )

        return report

    if TYPE_CHECKING:
        from ether.core.session import CommandRunner

    def create_session(
        self,
        command_runner: Optional["CommandRunner"] = None,
        user_env: Optional[Dict[str, str]] = None,
        user_shell: Optional[str] = None,
    ):
        """Factory creating an ExecutionSession governed by this ActionGateway and its configured policies."""
        from ether.core.executor import Executor
        from ether.core.session import ExecutionSession

        if not self.store:
            raise ValueError(
                "ActionGateway requires a configured GraphStore to spawn an ExecutionSession."
            )

        runner = command_runner or Executor(store=self.store, settings=self.settings)
        data_dir = getattr(
            getattr(getattr(self.store, "_settings", None), "paths", None), "data_dir", None
        )
        return ExecutionSession(
            store=self.store,
            gateway=self,
            registry=self.registry,
            command_runner=runner,
            data_dir=data_dir,
            user_env=user_env,
            user_shell=user_shell,
        )

    def set_allowed_cidrs(self, allowed_cidrs: Optional[List[str]]) -> None:
        """Configure declarative CIDR scope boundaries for engagements."""
        if not allowed_cidrs:
            self._allowed_cidrs = None
            self.scope.allowed_cidrs = []
        else:
            cleaned = [c.strip() for c in allowed_cidrs if c.strip()]
            self._allowed_cidrs = [ipaddress.ip_network(c, strict=False) for c in cleaned]
            self.scope.allowed_cidrs = cleaned

    def validate_target_scope(self, text_or_ip: str) -> bool:
        """Ensure any target IPs in text belong to the authorized engagement CIDR scope via ScopeValidator.

        Returns True if within scope (or if no scope restrictions are configured).
        """
        if not self._allowed_cidrs or not text_or_ip:
            return True

        cidr_scope = EngagementScope(
            allowed_cidrs=list(self.scope.allowed_cidrs),
            allowed_domains=list(self.scope.allowed_domains),
            allow_loopback=True,
            allow_metadata=True,
            allow_link_local=True,
        )
        tokens = _destination_tokens(text_or_ip)
        for raw_tok in tokens:
            tok = _strip_token_delimiters(raw_tok)
            if not tok:
                continue
            host = ScopeValidator.parse_host_candidate(tok)
            if ScopeValidator.parse_ip(host) is not None:
                verdict = ScopeValidator.is_in_scope(tok, cidr_scope, policy_is_unrestricted=False)
                if not verdict.allowed:
                    return False
        return True

    @staticmethod
    def infer_target_finding(target: str) -> BaseFinding:
        """Infer the typed BaseFinding entity from a raw target string."""
        from ether.registry.target_inference import infer_target_finding

        return infer_target_finding(target)

    @staticmethod
    def resolve_entity_variables(
        pik: Optional[Dict[str, Any]] = None,
        lhost_resolver: Optional[Callable[[], Tuple[Optional[str], Optional[str]]]] = None,
    ) -> Dict[str, Any]:
        """Extract standard investigation variables ($TARGET, $PORT, $SERVICE, $PROTOCOL, $LHOST, $IFACE)."""
        resolved: Dict[str, Any] = {}
        if pik:
            target = pik.get("ip") or pik.get("domain") or pik.get("host_ip")
            if target:
                resolved["TARGET"] = target
            if "port" in pik:
                resolved["PORT"] = pik["port"]
            if "service" in pik:
                resolved["SERVICE"] = pik["service"]
            if "protocol" in pik:
                resolved["PROTOCOL"] = pik["protocol"]

        resolver = lhost_resolver or _resolve_lhost
        try:
            ip, iface = resolver()
            if ip:
                resolved["LHOST"] = ip
            if iface:
                resolved["IFACE"] = iface
        except OSError:
            # An unavailable optional resolver supplies no substitution.
            resolved.pop("LHOST", None)
            resolved.pop("IFACE", None)

        resolved["WORDLIST"] = str(resolve_wordlist(DEFAULT_WORDLIST_NAME))
        return resolved

    def resolve_variables(self, pik: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Resolve entity variables using this gateway instance's isolated LHOST resolver."""
        return self.resolve_entity_variables(pik=pik, lhost_resolver=self._lhost_resolver)

    @staticmethod
    def interpolate_variables(text: str, variables: Dict[str, Any]) -> str:
        """Replace $VAR placeholders in command text with resolved values."""
        for var_name, val in variables.items():
            placeholder = f"${var_name}"
            if placeholder in text:
                text = text.replace(placeholder, str(val))
        return text

    def validate_adapter_extra_args(self, tool_name: str, extra_args: Sequence[str]) -> None:
        """Validate adapter-added framing arguments against manifest [flags].allowed under SAFE policy."""
        from ether.gateway.flags import FlagFirewall, FlagFirewallError

        tool_data = self.registry.get_tool(tool_name)
        tool_manifest = tool_data.get("manifest") if isinstance(tool_data, dict) else None
        flags_cfg = getattr(tool_manifest, "flags", None) if tool_manifest is not None else None
        raw_allowed = getattr(flags_cfg, "allowed", None) if flags_cfg is not None else None
        if not isinstance(raw_allowed, (list, tuple, set, frozenset)):
            raise PermissionError(
                f"Adapter '{tool_name}' introduced unauthorized extra arguments without a manifest [flags].allowed contract."
            )
        try:
            FlagFirewall(registry=self.registry).validate_arguments(
                tool_name, list(extra_args), GatePolicy.SAFE
            )
        except FlagFirewallError as exc:
            raise PermissionError(
                f"Adapter '{tool_name}' introduced unauthorized extra arguments: {exc}"
            ) from exc

    async def authorize_request(
        self,
        request: ImmutableExecutionRequest,
        *,
        session_grant: Optional[PermissionGrant] = None,
        target_finding: Optional[BaseFinding] = None,
        active_jobs_count: Optional[int] = None,
    ) -> Tuple[PermissionGrant, AuthorizationAuditRecord]:
        """Authorize an ImmutableExecutionRequest and return the effective grant and audit record."""
        if (
            request.constraints.requested_gate_mode == GateMode.ISOLATED
            and not self.isolation_verified
        ):
            err_msg = "Isolated execution mode is unavailable until independently verified."
            self._record_audit(
                caller=request.caller,
                operation=request.operation,
                allowed=False,
                reason=err_msg,
                validation_passed=False,
                tool_name=request.tool_name,
                session_id=str(request.session_id),
            )
            raise ActionValidationError(err_msg)

        effective_grant = self.derive_effective_grant(
            request.caller,
            session_id=str(request.session_id),
            session_grant=session_grant,
            request_grant=request.constraints.requested_grant,
        )

        if (
            request.constraints.requested_gate_mode == GateMode.OPERATOR
            and not effective_grant.allow_unrestricted_mode
        ):
            err_msg = "Operator mode requested without authorized local operator grant."
            self._record_audit(
                caller=request.caller,
                operation=request.operation,
                allowed=False,
                reason=err_msg,
                validation_passed=False,
                tool_name=request.tool_name,
                session_id=str(request.session_id),
            )
            raise ActionValidationError(err_msg)

        try:
            validated_args = validate_argument_vector(request.args)
        except ActionValidationError as exc:
            self._record_audit(
                caller=request.caller,
                operation=request.operation,
                allowed=False,
                reason=str(exc),
                validation_passed=False,
                tool_name=request.tool_name,
                session_id=str(request.session_id),
            )
            raise

        params: Dict[str, Any] = {"flags": list(validated_args)}
        if request.target:
            params["target"] = request.target

        action = ActionRequest(
            action_id=request.request_id,
            session_id=request.session_id,
            tool_name=request.tool_name,
            target_entity_id=request.target_entity_id,
            params=params,
            triggered_by=(
                ActionSource.USER if request.caller.is_human_direct else ActionSource.AGENT
            ),
            is_explicit_shell=request.constraints.allow_shell,
            timeout_seconds=request.constraints.timeout_seconds,
            caller=request.caller,
            authorized_args=validated_args,
            correlation_id=request.caller.correlation_id,
            operation=request.operation,
            requested_grant=request.constraints.requested_grant,
            output_preference=request.output_preference,
        )
        await self.validate_action(
            action,
            target_finding=target_finding,
            session_grant=session_grant,
            active_jobs_count=active_jobs_count,
        )
        return effective_grant, self._audit_log[-1]

    async def validate_action(
        self,
        action: ActionRequest,
        *,
        target_finding: Optional[BaseFinding] = None,
        session_grant: Optional[PermissionGrant] = None,
        active_jobs_count: Optional[int] = None,
    ) -> bool:
        """Validate an action request against caller trust, policy ceilings, registry, and store state.

        Raises:
            ActionValidationError: If validation fails.
        """
        audit_caller = action.caller or CallerIdentity.unverified(
            principal_id="missing-caller",
            interface=InterfaceType.INTERNAL,
            principal_type=(
                PrincipalType.HUMAN
                if action.triggered_by == ActionSource.USER
                else PrincipalType.AGENT
            ),
            correlation_id=action.correlation_id,
        )

        def _fail(msg: str) -> ActionValidationError:
            self._record_audit(
                caller=audit_caller,
                operation=action.operation,
                allowed=False,
                reason=msg,
                validation_passed=False,
                tool_name=action.tool_name,
                session_id=str(action.session_id),
            )
            return ActionValidationError(msg)

        if self.gate_mode == GateMode.ISOLATED and not self.isolation_verified:
            raise _fail("Isolated execution mode is unavailable until independently verified.")

        if action.caller is None:
            raise _fail("Missing verified caller identity.")
        if action.operation != Capability.EXECUTE:
            raise _fail("Execution requires the execute operation.")
        if not action.caller.is_verified:
            if action.caller.is_remote:
                raise _fail("Unauthenticated or local-trust remote request rejected.")
            raise _fail("Unverified or unauthenticated caller identity.")
        effective_grant = self.derive_effective_grant(
            action.caller,
            session_id=str(action.session_id),
            session_grant=session_grant,
            request_grant=action.requested_grant,
        )
        if (
            self.policy == GatePolicy.UNRESTRICTED or self.gate_mode == GateMode.OPERATOR
        ) and not effective_grant.allow_unrestricted_mode:
            raise _fail(
                f"Caller '{action.caller.principal_id}' is not authorized for operator/unrestricted mode."
            )
        if action.operation not in effective_grant.operations:
            raise _fail(
                f"Caller '{action.caller.principal_id}' lacks capability '{action.operation.value}'."
            )
        if (
            effective_grant.allowed_tools is not None
            and action.tool_name not in effective_grant.allowed_tools
        ):
            raise _fail(f"Tool '{action.tool_name}' is outside caller's authorized tool ceiling.")
        if (
            effective_grant.allowed_sessions is not None
            and str(action.session_id) not in effective_grant.allowed_sessions
        ):
            raise _fail(
                f"Session '{action.session_id}' is outside caller's authorized session ceiling."
            )
        requested_output_bytes = (
            action.output_preference.max_bytes if action.output_preference is not None else None
        )
        try:
            self._check_quotas(
                effective_grant,
                session_id=str(action.session_id),
                requested_timeout_seconds=action.timeout_seconds,
                requested_output_bytes=requested_output_bytes,
                active_jobs_count=active_jobs_count,
                require_timeout_if_bounded=True,
            )
        except ActionValidationError as quota_err:
            raise _fail(str(quota_err)) from quota_err
        # 1. Normalize flags and enforce metacharacter + destination/scope checks
        flags_val = action.params.get("flags", "") if action.params else ""
        flags_seq: Optional[Tuple[str, ...]] = None
        if action.authorized_args is not None:
            if (
                not isinstance(flags_val, (list, tuple))
                or tuple(flags_val) != action.authorized_args
            ):
                raise _fail("Arguments changed after authorization.")
            try:
                flags_seq = validate_argument_vector(action.authorized_args)
            except ActionValidationError as arg_err:
                raise _fail(str(arg_err)) from arg_err
            flags_str = " ".join(flags_seq)
        elif isinstance(flags_val, (list, tuple)):
            try:
                flags_seq = validate_argument_vector(flags_val)
            except ActionValidationError as arg_err:
                raise _fail(str(arg_err)) from arg_err
            flags_str = " ".join(flags_seq)
        else:
            flags_str = str(flags_val) if flags_val is not None else ""

        if flags_seq is not None and flags_seq:
            from ether.gateway.flags import FlagFirewall, FlagFirewallError

            macro_target = (
                self._target_from_pik(getattr(target_finding, "pik", {}) or {})
                if target_finding is not None
                else ""
            ) or await self._resolve_entity_target_str(action)
            firewall = FlagFirewall(registry=self.registry)
            try:
                firewall.validate_arguments(
                    action.tool_name,
                    list(flags_seq),
                    self.policy,
                    target=macro_target or None,
                )
            except FlagFirewallError as fw_err:
                raise _fail(str(fw_err)) from fw_err
        elif flags_str:
            from ether.gateway.flags import FlagFirewall, FlagFirewallError

            macro_target = (
                self._target_from_pik(getattr(target_finding, "pik", {}) or {})
                if target_finding is not None
                else ""
            ) or await self._resolve_entity_target_str(action)
            firewall = FlagFirewall(registry=self.registry)
            try:
                firewall.validate_arguments(
                    action.tool_name,
                    flags_str,
                    self.policy,
                    target=macro_target or None,
                )
            except FlagFirewallError as fw_err:
                raise _fail(str(fw_err)) from fw_err

        if self.policy != GatePolicy.UNRESTRICTED:
            allow_loopback = (
                getattr(self.scope, "allow_loopback", False)
                if hasattr(self, "scope") and self.scope
                else False
            )
            if is_blocked_destination(
                flags_str, allow_loopback=allow_loopback
            ) or is_blocked_destination(action.tool_name, allow_loopback=allow_loopback):
                raise _fail(
                    "Access to cloud metadata endpoints is strictly prohibited (or unauthorized loopback destination)."
                )
            if self._allowed_cidrs and not self.validate_target_scope(flags_str):
                raise _fail(
                    "Target in command arguments violates authorized engagement CIDR scope."
                )
            # Async DNS resolution check for hostname/URL tokens in flags under SAFE policy
            if flags_str:
                for raw_tok in _destination_tokens(flags_str):
                    tok = _strip_token_delimiters(raw_tok)
                    if not tok or tok.startswith("-"):
                        continue
                    host = ScopeValidator.parse_host_candidate(tok)
                    if (
                        host
                        and ("." in host or "://" in tok)
                        and ScopeValidator.parse_ip(host) is None
                    ):
                        verdict = await ScopeValidator.check_destination(
                            tok, scope=self.scope, policy_is_unrestricted=False
                        )
                        if not verdict.allowed:
                            raise _fail(
                                f"Destination '{tok}' blocked by scope/DNS policy ({verdict.reason})."
                            )

        # 2. Resolve Tool
        tool_data = self.registry.get_tool(action.tool_name)

        # 3. Policy: Handle Shell Commands
        if action.is_explicit_shell:
            if not (
                action.caller.is_human_direct
                and effective_grant.allow_shell
                and Capability.SHELL in effective_grant.operations
            ):
                raise _fail("Explicit shell execution is not authorized for this caller.")
            if (
                effective_grant.allowed_paths is not None
                or effective_grant.allowed_destinations is not None
            ):
                raise _fail("Shell cannot enforce request file or destination ceilings.")
            self._record_audit(
                caller=action.caller,
                operation=Capability.SHELL,
                allowed=True,
                reason="authorized local shell",
                validation_passed=True,
                session_id=str(action.session_id),
            )
            return True
        if not tool_data:
            raise _fail(f"Action '{action.tool_name}' is not a registered tool.")

        # 4. Standard Validation for Registered Tools
        manifest = tool_data["manifest"]

        target_schema = ""
        target = ""
        if target_finding is not None:
            target_schema = target_finding.schema_type
            target = self._target_from_pik(target_finding.pik)
            if not target:
                raise _fail("Pipeline target has no usable destination.")
        elif action.target_entity_id and self.store:
            node = await self.store.get_node(str(action.session_id), action.target_entity_id)
            if not node:
                raise _fail(
                    f"Target entity '{action.target_entity_id}' not found in session '{action.session_id}'."
                )

            target_schema = node["schema_type"]
            pik_str = node.get("pik_json", "")
            if self.policy == GatePolicy.SAFE:
                if is_blocked_destination(pik_str, allow_loopback=self.scope.allow_loopback):
                    raise _fail("Target entity points to a prohibited cloud metadata endpoint.")
                if self._allowed_cidrs and not self.validate_target_scope(pik_str):
                    raise _fail("Target entity IP violates authorized engagement CIDR scope.")
            target = self._target_from_pik(node.get("pik") or json.loads(pik_str or "{}"))
        elif action.params and (action.params.get("target") or action.params.get("url")):
            target = str(action.params.get("target") or action.params.get("url"))
        elif not action.target_entity_id and (
            action.caller.is_human_direct
            if action.caller is not None
            else action.triggered_by == ActionSource.USER
        ):
            pass
        elif not action.target_entity_id:
            raise _fail(f"Tool '{action.tool_name}' requires a selected target entity.")

        if effective_grant is not None:
            if effective_grant.allowed_paths is not None:
                raise _fail("This runner cannot enforce a file access ceiling.")
            for value in (target, action.params.get("target"), action.params.get("url")):
                if not value:
                    continue
                if (
                    effective_grant.allowed_destinations is not None
                    and value not in effective_grant.allowed_destinations
                ):
                    raise _fail("Destination outside permission ceiling.")
                if effective_grant.allowed_cidrs:
                    verdict = await ScopeValidator.check_destination(
                        str(value),
                        scope=EngagementScope(allowed_cidrs=list(effective_grant.allowed_cidrs)),
                    )
                    if not verdict.allowed:
                        raise _fail(
                            f"Destination outside permission CIDR ceiling ({verdict.reason})."
                        )

        if self.policy == GatePolicy.SAFE:
            destinations = dict.fromkeys(
                str(value)
                for value in (target, action.params.get("target"), action.params.get("url"))
                if value
            )
            for destination in destinations:
                verdict = await ScopeValidator.check_destination(destination, scope=self.scope)
                if not verdict.allowed:
                    raise _fail(
                        f"Destination '{destination}' blocked by scope/DNS policy ({verdict.reason})."
                    )

        accepted_inputs = manifest.input.get("accepts", []) if manifest else []
        if target_schema and accepted_inputs and target_schema not in accepted_inputs:
            raise _fail(
                f"Tool '{action.tool_name}' does not accept input type '{target_schema}'. "
                f"Accepted types: {', '.join(accepted_inputs)}"
            )

        if effective_grant.max_requests_per_session is not None:
            self._consume_session_quota(str(action.session_id))

        self._record_audit(
            caller=audit_caller,
            operation=action.operation,
            allowed=True,
            reason="authorized",
            validation_passed=True,
            tool_name=action.tool_name,
            session_id=str(action.session_id),
        )
        return True
