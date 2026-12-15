"""Schemas for Power Mode sessions, actions, caller identity, authorization, and context."""

from __future__ import annotations

import ipaddress
import os
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from ether.schemas.base import BaseFinding


class ActionSource(str, Enum):
    """Origin of a tool action."""

    USER = "USER"
    SUGGESTION = "SUGGESTION"
    AGENT = "AGENT"


class PrincipalType(str, Enum):
    """Category of authenticated principal."""

    HUMAN = "human"
    AGENT = "agent"
    INTEGRATION = "integration"
    INTERNAL_JOB = "internal_job"


class InterfaceType(str, Enum):
    """Surface through which a request entered Ether."""

    CLI = "cli"
    SDK = "sdk"
    MCP_STDIO = "mcp_stdio"
    MCP_HTTP = "mcp_http"
    PIPELINE = "pipeline"
    INTERNAL = "internal"


class TrustSource(str, Enum):
    """Mechanism that established caller identity."""

    LOCAL_OS_USER = "local_os_user"
    IN_PROCESS_SDK = "in_process_sdk"
    LOCAL_STDIO = "local_stdio"
    HMAC_BEARER = "hmac_bearer"
    STATIC_ADMIN_TOKEN = "static_admin_token"
    MTLS = "mtls"
    INTERNAL_SUPERVISOR = "internal_supervisor"
    UNVERIFIED = "unverified"


REMOTE_INTERFACES: FrozenSet[InterfaceType] = frozenset({InterfaceType.MCP_HTTP})
LOCAL_TRUST_SOURCES: FrozenSet[TrustSource] = frozenset(
    {
        TrustSource.LOCAL_OS_USER,
        TrustSource.IN_PROCESS_SDK,
        TrustSource.LOCAL_STDIO,
        TrustSource.INTERNAL_SUPERVISOR,
    }
)
REMOTE_TRUST_SOURCES: FrozenSet[TrustSource] = frozenset(
    {
        TrustSource.HMAC_BEARER,
        TrustSource.STATIC_ADMIN_TOKEN,
        TrustSource.MTLS,
    }
)


class DelegationContext(BaseModel):
    """Explicit delegation chain when an actor acts on behalf of another principal."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    delegator_id: str
    delegator_type: PrincipalType
    chain: Tuple[str, ...] = ()
    reason: Optional[str] = None


class CallerIdentity(BaseModel):
    """Verified caller attribution separating principal, delegation, interface, and trust source."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    principal_id: str
    principal_type: PrincipalType
    interface: InterfaceType
    trust_source: TrustSource
    delegation: Optional[DelegationContext] = None
    authenticated: bool = False
    scopes: Tuple[str, ...] = ()
    correlation_id: str = Field(default_factory=lambda: uuid4().hex)
    client_ip: Optional[str] = None
    mtls_fingerprint: Optional[str] = None

    @property
    def is_remote(self) -> bool:
        return self.interface in REMOTE_INTERFACES

    @property
    def is_verified(self) -> bool:
        if not self.authenticated or not self.principal_id.strip():
            return False
        if self.trust_source == TrustSource.UNVERIFIED:
            return False
        if self.is_remote:
            return self.trust_source in REMOTE_TRUST_SOURCES
        return self.trust_source == {
            InterfaceType.CLI: TrustSource.LOCAL_OS_USER,
            InterfaceType.SDK: TrustSource.IN_PROCESS_SDK,
            InterfaceType.MCP_STDIO: TrustSource.LOCAL_STDIO,
            InterfaceType.INTERNAL: TrustSource.INTERNAL_SUPERVISOR,
        }.get(self.interface)

    @property
    def is_human_direct(self) -> bool:
        """True only for an authenticated human acting directly without delegation."""
        return (
            self.is_verified
            and self.interface == InterfaceType.CLI
            and self.trust_source == TrustSource.LOCAL_OS_USER
            and self.principal_type == PrincipalType.HUMAN
            and self.delegation is None
        )

    @classmethod
    def local_cli(
        cls,
        principal_id: Optional[str] = None,
        *,
        principal_type: PrincipalType = PrincipalType.HUMAN,
        trust_source: TrustSource = TrustSource.LOCAL_OS_USER,
        delegation: Optional[DelegationContext] = None,
        scopes: Sequence[str] = (),
        correlation_id: Optional[str] = None,
    ) -> "CallerIdentity":
        resolved_id = (principal_id or "").strip()
        if not resolved_id:
            resolved_id = f"uid:{os.geteuid()}"
        return cls(
            principal_id=resolved_id,
            principal_type=principal_type,
            interface=InterfaceType.CLI,
            trust_source=trust_source,
            delegation=delegation,
            authenticated=trust_source != TrustSource.UNVERIFIED,
            scopes=tuple(scopes),
            correlation_id=correlation_id or uuid4().hex,
        )

    @classmethod
    def local_sdk(
        cls,
        principal_id: str = "sdk-host",
        *,
        principal_type: PrincipalType = PrincipalType.INTEGRATION,
        trust_source: TrustSource = TrustSource.IN_PROCESS_SDK,
        delegation: Optional[DelegationContext] = None,
        scopes: Sequence[str] = (),
        correlation_id: Optional[str] = None,
    ) -> "CallerIdentity":
        return cls(
            principal_id=principal_id,
            principal_type=principal_type,
            interface=InterfaceType.SDK,
            trust_source=trust_source,
            delegation=delegation,
            authenticated=trust_source != TrustSource.UNVERIFIED,
            scopes=tuple(scopes),
            correlation_id=correlation_id or uuid4().hex,
        )

    @classmethod
    def local_stdio(
        cls,
        principal_id: str = "local-stdio-operator",
        *,
        principal_type: PrincipalType = PrincipalType.AGENT,
        delegation: Optional[DelegationContext] = None,
        scopes: Sequence[str] = (),
        correlation_id: Optional[str] = None,
    ) -> "CallerIdentity":
        return cls(
            principal_id=principal_id,
            principal_type=principal_type,
            interface=InterfaceType.MCP_STDIO,
            trust_source=TrustSource.LOCAL_STDIO,
            delegation=delegation,
            authenticated=True,
            scopes=tuple(scopes),
            correlation_id=correlation_id or uuid4().hex,
        )

    @classmethod
    def internal_job(
        cls,
        job_id: str = "internal-supervisor",
        *,
        delegation: Optional[DelegationContext] = None,
        scopes: Sequence[str] = (),
        correlation_id: Optional[str] = None,
    ) -> "CallerIdentity":
        return cls(
            principal_id=job_id,
            principal_type=PrincipalType.INTERNAL_JOB,
            interface=InterfaceType.INTERNAL,
            trust_source=TrustSource.INTERNAL_SUPERVISOR,
            delegation=delegation,
            authenticated=True,
            scopes=tuple(scopes),
            correlation_id=correlation_id or uuid4().hex,
        )

    @classmethod
    def unverified(
        cls,
        principal_id: str = "anonymous",
        *,
        interface: InterfaceType = InterfaceType.INTERNAL,
        principal_type: PrincipalType = PrincipalType.AGENT,
        correlation_id: Optional[str] = None,
    ) -> "CallerIdentity":
        return cls(
            principal_id=principal_id,
            principal_type=principal_type,
            interface=interface,
            trust_source=TrustSource.UNVERIFIED,
            authenticated=False,
            correlation_id=correlation_id or uuid4().hex,
        )


class GateMode(str, Enum):
    """Execution/validation mode distinguishing validation, operator, and isolated states."""

    RESTRICTED = "restricted"
    OPERATOR = "operator"
    ISOLATED = "isolated"


class Capability(str, Enum):
    """Independent operation capabilities authorized by ActionGateway."""

    DISCOVERY = "discovery"
    READ = "read"
    EVIDENCE_ADD = "evidence:add"
    EXECUTE = "execute"
    EXPORT = "export"
    SEAL = "seal"
    ADMIN = "admin"
    SHELL = "shell"


ALL_CAPABILITIES: FrozenSet[Capability] = frozenset(Capability)
DEFAULT_RESTRICTED_CAPABILITIES: FrozenSet[Capability] = frozenset(
    {
        Capability.DISCOVERY,
        Capability.READ,
        Capability.EVIDENCE_ADD,
        Capability.EXECUTE,
        Capability.EXPORT,
        Capability.SEAL,
    }
)


class PermissionGrant(BaseModel):
    """Declarative permission ceiling that can only be narrowed by intersection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    operations: FrozenSet[Capability] = DEFAULT_RESTRICTED_CAPABILITIES
    allowed_tools: Optional[FrozenSet[str]] = None
    allowed_sessions: Optional[FrozenSet[str]] = None
    allowed_cidrs: Tuple[str, ...] = ()
    allowed_destinations: Optional[FrozenSet[str]] = None
    allowed_paths: Optional[FrozenSet[str]] = None
    max_timeout_seconds: Optional[float] = None
    max_requests_per_session: Optional[int] = None
    max_concurrent_jobs: Optional[int] = None
    max_output_bytes: Optional[int] = None
    allow_shell: bool = False
    allow_unrestricted_mode: bool = False

    def intersect(self, other: "PermissionGrant") -> "PermissionGrant":
        """Return the non-widening intersection of two permission grants."""
        ops = self.operations & other.operations

        def _intersect_opt_set(
            a: Optional[FrozenSet[str]], b: Optional[FrozenSet[str]]
        ) -> Optional[FrozenSet[str]]:
            if a is None:
                return b
            if b is None:
                return a
            return a & b

        def _intersect_opt_paths(
            a: Optional[FrozenSet[str]], b: Optional[FrozenSet[str]]
        ) -> Optional[FrozenSet[str]]:
            if a is None:
                return b
            if b is None:
                return a
            if not a or not b:
                return frozenset()
            from pathlib import Path

            left_paths = [(raw, Path(raw).resolve(strict=False)) for raw in a]
            right_paths = [(raw, Path(raw).resolve(strict=False)) for raw in b]
            narrowed: set[str] = set()
            for raw_l, res_l in left_paths:
                for raw_r, res_r in right_paths:
                    if res_l == res_r or res_r in res_l.parents:
                        narrowed.add(raw_l)
                    elif res_l in res_r.parents:
                        narrowed.add(raw_r)
            return frozenset(narrowed)

        def _intersect_min_int(a: Optional[int], b: Optional[int]) -> Optional[int]:
            vals = [v for v in (a, b) if v is not None]
            return min(vals) if vals else None

        if self.allowed_cidrs and other.allowed_cidrs:
            left = [ipaddress.ip_network(c, strict=False) for c in self.allowed_cidrs]
            right = [ipaddress.ip_network(c, strict=False) for c in other.allowed_cidrs]
            cidrs = tuple(
                sorted(
                    {
                        str(a if a.prefixlen >= b.prefixlen else b)
                        for a in left
                        for b in right
                        if a.version == b.version and a.overlaps(b)
                    }
                )
            )
            if not cidrs:
                ops = frozenset()
        else:
            cidrs = self.allowed_cidrs or other.allowed_cidrs

        timeouts = [
            t for t in (self.max_timeout_seconds, other.max_timeout_seconds) if t is not None
        ]
        max_timeout = min(timeouts) if timeouts else None

        return PermissionGrant(
            operations=ops,
            allowed_tools=_intersect_opt_set(self.allowed_tools, other.allowed_tools),
            allowed_sessions=_intersect_opt_set(self.allowed_sessions, other.allowed_sessions),
            allowed_cidrs=cidrs,
            allowed_destinations=_intersect_opt_set(
                self.allowed_destinations, other.allowed_destinations
            ),
            allowed_paths=_intersect_opt_paths(self.allowed_paths, other.allowed_paths),
            max_timeout_seconds=max_timeout,
            max_requests_per_session=_intersect_min_int(
                self.max_requests_per_session, other.max_requests_per_session
            ),
            max_concurrent_jobs=_intersect_min_int(
                self.max_concurrent_jobs, other.max_concurrent_jobs
            ),
            max_output_bytes=_intersect_min_int(self.max_output_bytes, other.max_output_bytes),
            allow_shell=self.allow_shell and other.allow_shell,
            allow_unrestricted_mode=self.allow_unrestricted_mode and other.allow_unrestricted_mode,
        )


class IsolationStatus(BaseModel):
    """Explicit separation of validation, supervision, and verified isolation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    validation_mode: GateMode
    supervision_active: bool = True
    isolation_verified: bool = False
    isolation_reason: str = "unverified"


class AuthorizationAuditRecord(BaseModel):
    """Redacted audit record for allow/deny authorization decisions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    correlation_id: str
    principal_id: str
    principal_type: PrincipalType
    interface: InterfaceType
    trust_source: TrustSource
    delegator_id: Optional[str] = None
    operation: Capability
    tool_name: Optional[str] = None
    session_id: Optional[str] = None
    policy_version: str = "m1.5-v1"
    gate_mode: GateMode
    allowed: bool
    reason: str
    validation_passed: bool
    supervision_active: bool = True
    isolation_verified: bool = False
    redacted_fields: Tuple[str, ...] = ()


class OutputPreference(BaseModel):
    """Caller output formatting and budget preference."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    include_raw: bool = False
    format: str = "json"
    max_bytes: Optional[int] = None


class ExecutionConstraints(BaseModel):
    """Execution constraints attached to an immutable request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timeout_seconds: Optional[float] = 120.0
    allow_shell: bool = False
    requested_gate_mode: Optional[GateMode] = None
    requested_grant: Optional[PermissionGrant] = None


class ImmutableExecutionRequest(BaseModel):
    """Canonical immutable request carrying operation, caller, target, args, and constraints."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: UUID = Field(default_factory=uuid4)
    operation: Capability = Capability.EXECUTE
    caller: CallerIdentity
    session_id: UUID
    tool_name: str
    target: Optional[str] = None
    target_entity_id: Optional[str] = None
    args: Tuple[str, ...] = ()
    profile: Optional[str] = None
    constraints: ExecutionConstraints = Field(default_factory=ExecutionConstraints)
    output_preference: OutputPreference = Field(default_factory=OutputPreference)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class JobStatusEnum(str, Enum):
    """Current state of a tool execution job."""

    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    DONE = "DONE"
    FAILED = "FAILED"


class ActionRequest(BaseModel):
    """A typed request to execute a tool action."""

    model_config = ConfigDict(frozen=True)

    action_id: UUID = Field(default_factory=uuid4)
    session_id: UUID
    tool_name: str
    target_entity_id: Optional[str] = None  # Optional for general shell commands
    params: Dict[str, Any] = Field(default_factory=dict)
    triggered_by: ActionSource = ActionSource.USER
    is_explicit_shell: bool = False  # True if prefix '!' was used
    timeout_seconds: Optional[float] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    caller: Optional[CallerIdentity] = None
    authorized_args: Optional[Tuple[str, ...]] = None
    correlation_id: Optional[str] = None
    operation: Capability = Capability.EXECUTE
    requested_grant: Optional[PermissionGrant] = None
    output_preference: Optional[OutputPreference] = None


class JobStatus(BaseModel):
    """Real-time status of a job in the queue."""

    job_id: UUID
    session_id: UUID
    tool_name: str
    status: JobStatusEnum
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: Optional[datetime] = None
    log_file: Optional[str] = None
    command_snippet: Optional[str] = None
    error_snippet: Optional[str] = None
    exit_code: Optional[int] = None
    tab_id: Optional[str] = None


class WorkspaceContext(BaseModel):
    """Point-in-time snapshot of the Power Mode workspace."""

    session_id: UUID
    session_name: Optional[str]
    selected_entity: Optional[BaseFinding] = None
    resolved_vars: Dict[str, Any] = Field(default_factory=dict)  # e.g. {"TARGET": "10.10.10.5"}
    active_jobs: List[JobStatus] = Field(default_factory=list)
    entity_counts: Dict[str, int] = Field(default_factory=dict)
    cwd: str = Field(default_factory=lambda: os.path.expanduser("~"))
