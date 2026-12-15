"""CLI runtime execution context and resource lifecycle management for Ether."""

import os
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Dict, Optional

from ether import paths
from ether.config import EtherSettings
from ether.gateway.gate import GatePolicy
from ether.graph.store import GraphStore
from ether.registry.registry import ToolRegistry
from ether.schemas.power import (
    CallerIdentity,
    DelegationContext,
    PrincipalType,
    TrustSource,
)

EXIT_SUCCESS = 0
EXIT_RUNTIME_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_MISSING_DEP = 127

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


class SessionArgumentError(ValueError):
    """Conflicting explicit session arguments."""


class CallerIdentityError(ValueError):
    """Invalid, conflicting, or untrusted CLI caller identity configuration."""


def _is_truthy_env(value: Optional[str]) -> bool:
    return bool(value and value.strip().lower() in _TRUTHY_ENV_VALUES)


def _parse_principal_type(raw_value: str, *, flag_name: str) -> PrincipalType:
    normalized = raw_value.strip().lower()
    try:
        return PrincipalType(normalized)
    except ValueError as exc:
        raise CallerIdentityError(
            f"Unsupported {flag_name} '{raw_value}'. Expected one of: human, agent, integration, internal_job."
        ) from exc


def resolve_cli_caller(args: Any = None) -> CallerIdentity:
    """Resolve CLI caller identity using explicit local OS trust without improperly inferring human privileges."""
    raw_trust = getattr(args, "trust_source", None) if args is not None else None
    if raw_trust is None:
        raw_trust = os.environ.get("ETHER_TRUST_SOURCE")
    if raw_trust is not None:
        if raw_trust.strip().lower() != TrustSource.LOCAL_OS_USER.value:
            raise CallerIdentityError(
                f"Untrusted or unsupported CLI trust source '{raw_trust}'. "
                f"Local CLI requires '{TrustSource.LOCAL_OS_USER.value}'."
            )

    arg_automated = bool(getattr(args, "automated", False)) if args is not None else False
    env_automated = _is_truthy_env(os.environ.get("ETHER_AUTOMATED"))
    env_ci = _is_truthy_env(os.environ.get("CI")) or _is_truthy_env(
        os.environ.get("GITHUB_ACTIONS")
    )
    is_automated = arg_automated or env_automated or env_ci

    delegated_by = getattr(args, "delegated_by", None) if args is not None else None
    if delegated_by is None:
        delegated_by = os.environ.get("ETHER_DELEGATED_BY")

    delegator_type_raw = getattr(args, "delegator_type", None) if args is not None else None
    if delegator_type_raw is None:
        delegator_type_raw = os.environ.get("ETHER_DELEGATOR_TYPE")

    if delegator_type_raw is not None and delegated_by is None:
        raise CallerIdentityError(
            "--delegator-type requires --delegated-by (or ETHER_DELEGATED_BY)."
        )

    delegation: Optional[DelegationContext] = None
    if delegated_by is not None:
        delegator_id = delegated_by.strip()
        if not delegator_id:
            raise CallerIdentityError("Delegator ID cannot be empty.")
        delegator_type = (
            _parse_principal_type(delegator_type_raw, flag_name="delegator type")
            if delegator_type_raw is not None
            else PrincipalType.AGENT
        )
        delegation = DelegationContext(
            delegator_id=delegator_id,
            delegator_type=delegator_type,
        )

    ptype_raw = getattr(args, "principal_type", None) if args is not None else None
    if ptype_raw is None:
        ptype_raw = os.environ.get("ETHER_PRINCIPAL_TYPE")

    if ptype_raw is not None:
        principal_type = _parse_principal_type(ptype_raw, flag_name="principal type")
        if is_automated and principal_type == PrincipalType.HUMAN:
            raise CallerIdentityError(
                "Automated or CI CLI execution cannot claim a direct human principal."
            )
    elif is_automated:
        principal_type = (
            PrincipalType.INTERNAL_JOB
            if (env_ci or env_automated) and not arg_automated
            else PrincipalType.AGENT
        )
    else:
        principal_type = PrincipalType.HUMAN

    pid_raw = getattr(args, "principal_id", None) if args is not None else None
    if pid_raw is None:
        pid_raw = os.environ.get("ETHER_PRINCIPAL_ID")
    principal_id: Optional[str] = None
    if pid_raw is not None:
        principal_id = pid_raw.strip()
        if not principal_id:
            raise CallerIdentityError("Principal ID cannot be empty.")

    return CallerIdentity.local_cli(
        principal_id=principal_id,
        principal_type=principal_type,
        trust_source=TrustSource.LOCAL_OS_USER,
        delegation=delegation,
    )


@dataclass(frozen=True)
class CliContext:
    """Encapsulates runtime parameters, database paths, and execution policy."""

    data_dir: str
    db_path: str
    tools_dir: Optional[str]
    is_json: bool
    verbose: bool
    policy: GatePolicy
    is_quiet: bool = False
    settings: EtherSettings = field(default_factory=EtherSettings)
    caller: CallerIdentity = field(default_factory=resolve_cli_caller)

    @classmethod
    def from_args(cls, args) -> "CliContext":
        """Resolve CLI arguments into an immutable runtime context."""
        data_dir_arg = getattr(args, "data_dir", None)
        db_arg = getattr(args, "db", None)
        tools_arg = getattr(args, "tools", None)
        config_arg = getattr(args, "config", None)
        policy_arg = getattr(args, "policy", None)

        cli_overrides: Dict[str, Dict[str, Any]] = {
            "paths": {
                "data_dir": data_dir_arg,
                "db_path": db_arg,
                "tools_dir": tools_arg,
            },
            "gateway": {
                "policy": str(policy_arg).lower() if policy_arg is not None else None,
            },
            "logging": {
                "debug": True if getattr(args, "verbose", False) else None,
            },
        }
        settings = EtherSettings.load(
            data_dir=data_dir_arg,
            config_path=config_arg,
            cli_overrides=cli_overrides,
        )

        data_dir = settings.paths.data_dir or paths.get_default_data_dir()
        db_path = settings.paths.db_path or paths.get_default_db_path(data_dir)
        tools_dir = settings.paths.tools_dir

        is_json = bool(getattr(args, "json", False))
        is_quiet = bool(getattr(args, "quiet", False))
        verbose = bool(getattr(args, "verbose", False)) or settings.logging.debug

        if settings.gateway.policy == "unrestricted":
            policy = GatePolicy.UNRESTRICTED
        else:
            policy = GatePolicy.SAFE

        return cls(
            data_dir=data_dir,
            db_path=db_path,
            tools_dir=tools_dir,
            is_json=is_json,
            is_quiet=is_quiet,
            verbose=verbose,
            policy=policy,
            settings=settings,
            caller=resolve_cli_caller(args),
        )

    @asynccontextmanager
    async def open_store(self) -> AsyncIterator[GraphStore]:
        """Context manager guaranteeing initialized GraphStore and clean teardown."""
        store = GraphStore(self.db_path, settings=self.settings)
        await store.initialize()
        try:
            yield store
        finally:
            await store.close()

    def get_registry(self) -> ToolRegistry:
        """Instantiate and load ToolRegistry."""
        registry = ToolRegistry(tools_dir=self.tools_dir, settings=self.settings)
        registry.load_tools()
        return registry

    def active_session_file(self) -> str:
        """Return path to the pinned active_session file."""
        return os.path.join(self.data_dir, "active_session")

    @asynccontextmanager
    async def open_session(self, args: Any) -> AsyncIterator[tuple[GraphStore, str]]:
        """Open the store and bind an implicit-session command to its selected session."""
        positional_id = getattr(args, "session_id", None)
        option_id = getattr(args, "session_id_opt", None)
        if positional_id and option_id and positional_id != option_id:
            raise SessionArgumentError(
                f"Conflicting session IDs provided: '{positional_id}' vs '{option_id}'."
            )

        async with self.open_store() as store:
            yield store, await self.resolve_session_id(store, option_id or positional_id)

    async def resolve_session_id(self, store: GraphStore, explicit_id: Optional[str] = None) -> str:
        """Resolve session ID: explicit > ETHER_SESSION_ID > active_session file > default."""
        if explicit_id:
            return explicit_id
        env_sid = os.environ.get("ETHER_SESSION_ID", "").strip()
        if env_sid:
            return env_sid
        pin_path = self.active_session_file()
        if os.path.isfile(pin_path):
            try:
                with open(pin_path, "r", encoding="utf-8") as f:
                    pinned = f.read().strip()
            except (OSError, UnicodeDecodeError):
                pinned = ""
            if pinned and await store.get_session(pinned) is not None:
                return pinned
        _, default_sid = await store.get_or_create_default_session()
        return default_sid
