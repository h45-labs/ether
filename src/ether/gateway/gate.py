"""Validation and policy enforcement for tool actions."""

import asyncio
import ipaddress
import json
import re
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

from ether.common.exceptions import EtherError
from ether.gateway.network import get_lhost_info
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
from ether.schemas.power import ActionRequest, ActionSource


def _resolve_lhost() -> Tuple[Optional[str], Optional[str]]:
    try:
        return get_lhost_info()
    except Exception:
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


class ActionGateway:
    """The validation and policy layer for Power Mode.

    Ensures that any ActionRequest is legitimate, targets valid entities,
    and respects the tool's input contract before execution.
    """

    def __init__(
        self,
        registry: ToolRegistry,
        store: Optional[GraphStore] = None,
        allowed_cidrs: Optional[List[str]] = None,
        policy: GatePolicy = GatePolicy.SAFE,
        scope: Optional[EngagementScope] = None,
        settings: Optional[Any] = None,
    ):
        self.registry = registry
        self.store = store
        self.settings = settings
        self.policy = policy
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
        self, action: ActionRequest, *, target_finding: Optional[BaseFinding] = None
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
                await self.validate_action(action)
            else:
                await self.validate_action(action, target_finding=target_finding)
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
        except Exception:
            pass

        resolved["WORDLIST"] = str(resolve_wordlist(DEFAULT_WORDLIST_NAME))
        return resolved

    @staticmethod
    def interpolate_variables(text: str, variables: Dict[str, Any]) -> str:
        """Replace $VAR placeholders in command text with resolved values."""
        for var_name, val in variables.items():
            placeholder = f"${var_name}"
            if placeholder in text:
                text = text.replace(placeholder, str(val))
        return text

    async def validate_action(
        self, action: ActionRequest, *, target_finding: Optional[BaseFinding] = None
    ) -> bool:
        """Validate an action request against registry and store state.

        Raises:
            ActionValidationError: If validation fails.
        """
        # 1. Normalize flags and enforce metacharacter + destination/scope checks
        flags_val = action.params.get("flags", "") if action.params else ""
        if isinstance(flags_val, list):
            flags_str = " ".join(str(f) for f in flags_val)
        else:
            flags_str = str(flags_val) if flags_val is not None else ""
        if flags_str:
            from ether.gateway.flags import FlagFirewall, FlagFirewallError

            firewall = FlagFirewall(registry=self.registry)
            try:
                firewall.validate_arguments(action.tool_name, flags_str, self.policy)
            except FlagFirewallError as fw_err:
                raise ActionValidationError(str(fw_err)) from fw_err
        if self.policy != GatePolicy.UNRESTRICTED:
            allow_loopback = (
                getattr(self.scope, "allow_loopback", False)
                if hasattr(self, "scope") and self.scope
                else False
            )
            if is_blocked_destination(
                flags_str, allow_loopback=allow_loopback
            ) or is_blocked_destination(action.tool_name, allow_loopback=allow_loopback):
                raise ActionValidationError(
                    "Access to cloud metadata endpoints is strictly prohibited (or unauthorized loopback destination)."
                )
            if self._allowed_cidrs and not self.validate_target_scope(flags_str):
                raise ActionValidationError(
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
                            raise ActionValidationError(
                                f"Destination '{tok}' blocked by scope/DNS policy ({verdict.reason})."
                            )

        # 2. Resolve Tool
        tool_data = self.registry.get_tool(action.tool_name)

        # 3. Policy: Handle Shell Commands
        if not tool_data:
            # Only allow arbitrary shell commands if explicitly requested (!) and by a user
            if action.is_explicit_shell and action.triggered_by == ActionSource.USER:
                return True

            # If not explicit or not user, reject
            reason = "is not a registered tool"
            if not action.is_explicit_shell:
                reason += " and no explicit shell prefix ('!') was provided"

            raise ActionValidationError(f"Action '{action.tool_name}' {reason}.")

        # 4. Standard Validation for Registered Tools
        manifest = tool_data["manifest"]

        target_schema = ""
        target = ""
        if target_finding is not None:
            target_schema = target_finding.schema_type
            target = self._target_from_pik(target_finding.pik)
            if not target:
                raise ActionValidationError("Pipeline target has no usable destination.")
        elif action.target_entity_id and self.store:
            node = await self.store.get_node(str(action.session_id), action.target_entity_id)
            if not node:
                raise ActionValidationError(
                    f"Target entity '{action.target_entity_id}' not found in session '{action.session_id}'."
                )

            target_schema = node["schema_type"]
            pik_str = node.get("pik_json", "")
            if self.policy == GatePolicy.SAFE:
                if is_blocked_destination(pik_str, allow_loopback=self.scope.allow_loopback):
                    raise ActionValidationError(
                        "Target entity points to a prohibited cloud metadata endpoint."
                    )
                if self._allowed_cidrs and not self.validate_target_scope(pik_str):
                    raise ActionValidationError(
                        "Target entity IP violates authorized engagement CIDR scope."
                    )
            target = self._target_from_pik(node.get("pik") or json.loads(pik_str or "{}"))
        elif not action.target_entity_id and action.triggered_by != ActionSource.USER:
            raise ActionValidationError(
                f"Tool '{action.tool_name}' requires a selected target entity."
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
                    raise ActionValidationError(
                        f"Destination '{destination}' blocked by scope/DNS policy ({verdict.reason})."
                    )

        accepted_inputs = manifest.input.get("accepts", []) if manifest else []
        if target_schema and accepted_inputs and target_schema not in accepted_inputs:
            raise ActionValidationError(
                f"Tool '{action.tool_name}' does not accept input type '{target_schema}'. "
                f"Accepted types: {', '.join(accepted_inputs)}"
            )

        return True
