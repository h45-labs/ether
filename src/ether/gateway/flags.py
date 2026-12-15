"""Subprocess argument allowlisting and flag injection firewall (ether.gateway.flags)."""

from __future__ import annotations

import ipaddress
import math
import re
import shlex
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import AbstractSet, Any, Dict, List, Literal, Mapping, Optional, Sequence, Tuple

from ether.gateway.gate import GatePolicy
from ether.registry.manifest import FlagContract, FlagsConfig, parse_flag_contract

SHELL_METACHAR_RE = re.compile(r"[|;&$`\n\r\x00]")
UNRESOLVED_MACRO_RE = re.compile(r"\{(?:target|domain|url|ip|wordlist(?::[^}]*)?)\}")
_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_PORT_ITEM_RE = re.compile(r"^(?:[TUS]:)?(\d+)(?:-(\d+))?$")
DEFAULT_DANGEROUS_FLAGS = frozenset(
    {"-oG", "-oN", "-oA", "--script", "--proxy", "-iL", "--config", "--eval"}
)


@dataclass(frozen=True)
class ParsedArgument:
    """Typed AST node representing a single parsed CLI argument token."""

    raw: str
    kind: Literal["flag", "flag_value", "positional"]
    head: str
    embedded_values: tuple[str, ...] = ()
    inline_value: Optional[str] = None


class FlagFirewallError(ValueError):
    """Raised when CLI arguments violate FlagFirewall security policy."""


class FlagFirewall:
    """Deep preflight firewall deriving strict argument AST rules from manifest.toml."""

    def __init__(self, registry: Optional[Any] = None) -> None:
        self._registry = registry

    def _get_manifest(self, tool_name: str) -> Optional[Any]:
        if self._registry is None:
            return None
        tool_data = self._registry.get_tool(tool_name)
        if isinstance(tool_data, dict):
            return tool_data.get("manifest")
        return None

    @staticmethod
    def _extract_flag_head_and_value(
        token: str,
        delimiters: Sequence[str],
        allowed: AbstractSet[str] = frozenset(),
        contracts: Mapping[str, FlagContract] = {},
    ) -> Tuple[str, Optional[str]]:
        """Extract the base flag name and optional inline value from compound or joined tokens."""
        if not token.startswith("-") or token == "-":
            return token, None
        if "=" in token:
            head, inline_val = token.split("=", 1)
            return head, inline_val
        if token in contracts or token in allowed:
            return token, None
        if len(token) > 2 and not token.startswith("--"):
            short = token[:2]
            if short in contracts or short in allowed:
                return short, token[2:]
            if not token[2].isalpha():
                return short, token[2:]
            if token.startswith("-u") and ("http://" in token or "https://" in token):
                return "-u", token[2:]
        for delim in delimiters:
            if delim != "=" and delim in token:
                # Only split on non-'=' delimiters if no contract matched the full token
                head, inline_val = token.split(delim, 1)
                if head in contracts or head in allowed:
                    return head, inline_val
        return token, None

    @staticmethod
    def _extract_flag_head(token: str, delimiters: Sequence[str]) -> str:
        """Extract the base flag name from compound tokens like --resolve=a:b or -uhttp://..."""
        head, _ = FlagFirewall._extract_flag_head_and_value(token, delimiters)
        return head

    @staticmethod
    def _extract_embedded_values(token: str, delimiters: Sequence[str]) -> List[str]:
        """Decompose compound flag values (delimited by =, :, ,) for target inspection."""
        values: List[str] = []
        if "=" in token and token.startswith("-"):
            rhs = token.split("=", 1)[1]
            for part in rhs.split(","):
                part = part.strip()
                if part:
                    values.append(part)
                    if ":" in part and "://" not in part:
                        for sub in part.split(":"):
                            if sub.strip():
                                values.append(sub.strip())
        elif (
            token.startswith("-u")
            and len(token) > 2
            and ("http://" in token or "https://" in token)
        ):
            values.append(token[2:])
        elif not token.startswith("-"):
            for delim in delimiters:
                if delim == "," and "," in token:
                    values.extend(p.strip() for p in token.split(",") if p.strip())
        return values

    @staticmethod
    def _is_valid_domain(value: str) -> bool:
        """Return True if value is a well-formed DNS domain name."""
        if not value or len(value) > 253 or ".." in value:
            return False
        if value.lower() == "localhost":
            return True
        return bool(_DOMAIN_RE.fullmatch(value))

    @staticmethod
    def _is_valid_http_url(value: str) -> bool:
        """Return True if value is a well-formed HTTP/HTTPS URL without whitespace."""
        if not value or any(ch.isspace() for ch in value):
            return False
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        host = parsed.hostname
        if not host:
            return False
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            pass
        if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", host):
            return True
        return FlagFirewall._is_valid_domain(host)

    @staticmethod
    def _is_valid_port_spec(value: str) -> bool:
        """Return True if value is a valid port or nmap/masscan-style port specification."""
        if not value:
            return False
        if value == "-":
            return True
        parts = value.split(",")
        for part in parts:
            item = part.strip()
            if not item:
                return False
            m = _PORT_ITEM_RE.fullmatch(item)
            if not m:
                return False
            start = int(m.group(1))
            end = int(m.group(2)) if m.group(2) is not None else start
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                return False
        return True

    @staticmethod
    def _is_valid_positional_target(token: str) -> bool:
        """Return True if a standalone positional token is a well-formed IP, CIDR, URL, or host."""
        if (
            not token
            or any(ch.isspace() for ch in token)
            or token.startswith("/")
            or token.startswith("-")
            or token.startswith("file:")
        ):
            return False
        try:
            ipaddress.ip_network(token, strict=False)
            return True
        except ValueError:
            pass
        if "://" in token:
            return FlagFirewall._is_valid_http_url(token)
        # Hostname or host:port (reject bare integers/hex literals like 80 or 0x7f000001)
        if ":" in token:
            host_part, port_part = token.split(":", 1)
            if not port_part.isdigit():
                return False
            port_num = int(port_part)
            if not (1 <= port_num <= 65535):
                return False
        else:
            host_part = token
        try:
            ipaddress.ip_address(host_part)
            return True
        except ValueError:
            pass
        return FlagFirewall._is_valid_domain(host_part)

    @staticmethod
    def _expand_macros(
        tokens: Sequence[str],
        *,
        target: Optional[str] = None,
        domain: Optional[str] = None,
        url: Optional[str] = None,
        ip: Optional[str] = None,
        data_dir: Optional[str] = None,
    ) -> List[str]:
        """Expand {target}, {domain}, {url}, {ip}, and {wordlist[:name]} macros before validation."""
        from ether.registry.assets import AssetNotFoundError, substitute_wordlist_macros

        url_val = url or (target if target and "://" in target else "")
        ip_val = ip or ""
        if not ip_val and target:
            try:
                ipaddress.ip_address(target)
                ip_val = target
            except ValueError:
                pass
        domain_val = domain or ""
        if not domain_val:
            if url_val:
                domain_val = urllib.parse.urlparse(url_val).hostname or ""
            elif target and not ip_val:
                candidate = target.split(":", 1)[0]
                if FlagFirewall._is_valid_domain(candidate):
                    domain_val = candidate
        target_val = target or url_val or domain_val or ip_val or ""

        expanded: List[str] = []
        for token in tokens:
            t = token
            if target_val:
                t = t.replace("{target}", target_val)
            if url_val:
                t = t.replace("{url}", url_val)
            if domain_val:
                t = t.replace("{domain}", domain_val)
            if ip_val:
                t = t.replace("{ip}", ip_val)
            if "{wordlist" in t:
                try:
                    t, _ = substitute_wordlist_macros(t, data_dir=data_dir)
                except AssetNotFoundError as exc:
                    raise FlagFirewallError(
                        f"Failed to resolve wordlist macro in '{token}': {exc}"
                    ) from exc
            if SHELL_METACHAR_RE.search(t):
                raise FlagFirewallError(
                    f"Blocked shell metacharacter after macro expansion in argument '{t}'."
                )
            expanded.append(t)
        return expanded

    @staticmethod
    def _validate_flag_value(
        tool_name: str,
        flag_head: str,
        value: str,
        contract: FlagContract,
    ) -> None:
        """Validate a flag value against its typed FlagContract."""
        if UNRESOLVED_MACRO_RE.search(value):
            raise FlagFirewallError(
                f"Unresolved macro in value '{value}' for flag '{flag_head}' on tool '{tool_name}'."
            )
        if SHELL_METACHAR_RE.search(value):
            raise FlagFirewallError(
                f"Blocked shell metacharacter in value '{value}' for flag '{flag_head}' on tool '{tool_name}'."
            )

        vtype = contract.type
        if vtype in ("none", "bool"):
            raise FlagFirewallError(
                f"Flag '{flag_head}' for tool '{tool_name}' does not accept a value (got '{value}')."
            )
        if vtype == "int":
            if not re.fullmatch(r"-?\d+", value):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects an integer, got '{value}'."
                )
            num = int(value)
            if contract.min is not None and num < contract.min:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' value {num} is below minimum {contract.min} for '{tool_name}'."
                )
            if contract.max is not None and num > contract.max:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' value {num} exceeds maximum {contract.max} for '{tool_name}'."
                )
        elif vtype == "float":
            try:
                fnum = float(value)
            except ValueError as exc:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a number, got '{value}'."
                ) from exc
            if not math.isfinite(fnum):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a finite number, got '{value}'."
                )
            if contract.min is not None and fnum < contract.min:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' value {fnum} is below minimum {contract.min} for '{tool_name}'."
                )
            if contract.max is not None and fnum > contract.max:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' value {fnum} exceeds maximum {contract.max} for '{tool_name}'."
                )
        elif vtype == "port":
            if not re.fullmatch(r"\d+", value):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a port number, got '{value}'."
                )
            pnum = int(value)
            low = int(contract.min) if contract.min is not None else 1
            high = int(contract.max) if contract.max is not None else 65535
            if not (low <= pnum <= high):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' port {pnum} is out of range [{low}, {high}] for '{tool_name}'."
                )
        elif vtype == "port_spec":
            if not FlagFirewall._is_valid_port_spec(value):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a valid port spec, got '{value}'."
                )
        elif vtype == "ip":
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects an IP address, got '{value}'."
                ) from exc
        elif vtype == "cidr":
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a CIDR network, got '{value}'."
                ) from exc
        elif vtype == "url":
            if not FlagFirewall._is_valid_http_url(value):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects an HTTP/HTTPS URL, got '{value}'."
                )
        elif vtype == "domain":
            if not FlagFirewall._is_valid_domain(value):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a domain name, got '{value}'."
                )
        elif vtype == "target":
            if not FlagFirewall._is_valid_positional_target(value):
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' expects a valid target, got '{value}'."
                )
        elif vtype == "wordlist":
            if not value or ".." in Path(value).parts:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' for tool '{tool_name}' received invalid wordlist path '{value}'."
                )
        elif vtype == "enum":
            if value not in contract.choices:
                raise FlagFirewallError(
                    f"Flag '{flag_head}' value '{value}' is not in allowed choices {contract.choices} for '{tool_name}'."
                )

    def parse_ast(
        self,
        tokens: Sequence[str],
        delimiters: Sequence[str],
        *,
        allowed: AbstractSet[str] = frozenset(),
        contracts: Mapping[str, FlagContract] = {},
    ) -> List[ParsedArgument]:
        """Parse CLI tokens into a typed argument AST with multi-flag expect_value tracking."""
        ast_nodes: List[ParsedArgument] = []
        expect_value_count = 0
        expect_value_strict = False
        pending_flag: Optional[str] = None

        for tok in tokens:
            embedded = tuple(self._extract_embedded_values(tok, delimiters))
            if expect_value_count > 0:
                if tok.startswith("-") and tok != "-":
                    if expect_value_strict:
                        raise FlagFirewallError(
                            f"Flag '{pending_flag}' requires a value, got flag '{tok}'."
                        )
                    # Unannotated legacy flag was actually boolean; reset and parse tok as flag
                    expect_value_count = 0
                    expect_value_strict = False
                    pending_flag = None
                else:
                    ast_nodes.append(
                        ParsedArgument(
                            raw=tok, kind="flag_value", head=tok, embedded_values=embedded
                        )
                    )
                    expect_value_count -= 1
                    if expect_value_count == 0:
                        expect_value_strict = False
                        pending_flag = None
                    continue

            if tok.startswith("-") and tok != "-":
                head, inline_val = self._extract_flag_head_and_value(
                    tok, delimiters, allowed=allowed, contracts=contracts
                )
                ast_nodes.append(
                    ParsedArgument(
                        raw=tok,
                        kind="flag",
                        head=head,
                        embedded_values=embedded,
                        inline_value=inline_val,
                    )
                )
                contract = contracts.get(head) or contracts.get(tok)
                if inline_val is not None:
                    expect_value_count = 0
                    expect_value_strict = False
                    pending_flag = None
                elif contract is not None:
                    expect_value_count = contract.arity
                    expect_value_strict = contract.arity > 0
                    pending_flag = head if expect_value_count > 0 else None
                elif not contracts and "=" not in tok and head == tok:
                    # Legacy unannotated manifest fallback: standalone flag may consume next non-flag token
                    expect_value_count = 1
                    expect_value_strict = False
                    pending_flag = head
                else:
                    expect_value_count = 0
                    expect_value_strict = False
                    pending_flag = None
            else:
                ast_nodes.append(
                    ParsedArgument(raw=tok, kind="positional", head=tok, embedded_values=embedded)
                )

        if expect_value_count > 0 and expect_value_strict:
            raise FlagFirewallError(f"Flag '{pending_flag}' requires a value.")
        return ast_nodes

    def validate_arguments(
        self,
        tool_name: str,
        args: Sequence[str] | str,
        policy: GatePolicy,
        *,
        target: Optional[str] = None,
        domain: Optional[str] = None,
        url: Optional[str] = None,
        ip: Optional[str] = None,
        data_dir: Optional[str] = None,
    ) -> List[str]:
        """Validate and sanitize CLI arguments against manifest [flags] contracts and GatePolicy."""
        if isinstance(args, str):
            try:
                tokens = shlex.split(args)
            except ValueError as e:
                raise FlagFirewallError(f"Malformed flag string for '{tool_name}': {e}") from e
        else:
            tokens = [str(a) for a in args]

        sanitized: List[str] = []
        for tok in tokens:
            if SHELL_METACHAR_RE.search(tok):
                raise FlagFirewallError(
                    f"Blocked shell metacharacter in argument '{tok}' for tool '{tool_name}'."
                )
            sanitized.append(tok)

        if policy == GatePolicy.UNRESTRICTED:
            return sanitized

        expanded = self._expand_macros(
            sanitized,
            target=target,
            domain=domain,
            url=url,
            ip=ip,
            data_dir=data_dir,
        )

        manifest = self._get_manifest(tool_name)
        flags_cfg = getattr(manifest, "flags", None) if manifest is not None else None
        raw_allowed = getattr(flags_cfg, "allowed", None) if flags_cfg is not None else None
        if isinstance(raw_allowed, (list, tuple, set, frozenset)):
            if flags_cfg is not None and hasattr(flags_cfg, "model_fields_set"):
                has_allowed_contract = "allowed" in flags_cfg.model_fields_set
            else:
                has_allowed_contract = True
            allowed = set(raw_allowed)
        else:
            has_allowed_contract = False
            allowed = set()
        raw_blocked = getattr(flags_cfg, "blocked", None) if flags_cfg is not None else None
        blocked = (
            set(raw_blocked) if isinstance(raw_blocked, (list, tuple, set, frozenset)) else set()
        )
        raw_delims = (
            getattr(flags_cfg, "compound_delimiters", None) if flags_cfg is not None else None
        )
        delimiters = (
            list(raw_delims)
            if isinstance(raw_delims, (list, tuple, set, frozenset)) and raw_delims
            else ["=", ":", ","]
        )

        contracts: Dict[str, FlagContract] = {}
        if isinstance(flags_cfg, FlagsConfig):
            contracts = flags_cfg.resolved_contracts()
        elif flags_cfg is not None and isinstance(getattr(flags_cfg, "value_types", None), Mapping):
            contracts = {k: parse_flag_contract(v) for k, v in flags_cfg.value_types.items()}

        effective_blocked = (DEFAULT_DANGEROUS_FLAGS - allowed) | blocked
        ast_nodes = self.parse_ast(expanded, delimiters, allowed=allowed, contracts=contracts)

        pending_contract: Optional[Tuple[str, FlagContract]] = None
        for idx, node in enumerate(ast_nodes):
            for val in node.embedded_values:
                if SHELL_METACHAR_RE.search(val):
                    raise FlagFirewallError(
                        f"Blocked shell metacharacter in embedded value '{val}' for tool '{tool_name}'."
                    )

            if node.kind == "flag":
                if node.head in effective_blocked or node.raw in effective_blocked:
                    raise FlagFirewallError(
                        f"Flag '{node.head}' is explicitly blocked for tool '{tool_name}' under SAFE policy."
                    )
                if has_allowed_contract and node.head not in allowed and node.raw not in allowed:
                    raise FlagFirewallError(
                        f"Flag '{node.head}' is not in manifest [flags].allowed for '{tool_name}' under SAFE policy."
                    )

                contract = contracts.get(node.head) or contracts.get(node.raw)
                if node.inline_value is not None:
                    if contract is not None:
                        if (
                            "=" not in node.raw
                            and not contract.allow_joined
                            and node.raw != node.head
                        ):
                            raise FlagFirewallError(
                                f"Joined form '{node.raw}' is not allowed for flag '{node.head}' on '{tool_name}'."
                            )
                        if node.inline_value == "" and contract.arity > 0:
                            raise FlagFirewallError(
                                f"Flag '{node.head}' requires a non-empty value for tool '{tool_name}'."
                            )
                        self._validate_flag_value(tool_name, node.head, node.inline_value, contract)
                    elif UNRESOLVED_MACRO_RE.search(node.inline_value):
                        raise FlagFirewallError(
                            f"Unresolved macro in flag '{node.raw}' for tool '{tool_name}'."
                        )
                elif contract is not None and contract.arity > 0:
                    pending_contract = (node.head, contract)

            elif node.kind == "flag_value":
                if pending_contract is not None:
                    p_flag, p_contract = pending_contract
                    self._validate_flag_value(tool_name, p_flag, node.raw, p_contract)
                    pending_contract = None
                elif UNRESOLVED_MACRO_RE.search(node.raw):
                    raise FlagFirewallError(
                        f"Unresolved macro in value '{node.raw}' for tool '{tool_name}'."
                    )

            elif node.kind == "positional":
                if idx == 0 and node.raw == tool_name:
                    continue
                if tool_name == "sudo":
                    continue
                if UNRESOLVED_MACRO_RE.search(node.raw):
                    raise FlagFirewallError(
                        f"Unresolved macro in positional argument '{node.raw}' for tool '{tool_name}'."
                    )
                if not self._is_valid_positional_target(node.raw):
                    raise FlagFirewallError(
                        f"Unvalidated positional argument '{node.raw}' rejected for '{tool_name}' under SAFE policy."
                    )

        return expanded
