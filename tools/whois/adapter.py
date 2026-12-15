"""Whois tool adapter."""

import ipaddress
import re
from typing import Any, AsyncIterator, Dict, List, Optional

from ether.registry.adapter import ToolAdapter
from ether.schemas.base import BaseFinding
from ether.schemas.dns import DomainInfo
from ether.schemas.network import NetworkHost, NetworkNetblock


class WhoisAdapter(ToolAdapter):
    """Adapter for the whois client."""

    REGISTRAR_PATTERN = re.compile(r"Registrar:\s*(.*)", re.IGNORECASE)
    ORG_PATTERN = re.compile(
        r"^[ \t]*(?:Organization|Registrant Organization|OrgName|org-name|owner):[ \t]*(\S.*)$",
        re.IGNORECASE | re.MULTILINE,
    )
    NETNAME_PATTERN = re.compile(r"^[ \t]*netname:[ \t]*(\S.*)$", re.IGNORECASE | re.MULTILINE)
    CIDR_PATTERN = re.compile(
        r"^[ \t]*(?:CIDR|NetRange|inetnum|inet6num):[ \t]*(.*)$", re.IGNORECASE | re.MULTILINE
    )

    def validate_install(self) -> bool:
        return self.is_binary_available("whois")

    def sanitize_output(self, raw_stdout: str) -> str:
        """Strip whois legal disclaimers, boilerplate, and comment blocks."""
        lines = []
        for line in raw_stdout.splitlines():
            s = line.strip()
            if s.startswith("%") or s.startswith("#") or "TERMS OF USE" in s.upper():
                continue
            lines.append(line)
        return "\n".join(lines)

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
        # target can be dns.record (use domain) or network.host (use ip)
        query = self.extract_domain(target) or self.extract_host(target)

        args = ["whois"]

        flag_args = self.normalize_flags(params)
        args.extend(flag_args)

        if query:
            args.append(query)
        elif not flag_args:
            raise ValueError(
                f"Target finding {target.schema_type} missing query field (domain/ip), and no flags provided."
            )

        return args

    async def parse_output(
        self, raw_stdout: str, target: BaseFinding, context: Dict[str, Any] = None
    ) -> AsyncIterator[BaseFinding]:
        """Parse whois output for registrar, organization, and IP info."""

        registrar = self._extract(raw_stdout, self.REGISTRAR_PATTERN)
        org = self._extract(raw_stdout, self.ORG_PATTERN)
        org = org or self._extract(raw_stdout, self.NETNAME_PATTERN)

        # 1. If we queried a domain, emit DomainInfo
        if target.schema_type == "dns.record":
            domain = target.pik.get("domain")
            yield DomainInfo.create(domain=domain, registrar=registrar, organization=org)

        # 2. Emit Netblock info if found
        seen = set()
        for field in self.CIDR_PATTERN.findall(raw_stdout):
            for item in field.split(","):
                if "/" not in item:
                    continue
                try:
                    cidr = str(ipaddress.ip_network(item.strip()))
                except ValueError:
                    continue
                if cidr not in seen:
                    seen.add(cidr)
                    yield NetworkNetblock.create(cidr=cidr, organization=org)

        # 3. Emit host enrichment finding
        if target.schema_type == "network.host":
            ip = target.pik.get("ip")
            yield NetworkHost.create(ip=ip)

    def _extract(self, text: str, pattern: Any) -> Optional[str]:
        if isinstance(pattern, str):
            match = re.search(pattern, text, re.IGNORECASE)
        else:
            match = pattern.search(text)
        return match.group(1).strip() if match else None
