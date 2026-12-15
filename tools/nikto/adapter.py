"""Nikto tool adapter."""

import re
from typing import Any, AsyncIterator, Dict, List

from ether.registry.adapter import ToolAdapter
from ether.schemas.base import BaseFinding
from ether.schemas.vulnerability import VulnerabilityFound
from ether.schemas.web import WebVulnerability


class NiktoAdapter(ToolAdapter):
    """Adapter for the nikto web scanner."""

    FINDING_PATTERN = re.compile(r"^\+\s+(.*)", re.MULTILINE)
    PATH_PATTERN = re.compile(
        r"^(?:(?:GET|POST|HEAD|OPTIONS|PUT|DELETE|PATCH|TRACE|CONNECT)\s+)?(/[^\s:]+):\s+(.*)"
    )
    OSVDB_PATTERN = re.compile(r"^(OSVDB-\d+):\s+(.*)")
    REQUEST_SUMMARY_PATTERN = re.compile(r"^\d+\s+requests:\s+")

    @classmethod
    def _is_metadata_line(cls, line: str) -> bool:
        """Return True for Nikto banners, target headers, and run summary trailers."""
        return (
            line.startswith("Target IP:")
            or line.startswith("Target Hostname:")
            or line.startswith("Target Port:")
            or line.startswith("Start Time:")
            or line.startswith("End Time:")
            or line.startswith("Scan terminated:")
            or line.startswith("No CGI Directories found")
            or "Nikto v" in line
            or "host(s) tested" in line
            or bool(cls.REQUEST_SUMMARY_PATTERN.match(line))
        )

    def validate_install(self) -> bool:
        return self.is_binary_available("nikto")

    def sanitize_output(self, raw_stdout: str) -> str:
        """Strip Nikto banners, informational headers, and run trailers."""
        lines = []
        for line in raw_stdout.splitlines():
            s = line.strip()
            if s.startswith("- Nikto v"):
                continue
            if s.startswith("+ ") and self._is_metadata_line(s[2:].strip()):
                continue
            lines.append(line)
        return "\n".join(lines)

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
        args = ["nikto"]

        if target.schema_type == "web.endpoint":
            target_str = target.pik.get("url", "")
        else:
            target_str = self.extract_host(target) or ""
        port_val = self.extract_port(target)
        port_str = str(port_val) if port_val else ""

        flag_args = self.normalize_flags(params)
        if flag_args:
            # Tokenize first to prevent argument injection from target_str or port_str
            tokens = flag_args
            resolved_tokens = []
            skip_next = False
            for i, token in enumerate(tokens):
                if skip_next:
                    skip_next = False
                    continue
                if token == "-p" and i + 1 < len(tokens) and tokens[i + 1] == "{port}":
                    if port_str:
                        resolved_tokens.extend(["-p", port_str])
                    skip_next = True
                    continue
                token = token.replace("{target}", target_str)
                token = token.replace("{port}", port_str)
                if token:
                    resolved_tokens.append(token)

            args.extend(resolved_tokens)
        elif target_str:
            args.extend(["-h", target_str])
            if port_str and target.schema_type != "web.endpoint":
                args.extend(["-p", port_str])

        return args

    async def parse_output(
        self, raw_stdout: str, target: BaseFinding, context: Dict[str, Any] = None
    ) -> AsyncIterator[BaseFinding]:
        """Regex parser for nikto output.

        Example line: + /admin/: Directory indexing found.
        Example line: + GET /: The anti-clickjacking X-Frame-Options header is not present.
        Example line: + Server: Apache/2.4.41 (Ubuntu)
        Example line: + OSVDB-112004: /cgi-bin/test.cgi: Site appears vulnerable to the 'Shellshock' vulnerability.
        """
        base_host = self.extract_host(target) or ""
        base_url = (self.extract_url(target) or "").rstrip("/")
        clean = self.strip_ansi(raw_stdout)

        for match in self.FINDING_PATTERN.finditer(clean):
            line = match.group(1).strip()
            if not line or self._is_metadata_line(line):
                continue

            osvdb_match = self.OSVDB_PATTERN.search(line)
            if osvdb_match:
                vuln_id = osvdb_match.group(1)
                desc = osvdb_match.group(2)

                path_match = self.PATH_PATTERN.search(desc)
                if path_match and base_url:
                    path = path_match.group(1)
                    finding = path_match.group(2)
                    yield WebVulnerability.create(
                        url=f"{base_url}{path}", vuln_type=vuln_id, description=finding
                    )
                elif base_host:
                    yield VulnerabilityFound.create(
                        host_ip=base_host, vuln_id=vuln_id, severity="unknown", description=desc
                    )
                continue

            path_match = self.PATH_PATTERN.search(line)
            if path_match:
                path = path_match.group(1)
                desc = path_match.group(2)
                if base_url:
                    yield WebVulnerability.create(
                        url=f"{base_url}{path}", vuln_type="misconfiguration", description=desc
                    )
                elif base_host:
                    yield VulnerabilityFound.create(
                        host_ip=base_host,
                        vuln_id="misconfiguration",
                        severity="info",
                        description=f"{path}: {desc}",
                    )
                continue

            vuln_id = (
                "info_disclosure"
                if ("Server:" in line or "Retrieved " in line or "Uncommon header" in line)
                else "misconfiguration"
            )
            if base_host:
                yield VulnerabilityFound.create(
                    host_ip=base_host,
                    vuln_id=vuln_id,
                    severity="info",
                    description=line,
                )
            elif base_url:
                yield WebVulnerability.create(
                    url=base_url,
                    vuln_type=vuln_id,
                    description=line,
                )
