"""FFUF tool adapter."""

import json
import re
from typing import Any, AsyncIterator, Dict, List, Optional

from ether.common.calibration import calibrate_fuzzer_baseline
from ether.common.context import ExecutionContext
from ether.registry.adapter import ToolAdapter
from ether.registry.assets import resolve_wordlist
from ether.schemas.base import BaseFinding
from ether.schemas.vulnerability import AuditMisconfig
from ether.schemas.web import WebEndpoint


class FfufAdapter(ToolAdapter):
    """Adapter for the ffuf fast web fuzzer."""

    SENSITIVE_PATTERN = re.compile(
        r"(?:\.(?:env|git|bak|old|config|conf|json|yml|yaml|sql|db|sqlite|tar|gz|zip)|\b(?:admin|backup|secrets?|credentials?))\b",
        re.IGNORECASE,
    )
    LINE_PATTERN = re.compile(
        r"^(\S+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+),\s*Words:\s*(\d+),\s*Lines:\s*(\d+)",
        re.MULTILINE,
    )

    async def execute_action(
        self,
        target: BaseFinding,
        params: Dict[str, Any],
        context: ExecutionContext,
    ) -> AsyncIterator[BaseFinding]:
        """Execute ffuf scan with pre-flight response geometry baseline calibration."""
        url = self.extract_url(target)
        if url and not params.get("skip_calibration"):
            is_unrestricted = "unrestricted" in str(getattr(context, "policy", "safe")).lower()
            calib = await calibrate_fuzzer_baseline(
                url, policy_is_unrestricted=is_unrestricted, scope=context.scope
            )
            if calib and calib.get("size") is not None:
                params = dict(params)
                flag_list = self.normalize_flags(params)
                if "-fs" not in flag_list:
                    flag_list = [*flag_list, "-fs", str(calib["size"])]
                params["flags"] = flag_list

        async for finding in super().execute_action(target, params, context):
            yield finding

    def validate_install(self) -> bool:
        """Check if ffuf binary is available in PATH."""
        return self.is_binary_available("ffuf")

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
        """Construct the ffuf command line execution."""
        # 1. Resolve target URL
        url = self.extract_url(target)

        # 2. Process flags and substitute macros
        flag_args = self.expand_flag_macros(self.normalize_flags(params), target)

        args = ["ffuf"]

        # Ensure -u flag is present
        has_u = any(flag_args[i] == "-u" for i in range(len(flag_args)))
        if not has_u:
            if not url:
                raise ValueError(
                    f"Target finding {target.schema_type} has no URL or host identifier, and no -u flag provided."
                )
            base_url = url.rstrip("/")
            # If FUZZ keyword is not in URL, append /FUZZ
            fuzz_url = base_url if "FUZZ" in base_url else f"{base_url}/FUZZ"
            args.extend(["-u", fuzz_url])

        # Ensure -w wordlist flag is present
        has_w = any(flag_args[i] == "-w" for i in range(len(flag_args)))
        if not has_w:
            default_wl = resolve_wordlist("common_dirs")
            args.extend(["-w", str(default_wl)])

        # Ensure JSON output is captured
        has_of = any(flag_args[i] == "-of" for i in range(len(flag_args)))
        if not has_of:
            args.extend(["-of", "json", "-o", "-"])

        # Add user-provided flags (ignoring duplicates of handled flags)
        args.extend(flag_args)
        return args

    def _extract_url(self, target: BaseFinding) -> Optional[str]:
        return self.extract_url(target)

    async def parse_output(
        self, raw_stdout: str, target: BaseFinding, context: Dict[str, Any] = None
    ) -> AsyncIterator[BaseFinding]:
        """Parse structured JSON results or stdout lines from ffuf."""
        cleaned = raw_stdout.strip()
        if not cleaned:
            return

        host_ip = target.pik.get("host_ip") or target.pik.get("ip") or target.data.get("host_ip")

        # 1. Try parsing JSON payload
        json_obj = self._parse_json(cleaned)
        if not json_obj:
            from ether.common.recovery import salvage_json_objects

            salvaged = salvage_json_objects(cleaned)
            for s in salvaged:
                if "results" in s and isinstance(s["results"], list):
                    json_obj = s
                    break
            if not json_obj and salvaged:
                endpoint_items = [
                    s for s in salvaged if "url" in s or ("input" in s and "status" in s)
                ]
                if endpoint_items:
                    json_obj = {"results": endpoint_items}

        if json_obj and "results" in json_obj:
            results = json_obj.get("results", [])
            for item in results:
                if not isinstance(item, dict):
                    continue

                endpoint_url = item.get("url", "").strip()
                if not endpoint_url:
                    continue

                status_code = int(item.get("status", 200))
                length = int(item.get("length", 0))
                words = int(item.get("words", 0))
                lines = int(item.get("lines", 0))
                fuzz_word = str(item.get("input", {}).get("FUZZ", ""))

                # Yield endpoint finding
                yield WebEndpoint.create(
                    url=endpoint_url,
                    host_ip=host_ip,
                    status_code=status_code,
                    content_length=length,
                    words=words,
                    lines=lines,
                )

                # Check for sensitive misconfiguration exposure
                if status_code in (200, 301, 302, 307) and self.SENSITIVE_PATTERN.search(fuzz_word):
                    yield AuditMisconfig.create(
                        target=endpoint_url,
                        check_id="exposed-sensitive-file",
                        title=f"Exposed Sensitive Resource ({fuzz_word})",
                        severity="high" if status_code == 200 else "medium",
                        host_ip=host_ip,
                        remediation="Restrict access to sensitive configuration, backup, or administrative paths.",
                    )
            return

        # 2. Fallback: Parse line-by-line CLI output
        base_url = self.extract_url(target) or ""
        if not base_url and context:
            flags_val = context.get("params", {}).get("flags") or context.get("params", {}).get(
                "raw_flags", ""
            )
            if isinstance(flags_val, list):
                flags_val = " ".join(str(f) for f in flags_val)
            u_match = re.search(r"-u\s+([^\s]+)", str(flags_val))
            if u_match:
                base_url = u_match.group(1).replace("FUZZ", "").rstrip("/")

        matched_any = False
        for match in self.LINE_PATTERN.finditer(cleaned):
            matched_any = True
            word, status_str, size_str, words_str, lines_str = match.groups()
            endpoint_url = f"{base_url.rstrip('/')}/{word.lstrip('/')}"
            status_code = int(status_str)

            yield WebEndpoint.create(
                url=endpoint_url,
                host_ip=host_ip,
                status_code=status_code,
                content_length=int(size_str),
                words=int(words_str),
                lines=int(lines_str),
            )

            if status_code in (200, 301, 302, 307) and self.SENSITIVE_PATTERN.search(word):
                yield AuditMisconfig.create(
                    target=endpoint_url,
                    check_id="exposed-sensitive-file",
                    title=f"Exposed Sensitive Resource ({word})",
                    severity="high" if status_code == 200 else "medium",
                    host_ip=host_ip,
                )

        # 3. Fallback: Silent mode (-s) or single-path per line output
        if not matched_any:
            ansi_escape = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
            for line in cleaned.splitlines():
                s = ansi_escape.sub("", line).strip()
                if not s or s.startswith("::") or "Progress: [" in s or s.startswith("[*]"):
                    continue
                if "\t" in s or " " in s:
                    continue
                if s.startswith("http://") or s.startswith("https://"):
                    endpoint_url = s
                else:
                    endpoint_url = f"{base_url.rstrip('/')}/{s.lstrip('/')}"
                yield WebEndpoint.create(
                    url=endpoint_url,
                    host_ip=host_ip,
                    status_code=200,
                )
                if self.SENSITIVE_PATTERN.search(s):
                    yield AuditMisconfig.create(
                        target=endpoint_url,
                        check_id="exposed-sensitive-file",
                        title=f"Exposed Sensitive Resource ({s})",
                        severity="high",
                        host_ip=host_ip,
                    )

    def _parse_json(self, text: str) -> Optional[Dict[str, Any]]:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end != -1 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except json.JSONDecodeError:
                    return None
            return None

    def sanitize_output(self, raw_stdout: str) -> str:
        """Strip ASCII banner and noisy progress lines from ffuf output."""
        lines = []
        for line in raw_stdout.splitlines():
            s = line.strip()
            if not s:
                continue
            if s.startswith("::") or s.startswith("Progress: [") or "Progress: [" in s:
                continue
            if any(banner_fragment in line for banner_fragment in ("/'___\\", "'___/ \\ \\ \\__/")):
                continue
            lines.append(line)
        return "\n".join(lines)
