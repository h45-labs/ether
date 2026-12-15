"""Least-privilege supervisor capability dropping and isolated scanner execution (ether.core.privilege)."""

from __future__ import annotations

import ctypes
import ctypes.util
import ipaddress
import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

# Linux prctl constants
_PR_SET_NO_NEW_PRIVS = 38
_PR_CAP_AMBIENT = 47
_PR_CAP_AMBIENT_CLEAR_ALL = 4


class PrivilegeGovernor:
    """Enforces least-privilege execution by dropping supervisor capabilities on Linux."""

    @staticmethod
    def drop_supervisor_capabilities() -> Dict[str, Any]:
        """Set PR_SET_NO_NEW_PRIVS and clear ambient capabilities on Linux."""
        sys_name = platform.system().lower()
        if sys_name != "linux":
            return {"platform": sys_name, "supported": False, "no_new_privs": False}

        libc_name = ctypes.util.find_library("c")
        if not libc_name:
            return {"platform": sys_name, "supported": False, "no_new_privs": False}

        libc = ctypes.CDLL(libc_name, use_errno=True)
        nnp_rc = libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        amb_rc = libc.prctl(_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
        return {
            "platform": sys_name,
            "supported": True,
            "no_new_privs": nnp_rc == 0,
            "ambient_cleared": amb_rc == 0,
        }

    @staticmethod
    def build_isolated_worker_command(
        cmd: Sequence[str],
        uds_path: Optional[Path] = None,
        use_netns: bool = False,
        allowed_cidrs: Sequence[str] = (),
    ) -> List[str]:
        """Wrap a scanner command in rootless netns / isolated worker invocation or fail closed when isolation is requested."""
        base_cmd = [str(c) for c in cmd]
        if use_netns:
            if uds_path is not None or platform.system() != "Linux":
                raise PermissionError("Network isolation requires a local Linux worker")
            tools = []
            for name in ("unshare", "ip", "nft", "setpriv"):
                path = shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")
                if not path:
                    raise PermissionError(f"Missing isolation dependency: {name}")
                tools.append(path)
            rules = [
                "add table inet ether_guard",
                "add chain inet ether_guard output { type filter hook output priority 0; policy drop; }",
            ]
            for cidr in allowed_cidrs:
                network = ipaddress.ip_network(cidr)
                if "%" in str(network):
                    raise ValueError("Network interface identifiers are unsupported")
                family = "ip" if network.version == 4 else "ip6"
                rules.append(f"add rule inet ether_guard output {family} daddr {network} accept")
            rules.append("add rule inet ether_guard output counter reject")
            return [
                tools[0],
                "--user",
                "--map-root-user",
                "--net",
                "--",
                sys.executable,
                "-I",
                "-S",
                str(Path(__file__).with_name("_netns.py")),
                os.readlink("/proc/self/ns/net"),
                *tools[1:],
                "\n".join(rules) + "\n",
                *base_cmd,
            ]
        if uds_path is not None:
            return ["ether-worker", "--socket", str(uds_path), "--", *base_cmd]
        return base_cmd
