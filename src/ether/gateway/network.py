"""Network interface and local host (LHOST) discovery utilities for Ether."""

import logging
import socket
import subprocess
import time
from dataclasses import dataclass
from typing import Optional, Tuple

from ether.core.executor import sanitize_subprocess_env

logger = logging.getLogger(__name__)

__all__ = ["LhostResolver", "get_lhost_info", "clear_lhost_cache"]


@dataclass
class _LhostCacheEntry:
    timestamp: float
    ip: str
    interface: str

    @property
    def value(self) -> Tuple[str, str]:
        return (self.ip, self.interface)

    def is_valid(self, ttl: float, now: float) -> bool:
        return (now - self.timestamp) < ttl


class LhostResolver:
    """Per-instance LHOST and interface resolver with isolated TTL caching."""

    def __init__(self, ttl: float = 10.0) -> None:
        self.ttl = ttl
        self._cache: Optional[_LhostCacheEntry] = None

    def clear_cache(self) -> None:
        """Explicitly invalidate this resolver's cached LHOST discovery result."""
        self._cache = None

    def resolve(self, ttl: Optional[float] = None, force_refresh: bool = False) -> Tuple[str, str]:
        """Discover local host IP and interface name, prioritizing VPN/tunnel interfaces."""
        effective_ttl = self.ttl if ttl is None else ttl
        now = time.time()
        if (
            not force_refresh
            and self._cache is not None
            and self._cache.is_valid(effective_ttl, now)
        ):
            return self._cache.value

        # 1. Try 'ip -brief -4 addr show' (Linux standard)
        try:
            res = subprocess.run(
                ["ip", "-brief", "-4", "addr", "show"],
                env=sanitize_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            if res.returncode == 0:
                vpn_candidates = []
                regular_candidates = []
                for line in res.stdout.strip().splitlines():
                    parts = line.split()
                    if len(parts) >= 3:
                        iface = parts[0]
                        status = parts[1].upper()
                        cidr = parts[2]
                        ip = cidr.split("/")[0]
                        if iface == "lo":
                            continue
                        if iface.startswith(("tun", "wg", "tap", "ppp", "utun")):
                            vpn_candidates.append((ip, iface))
                        elif status == "UP":
                            regular_candidates.append((ip, iface))

                if vpn_candidates:
                    ip, iface = vpn_candidates[0]
                    self._cache = _LhostCacheEntry(now, ip, iface)
                    return (ip, iface)
                if regular_candidates:
                    ip, iface = regular_candidates[0]
                    self._cache = _LhostCacheEntry(now, ip, iface)
                    return (ip, iface)
        except (OSError, subprocess.SubprocessError, UnicodeError):
            logger.debug("Interface listing unavailable")

        # 2. Socket routing query fallback (determines default route egress IP)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.2)
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
            self._cache = _LhostCacheEntry(now, ip, "default")
            return (ip, "default")
        except OSError:
            logger.debug("Default route unavailable")

        # 3. Ultimate loopback fallback
        fallback = ("127.0.0.1", "lo")
        self._cache = _LhostCacheEntry(now, fallback[0], fallback[1])
        return fallback

    def __call__(self) -> Tuple[str, str]:
        return self.resolve()


def clear_lhost_cache() -> None:
    """No-op retained for backward compatibility; LHOST caching is per-resolver."""
    return None


def get_lhost_info(
    ttl: float = 10.0,
    force_refresh: bool = False,
    *,
    resolver: Optional[LhostResolver] = None,
) -> Tuple[str, str]:
    """Discover the local host IP and interface name, prioritizing VPN/tunnel interfaces.

    Returns:
        Tuple of (ip_address, interface_name), e.g. ("10.10.14.5", "tun0") or ("192.168.1.50", "eth0").
    """
    active_resolver = resolver if resolver is not None else LhostResolver(ttl=ttl)
    return active_resolver.resolve(ttl=ttl, force_refresh=force_refresh)
