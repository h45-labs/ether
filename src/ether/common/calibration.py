"""Shared HTTP response calibration within the trusted package boundary."""

import logging
import uuid
from typing import Any, Dict, Optional

import httpcore
import httpx

from ether.common.exceptions import PolicyViolationError
from ether.common.scope import EngagementScope, ScopeValidator
from ether.common.transport import PinnedTransport, SSRFPinnedError

logger = logging.getLogger(__name__)


async def calibrate_fuzzer_baseline(
    url: str,
    timeout_sec: float = 3.0,
    policy_is_unrestricted: bool = False,
    *,
    scope: Optional[EngagementScope] = None,
) -> Optional[Dict[str, Any]]:
    """Probe random non-existent path to detect custom 404 / wildcard response geometry.

    Enforces ScopeValidator pre-connect before issuing any HTTP request.
    Returns dict with 'size', 'words', 'lines', 'status_code' if server responds uniformly,
    or None if fail-open on network timeout / error.
    """
    if not url or not (url.startswith("http://") or url.startswith("https://")):
        return None

    verdict = await ScopeValidator.check_destination(
        url, scope=scope, policy_is_unrestricted=policy_is_unrestricted
    )
    if not verdict.allowed:
        raise PolicyViolationError(
            f"Target '{url}' blocked by ScopeValidator pre-connect ({verdict.reason})."
        )

    nonce = uuid.uuid4().hex[:8]
    probe_url = f"{url.rstrip('/')}/.ether_probe_{nonce}"
    try:
        async with PinnedTransport.create_client(
            scope=scope, timeout=timeout_sec, policy_is_unrestricted=policy_is_unrestricted
        ) as client:
            resp = await client.get(probe_url)
            text = resp.text
            return {
                "status_code": resp.status_code,
                "size": len(resp.content),
                "words": len(text.split()),
                "lines": len(text.splitlines()),
            }
    except SSRFPinnedError as error:
        raise PolicyViolationError(str(error)) from error
    except (
        httpx.HTTPError,
        httpcore.NetworkError,
        httpcore.TimeoutException,
        httpcore.ProtocolError,
    ) as e:
        logger.warning(f"Fuzzer baseline calibration failed-open on {probe_url}: {e}")
        return None
