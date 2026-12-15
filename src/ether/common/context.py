"""Execution context for unified tool execution across coroutines and subprocesses."""

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

from ether.common.exceptions import PolicyViolationError
from ether.common.scope import EngagementScope, ScopeValidator


@dataclass
class ExecutionContext:
    """Runtime context passed to ToolAdapter.execute_action."""

    action_id: str
    session_id: str
    policy: str = "safe"
    cwd: str = "."
    env: Optional[Dict[str, str]] = None
    use_shell: bool = False
    shell_path: Optional[str] = None
    timeout_seconds: Optional[int] = None
    runner: Optional[Any] = None
    spool_fn: Optional[Callable[[str, bool], Awaitable[None]]] = None

    scope: Optional[EngagementScope] = None

    evidence_writer: Optional[Any] = None
    authorized_args: Optional[Tuple[str, ...]] = None
    extra_args_validator: Optional[Callable[[str, Tuple[str, ...]], None]] = None

    async def spool_line(self, line: str, is_error: bool = False) -> None:
        """Stream raw wire or process output text to disk spooler and listeners."""
        if self.spool_fn is not None:
            await self.spool_fn(line, is_error)


async def checked_address(host: str, context: ExecutionContext) -> str:
    """Only hand a validated numeric address to the socket layer."""
    verdict = await ScopeValidator.check_destination(
        host,
        scope=getattr(context, "scope", None),
        policy_is_unrestricted=getattr(context, "policy", "safe") == "unrestricted",
        pin=True,
    )
    address = verdict.normalized_target
    if not verdict.allowed or not address or ScopeValidator.parse_ip(address) is None:
        raise PolicyViolationError(f"Destination denied by scope policy ({verdict.reason}).")
    return address
