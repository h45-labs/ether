"""Public failure descriptions. Never serialize arbitrary exception or process text."""

import sqlite3
from typing import Any
from uuid import uuid4

from ether.common.exceptions import PolicyViolationError

_FAILURES = {
    "INVALID_ARGUMENT": ("input", "Invalid request.", "Check the operation and argument types."),
    "SCOPE_BLOCKED": (
        "authorization",
        "Request rejected by policy.",
        "Check caller grants and session scope.",
    ),
    "BINARY_MISSING": ("execution", "Tool unavailable.", "Check registration and installation."),
    "TARGET_UNREACHABLE": (
        "execution",
        "Target unreachable.",
        "Check availability within the authorized scope.",
    ),
    "COMMAND_TIMEOUT": (
        "execution",
        "Execution timed out.",
        "Check the action status before retrying.",
    ),
    "NON_ZERO_EXIT": ("execution", "Execution failed.", "Inspect authorized action diagnostics."),
    "CAPTURE_FAILED": (
        "capture",
        "Capture failed.",
        "Check available storage and retained evidence.",
    ),
    "INTERPRETATION_FAILED": (
        "interpretation",
        "Interpretation failed.",
        "Check the evidence format and parser version.",
    ),
    "PERSISTENCE_FAILED": (
        "persistence",
        "Storage operation failed.",
        "Check storage health before retrying.",
    ),
    "INTERNAL_ERROR": (
        "execution",
        "Operation failed.",
        "Report the correlation ID to the operator.",
    ),
}
_INPUT_ERRORS = {
    "InvalidAction",
    "InvalidActionId",
    "InvalidPipeline",
    "EmptyPipeline",
    "NotFound",
    "ToolNotFound",
}


def failure(code: str, *, error: str = "", exit_code: int = 1) -> dict[str, Any]:
    """Return only known names and fixed public text, even for an untrusted failure."""
    if code not in _FAILURES:
        code = (
            "INVALID_ARGUMENT"
            if error in _INPUT_ERRORS or code == "invalid_argument"
            else "INTERNAL_ERROR"
        )
    phase, message, step = _FAILURES[code]
    return {
        "is_error": True,
        "code": code,
        "error_category": code,
        "error": error if error in _INPUT_ERRORS | {"PreflightGateRejected"} else code,
        "phase": phase,
        "correlation_id": str(uuid4()),
        "message": message,
        "next_step": step,
        "remediation": step,
        "exit_code": exit_code,
        "stderr_snippet": message,
    }


def from_exception(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, (PermissionError, PolicyViolationError)):
        return failure("SCOPE_BLOCKED")
    if isinstance(exc, sqlite3.Error):
        return failure("PERSISTENCE_FAILED")
    if isinstance(exc, (ValueError, TypeError)):
        return failure("INVALID_ARGUMENT")
    if isinstance(exc, TimeoutError):
        return failure("COMMAND_TIMEOUT")
    return failure("INTERNAL_ERROR")
