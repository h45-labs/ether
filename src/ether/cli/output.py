"""Unified CLI response formatting for human, quiet, and JSON modes."""

from __future__ import annotations

import sys
from enum import Enum
from typing import Any, Mapping, Optional, Sequence

from ether.cli.formatters import print_error, print_json, print_table
from ether.common.diagnostics import failure

_VALUE_OPTIONS = {
    "--data-dir",
    "--db",
    "--tools",
    "--policy",
    "--config",
    "-s",
    "--session-id",
    "--session",
}


class ResponseMode(str, Enum):
    """Supported CLI output modes."""

    HUMAN = "human"
    QUIET = "quiet"
    JSON = "json"


def resolve_response_mode(*, is_json: bool, is_quiet: bool) -> ResponseMode:
    """Resolve the active CLI output mode (JSON takes precedence on stdout)."""
    if is_json:
        return ResponseMode.JSON
    if is_quiet:
        return ResponseMode.QUIET
    return ResponseMode.HUMAN


def detect_output_flags(argv: Sequence[str]) -> tuple[bool, bool]:
    """Scan argv before '--' for -j/--json and -q/--quiet without mutating parser state."""
    is_json = False
    is_quiet = False
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--":
            break
        if token == "--flags" and index + 1 < len(argv):
            index += 2
            continue
        if token.startswith("--flags="):
            index += 1
            continue
        opt, equals, _ = token.partition("=")
        if opt in _VALUE_OPTIONS:
            index += 1 if equals else 2
            continue
        if token in ("-j", "--json"):
            is_json = True
        elif token in ("-q", "--quiet"):
            is_quiet = True
        index += 1
    return is_json, is_quiet


def build_error_envelope(
    *,
    code: str,
    error: str = "",
    phase: Optional[str] = None,
    message: Optional[str] = None,
    next_step: Optional[str] = None,
    exit_code: int = 1,
    extra: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Build a canonical CLI error envelope grounded in ether.common.diagnostics."""
    base = failure(code, error=error, exit_code=exit_code)
    if phase is not None:
        base["phase"] = phase
    if message is not None:
        base["message"] = message
        base["stderr_snippet"] = message
    if next_step is not None:
        base["next_step"] = next_step
        base["remediation"] = next_step
    if error:
        base["error"] = error
    payload: dict[str, Any] = {**base, "status": "error"}
    if extra:
        for key, val in extra.items():
            if key not in payload or payload[key] is None:
                payload[key] = val
    return payload


def emit_json_response(payload: Mapping[str, Any]) -> None:
    """Emit exactly one JSON object to stdout."""
    print_json(dict(payload))


def emit_error_response(
    *,
    code: str,
    error: str = "",
    phase: Optional[str] = None,
    message: Optional[str] = None,
    next_step: Optional[str] = None,
    exit_code: int = 1,
    is_json: bool = False,
    is_quiet: bool = False,
    emit_stderr: bool = True,
    extra: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Emit a CLI error response according to the active response mode."""
    envelope = build_error_envelope(
        code=code,
        error=error,
        phase=phase,
        message=message,
        next_step=next_step,
        exit_code=exit_code,
        extra=extra,
    )
    if is_json:
        emit_json_response(envelope)
        if emit_stderr and not is_quiet:
            print_error(str(envelope["message"]))
    else:
        if emit_stderr:
            if envelope.get("error") == "PreflightGateRejected":
                print_error("Preflight validation failed.")
            print_error(str(envelope["message"]))
            remedy = envelope.get("next_step") or envelope.get("remediation")
            if remedy and not is_quiet:
                sys.stderr.write(f"Remedy: {remedy}\n")
                sys.stderr.flush()
    return envelope


def emit_info(message: str, *, is_json: bool = False, is_quiet: bool = False) -> None:
    """Emit informational progress to stdout (human) or stderr (json), suppressed in quiet mode."""
    if is_quiet:
        return
    stream = sys.stderr if is_json else sys.stdout
    stream.write(f"{message}\n")
    stream.flush()


def emit_chunk(text: str, *, is_json: bool = False, is_quiet: bool = False) -> None:
    """Emit a live output chunk to stdout (human) or stderr (json), suppressed in quiet mode."""
    if is_quiet:
        return
    stream = sys.stderr if is_json else sys.stdout
    stream.write(text)
    stream.flush()


def context_modes(context: Any) -> tuple[bool, bool]:
    """Safely extract (is_json, is_quiet) from a CliContext or test double."""
    raw_json = getattr(context, "is_json", False)
    raw_quiet = getattr(context, "is_quiet", False)
    is_json = raw_json if isinstance(raw_json, bool) else False
    is_quiet = raw_quiet if isinstance(raw_quiet, bool) else False
    return is_json, is_quiet


def build_success_envelope(
    payload: Optional[Mapping[str, Any]] = None,
    *,
    status: str = "ok",
    exit_code: int = 0,
    message: Optional[str] = None,
) -> dict[str, Any]:
    """Build a canonical CLI success/data envelope with is_error, status, and exit_code."""
    envelope: dict[str, Any] = {}
    if payload:
        envelope.update(payload)
    envelope["is_error"] = False
    envelope.setdefault("status", status)
    envelope["exit_code"] = exit_code
    if message is not None:
        envelope.setdefault("message", message)
    return envelope


def emit_success_response(
    payload: Optional[Mapping[str, Any]] = None,
    *,
    human_text: Optional[str] = None,
    status: str = "ok",
    exit_code: int = 0,
    message: Optional[str] = None,
    is_json: bool = False,
    is_quiet: bool = False,
) -> dict[str, Any]:
    """Emit a canonical success response in JSON, human, or quiet mode."""
    envelope = build_success_envelope(
        payload,
        status=status,
        exit_code=exit_code,
        message=message,
    )
    if is_json:
        emit_json_response(envelope)
    elif not is_quiet and human_text is not None:
        text = human_text if human_text.endswith("\n") else f"{human_text}\n"
        sys.stdout.write(text)
        sys.stdout.flush()
    return envelope


def emit_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    is_json: bool = False,
    is_quiet: bool = False,
) -> None:
    """Emit an ASCII table to stdout in human mode, suppressed in JSON and quiet modes."""
    if is_json or is_quiet:
        return
    print_table(list(headers), [[str(cell) for cell in row] for row in rows])
