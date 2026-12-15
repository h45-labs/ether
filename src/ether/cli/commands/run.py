"""Handler for 'ether run <tool> <target>' command."""

from typing import Any

from ether.cli.context import (
    EXIT_MISSING_DEP,
    EXIT_RUNTIME_ERROR,
    EXIT_SUCCESS,
    EXIT_USAGE_ERROR,
    CliContext,
)
from ether.cli.output import (
    emit_chunk,
    emit_error_response,
    emit_info,
    emit_json_response,
)
from ether.gateway.gate import ActionGateway
from ether.services.execution import SupervisedExecutionService


def _resolve_error_exit_code(result: dict[str, Any]) -> int:
    raw_exit = result.get("exit_code")
    if raw_exit == EXIT_MISSING_DEP or result.get("error_category") == "BINARY_MISSING":
        return EXIT_MISSING_DEP
    if raw_exit == EXIT_USAGE_ERROR or result.get("error_category") == "INVALID_ARGUMENT":
        return EXIT_USAGE_ERROR
    return EXIT_RUNTIME_ERROR


async def handle_run(args: Any, context: CliContext) -> int:
    """Execute a tool action through the unified SupervisedExecutionService."""
    tool_name = getattr(args, "tool", None)
    target = getattr(args, "target", None)
    flags = getattr(args, "flags", None)
    is_json = context.is_json
    is_quiet = getattr(context, "is_quiet", False)

    if not tool_name or not target:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="InvalidArguments",
            phase="input",
            message="Both tool and target are required. Usage: ether run <tool> <target> [flags...]",
            next_step="Provide both <tool> and <target>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    registry = context.get_registry()
    if not registry.get_tool(tool_name):
        emit_error_response(
            code="BINARY_MISSING",
            error="ToolNotFound",
            phase="input",
            message=f"Tool '{tool_name}' is not registered.",
            next_step="Check registered tools via 'ether tool search' or 'ether tool list'.",
            exit_code=EXIT_MISSING_DEP,
            is_json=is_json,
            is_quiet=is_quiet,
            extra={"tool_name": tool_name},
        )
        return EXIT_MISSING_DEP

    gateway = ActionGateway(registry=registry, policy=context.policy, settings=context.settings)
    profile = getattr(args, "profile", None)
    timeout_arg = getattr(args, "timeout", None)
    timeout_seconds = (
        float(timeout_arg)
        if timeout_arg is not None
        else context.settings.execution.default_timeout_sec
    )
    wait_timeout_arg = getattr(args, "wait_timeout", None)
    wait_timeout_seconds = float(wait_timeout_arg) if wait_timeout_arg is not None else None

    async with context.open_store() as store:
        gateway.store = store
        session_id = getattr(args, "session_id", None)
        cli_caller = getattr(context, "caller", None)
        service = SupervisedExecutionService(
            gateway=gateway, store=store, default_caller=cli_caller
        )

        emit_info(
            f"[*] Dispatching {tool_name} against {target} (Policy: {context.policy.value})",
            is_json=is_json,
            is_quiet=is_quiet,
        )

        def _chunk_cb(text: str) -> None:
            emit_chunk(text, is_json=is_json, is_quiet=is_quiet)

        try:
            result = await service.execute_tool(
                tool_name=tool_name,
                target=target,
                arguments={"flags": flags},
                session_id=session_id,
                timeout_seconds=timeout_seconds,
                wait_timeout_seconds=wait_timeout_seconds,
                include_raw=True,
                chunk_callback=_chunk_cb,
                profile=profile,
                caller=cli_caller,
            )
        finally:
            await service.exec_sess.shutdown(timeout_seconds=2.0)

        if result.get("is_error"):
            exit_code = _resolve_error_exit_code(result)
            if is_json:
                emit_json_response({**result, "status": "error", "exit_code": exit_code})
            else:
                emit_error_response(
                    code=str(result.get("error_category") or "NON_ZERO_EXIT"),
                    error=str(result.get("error") or ""),
                    phase=result.get("phase"),
                    message=str(result.get("message") or "Execution failed."),
                    next_step=result.get("next_step") or result.get("remediation"),
                    exit_code=exit_code,
                    is_json=False,
                    is_quiet=is_quiet,
                )
            return exit_code

        if result.get("status") == "running":
            if is_json:
                running_payload: dict[str, Any] = {
                    "is_error": False,
                    "action_id": result.get("action_id"),
                    "session_id": result.get("session_id"),
                    "tool_name": tool_name,
                    "status": "running",
                    "exit_code": EXIT_SUCCESS,
                    "message": result.get("message"),
                    "tokens_consumed": result.get("tokens_consumed", 0),
                }
                if "timeout_type" in result:
                    running_payload["timeout_type"] = result["timeout_type"]
                if "diff" in result:
                    running_payload["diff"] = result["diff"]
                    running_payload["findings_count"] = result.get("findings_count", 0)
                emit_json_response(running_payload)
            else:
                emit_info(
                    f"\n[*] {result.get('message')}",
                    is_json=False,
                    is_quiet=is_quiet,
                )
            return EXIT_SUCCESS

        findings_count = result.get("findings_count", 0)
        status = result.get("status", "completed")
        if is_json:
            payload: dict[str, Any] = {
                "is_error": False,
                "action_id": result.get("action_id"),
                "session_id": result.get("session_id"),
                "tool_name": tool_name,
                "status": status,
                "exit_code": EXIT_SUCCESS,
                "findings_count": findings_count,
                "diff": result.get("diff"),
            }
            if "phase_outcomes" in result:
                payload["phase_outcomes"] = result["phase_outcomes"]
            emit_json_response(payload)
        else:
            emit_info(
                f"\n[*] Execution finished (Status: {status}, Findings: {findings_count})",
                is_json=False,
                is_quiet=is_quiet,
            )

        return EXIT_SUCCESS
