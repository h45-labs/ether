"""CLI handler for declarative tool pipeline execution."""

from typing import Any

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, EXIT_USAGE_ERROR, CliContext
from ether.cli.output import (
    context_modes,
    emit_error_response,
    emit_json_response,
    emit_success_response,
)
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.services.execution import SupervisedExecutionService


def _resolve_pipeline_exit_code(result: dict[str, Any]) -> int:
    if (
        result.get("exit_code") == EXIT_USAGE_ERROR
        or result.get("error_category") == "INVALID_ARGUMENT"
    ):
        return EXIT_USAGE_ERROR
    return EXIT_RUNTIME_ERROR


async def handle_pipeline_run(args: Any, context: CliContext) -> int:
    """Execute declarative pipeline string and stream results."""
    is_json = context.is_json
    is_quiet = getattr(context, "is_quiet", False)
    expression = getattr(args, "expression", None)
    if not expression:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="InvalidPipeline",
            phase="input",
            message=(
                "Pipeline expression is required "
                "(e.g. 'subfinder(target=example.com) | dnspython | http_probe')."
            ),
            next_step="Provide a pipeline expression to execute.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    session_id = getattr(args, "session", None) or getattr(args, "session_id", None)
    registry = context.get_registry()

    async with context.open_store() as store:
        policy = (
            GatePolicy(context.policy)
            if not isinstance(context.policy, GatePolicy)
            else context.policy
        )
        cli_caller = getattr(context, "caller", None)
        gw = ActionGateway(registry=registry, store=store, policy=policy, settings=context.settings)
        service = SupervisedExecutionService(gateway=gw, store=store, default_caller=cli_caller)
        result = await service.execute_pipeline(
            expression=expression, session_id=session_id, caller=cli_caller
        )

        if result.get("is_error"):
            exit_code = _resolve_pipeline_exit_code(result)
            if is_json:
                emit_json_response({**result, "status": "error", "exit_code": exit_code})
            else:
                emit_error_response(
                    code=str(result.get("error_category") or "INTERNAL_ERROR"),
                    error=str(result.get("error") or ""),
                    phase=result.get("phase"),
                    message=str(result.get("message") or "Pipeline execution failed."),
                    next_step=result.get("next_step") or result.get("remediation"),
                    exit_code=exit_code,
                    is_json=False,
                    is_quiet=is_quiet,
                )
            return exit_code

    is_json, is_quiet = context_modes(context)
    emit_success_response(
        {
            "expression": expression,
            "count": result["total_findings"],
            "findings": result["findings"],
        },
        human_text=f"[*] Pipeline completed ({result['total_findings']} finding(s)).",
        status="completed",
        exit_code=EXIT_SUCCESS,
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS
