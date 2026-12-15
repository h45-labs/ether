"""CLI handler for declarative tool pipeline execution."""

from typing import Any

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, CliContext
from ether.cli.formatters import print_error, print_json
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.services.execution import SupervisedExecutionService


async def handle_pipeline_run(args: Any, context: CliContext) -> int:
    """Execute declarative pipeline string and stream results."""
    expression = getattr(args, "expression", None)
    if not expression:
        print_error(
            "Pipeline expression is required (e.g. 'subfinder(target=example.com) | dnspython | http_probe')."
        )
        return EXIT_RUNTIME_ERROR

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
            if context.is_json:
                print_json(result)
            else:
                print_error(result["message"] + " " + result["next_step"])
            return EXIT_RUNTIME_ERROR

    print_json(
        {
            "expression": expression,
            "count": result["total_findings"],
            "findings": result["findings"],
        }
    )
    return EXIT_SUCCESS
