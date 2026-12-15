"""Handler for 'ether run <tool> <target>' command."""

import sys
from typing import Any

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, CliContext
from ether.cli.formatters import print_error, print_json
from ether.gateway.gate import ActionGateway
from ether.services.execution import SupervisedExecutionService


async def handle_run(args: Any, context: CliContext) -> int:
    """Execute a tool action through the unified SupervisedExecutionService."""
    tool_name = getattr(args, "tool", None)
    target = getattr(args, "target", None)
    flags = getattr(args, "flags", None)
    if not tool_name or not target:
        print_error(
            "Both tool and target are required. Usage: ether run <tool> <target> [flags...]"
        )
        return EXIT_RUNTIME_ERROR

    registry = context.get_registry()
    if not registry.get_tool(tool_name):
        print_error(f"Tool '{tool_name}' is not registered.")
        return EXIT_RUNTIME_ERROR

    gateway = ActionGateway(registry=registry, policy=context.policy, settings=context.settings)
    profile = getattr(args, "profile", None)
    timeout_arg = getattr(args, "timeout", None)
    timeout_seconds = (
        float(timeout_arg)
        if timeout_arg is not None
        else context.settings.execution.default_timeout_sec
    )

    async with context.open_store() as store:
        gateway.store = store
        session_id = getattr(args, "session_id", None)
        cli_caller = getattr(context, "caller", None)
        service = SupervisedExecutionService(
            gateway=gateway, store=store, default_caller=cli_caller
        )

        if not context.is_json:
            print(f"[*] Dispatching {tool_name} against {target} (Policy: {context.policy.value})")
        else:
            print(
                f"[*] Dispatching {tool_name} against {target} (Policy: {context.policy.value})",
                file=sys.stderr,
            )

        def _chunk_cb(text: str) -> None:
            if not context.is_json:
                sys.stdout.write(text)
                sys.stdout.flush()
            else:
                sys.stderr.write(text)
                sys.stderr.flush()

        result = await service.execute_tool(
            tool_name=tool_name,
            target=target,
            arguments={"flags": flags},
            session_id=session_id,
            timeout_seconds=timeout_seconds,
            include_raw=True,
            chunk_callback=_chunk_cb,
            profile=profile,
            caller=cli_caller,
        )

        if result.get("is_error"):
            if context.is_json:
                print_json({**result, "status": "error"})
            else:
                if result.get("error") == "PreflightGateRejected":
                    print_error("Preflight validation failed.")
                print_error(result["message"])
                print(f"Remedy: {result['next_step']}", file=sys.stderr)
            return EXIT_RUNTIME_ERROR

        if not context.is_json:
            findings_count = result.get("findings_count", 0)
            status = result.get("status", "completed")
            print(f"\n[*] Execution finished (Status: {status}, Findings: {findings_count})")
        else:
            print_json(
                {
                    "action_id": result.get("action_id"),
                    "session_id": result.get("session_id"),
                    "tool_name": tool_name,
                    "status": result.get("status"),
                    "findings_count": result.get("findings_count", 0),
                    "diff": result.get("diff"),
                }
            )

        return EXIT_SUCCESS
