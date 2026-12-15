"""Handlers for 'ether telemetry' subcommands."""

from typing import Any

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, EXIT_USAGE_ERROR, CliContext
from ether.cli.output import (
    build_success_envelope,
    context_modes,
    emit_error_response,
    emit_json_response,
    emit_success_response,
)
from ether.graph.telemetry import GraphTelemetryCompiler


async def handle_telemetry_snapshot(args: Any, context: CliContext) -> int:
    """Compile token-budgeted agent telemetry snapshot for a session."""
    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    if not session_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="session_id is required.",
            next_step="Provide a session_id: ether telemetry snapshot <session_id>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    budget = getattr(args, "budget", None)
    max_tokens = budget if budget is not None else getattr(args, "max_tokens", None)
    selected_entity_id = getattr(args, "entity_id", None)

    async with context.open_store() as store:
        compiler = GraphTelemetryCompiler(store, session_id, settings=context.settings.telemetry)
        try:
            snapshot = await compiler.compile_telemetry_snapshot(
                selected_entity_id=selected_entity_id, max_tokens=max_tokens
            )
        except Exception as e:
            emit_error_response(
                code="INTERNAL_ERROR",
                error=type(e).__name__,
                phase="execution",
                message=f"Failed to compile telemetry snapshot: {e}",
                next_step="Verify the session ID and database state.",
                exit_code=EXIT_RUNTIME_ERROR,
                is_json=is_json,
                is_quiet=is_quiet,
            )
            return EXIT_RUNTIME_ERROR

    envelope = build_success_envelope(snapshot, exit_code=EXIT_SUCCESS)
    if is_json or not is_quiet:
        emit_json_response(envelope)
    return EXIT_SUCCESS


async def handle_telemetry_diff(args: Any, context: CliContext) -> int:
    """Compute set-theoretic graph delta by action_id or since a baseline timestamp."""
    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    baseline = getattr(args, "baseline", None)
    action_id = getattr(args, "action_id", None)
    if not session_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="session_id is required.",
            next_step="Provide a session_id: ether telemetry diff <session_id>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR
    if baseline is None and action_id is None:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="Either --action-id or --baseline timestamp is required.",
            next_step="Pass --action-id <id> or --baseline <timestamp>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    async with context.open_store() as store:
        compiler = GraphTelemetryCompiler(store, session_id)
        diff = await compiler.compute_graph_diff(baseline_timestamp=baseline, action_id=action_id)

    envelope = build_success_envelope(diff, exit_code=EXIT_SUCCESS)
    if is_json or not is_quiet:
        emit_json_response(envelope)
    return EXIT_SUCCESS


async def handle_telemetry_health(args: Any, context: CliContext) -> int:
    """Collect runtime diagnostics and emit JSON or Prometheus text metrics."""
    from ether.core.diagnostics import DiagnosticEngine

    is_json, is_quiet = context_modes(context)
    engine = DiagnosticEngine(db_path=context.db_path, tools_dir=context.tools_dir)
    metrics = await engine.collect_runtime_metrics()

    if getattr(args, "prometheus", False):
        prom_text = engine.to_prometheus_text(metrics)
        print(prom_text, end="")
        return EXIT_SUCCESS

    human_text = "\n".join(
        [
            "[+] Ether Telemetry Substrate Health",
            f"    Open FDs:               {metrics.get('open_fds')} (soft max: {metrics.get('max_fds', {}).get('soft')})",
            f"    Resident Memory (RSS):  {metrics.get('resident_memory_bytes', 0) / (1024 * 1024):.2f} MB",
            f"    Event Loop Latency:     {metrics.get('event_loop_lag_seconds', 0.0) * 1000:.3f} ms",
            f"    Active Workers:         {metrics.get('active_workers', 0)}",
            f"    Queue Depth:            {metrics.get('queue_depth', 0)}",
        ]
    )
    emit_success_response(
        metrics,
        human_text=human_text,
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS
