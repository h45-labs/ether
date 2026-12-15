"""Handler for 'ether doctor' diagnostic command."""

from typing import Any

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, CliContext
from ether.cli.output import (
    context_modes,
    emit_error_response,
    emit_success_response,
)
from ether.core.diagnostics import DiagnosticEngine


async def handle_doctor(args: Any, context: CliContext) -> int:
    """Run system, database, and tool diagnostics."""
    is_json, is_quiet = context_modes(context)
    engine = DiagnosticEngine(db_path=context.db_path, tools_dir=context.tools_dir)
    report = await engine.run()

    if report.healthy:
        emit_success_response(
            report.to_dict(),
            human_text=DiagnosticEngine.format_terminal_report(report),
            status="healthy",
            exit_code=EXIT_SUCCESS,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    if is_json:
        emit_error_response(
            code="INTERNAL_ERROR",
            error="DiagnosticFailed",
            phase="execution",
            message="System diagnostics reported unhealthy checks.",
            next_step="Inspect 'checks' in the diagnostic report.",
            exit_code=EXIT_RUNTIME_ERROR,
            is_json=True,
            is_quiet=is_quiet,
            extra={**report.to_dict(), "status": "unhealthy"},
        )
    else:
        if not is_quiet:
            print(DiagnosticEngine.format_terminal_report(report))
        emit_error_response(
            code="INTERNAL_ERROR",
            error="DiagnosticFailed",
            phase="execution",
            message="System diagnostics reported unhealthy checks.",
            next_step="Run 'ether doctor --json' to inspect failing checks.",
            exit_code=EXIT_RUNTIME_ERROR,
            is_json=False,
            is_quiet=is_quiet,
        )
    return EXIT_RUNTIME_ERROR
