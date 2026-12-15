"""Handlers for 'ether drift' subcommands."""

from typing import Any

from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, EXIT_USAGE_ERROR, CliContext
from ether.cli.output import (
    context_modes,
    emit_error_response,
    emit_info,
    emit_success_response,
    emit_table,
)
from ether.drift.engine import audit_drift, export_baseline


async def handle_drift_export_baseline(args: Any, context: CliContext) -> int:
    """Export an investigation session graph as a ground-truth baseline JSON file."""
    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    out_path = getattr(args, "out", None)

    if not session_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="A session_id is required to export an architectural baseline.",
            next_step="Provide a session_id: ether drift export-baseline <session_id>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    try:
        async with context.open_store() as store:
            baseline = await export_baseline(store, session_id, out_path=out_path)

        node_count = len(baseline.get("nodes", []))
        target_desc = f" to '{out_path}'" if out_path else ""
        emit_success_response(
            baseline,
            human_text=(
                f"[+] Exported baseline with {node_count} nodes for session '{session_id}'{target_desc}"
            ),
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS
    except Exception as e:
        emit_error_response(
            code="INTERNAL_ERROR",
            error=type(e).__name__,
            phase="execution",
            message=f"Failed to export baseline: {e}",
            next_step="Verify the session ID and output path.",
            exit_code=EXIT_RUNTIME_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_RUNTIME_ERROR


async def handle_drift_audit(args: Any, context: CliContext) -> int:
    """Audit an observed investigation session against an architectural baseline."""
    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    baseline_path = getattr(args, "baseline", None)
    mode = getattr(args, "mode", "topology")
    record = getattr(args, "record", False)

    if not session_id or not baseline_path:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="Both session_id and --baseline file are required for drift audit.",
            next_step="Provide both <session_id> and --baseline <path>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    try:
        async with context.open_store() as store:
            report = await audit_drift(
                store,
                session_id,
                baseline=baseline_path,
                mode=mode,
                record_findings=record,
            )

        if is_json:
            emit_success_response(report.to_dict(), is_json=True, is_quiet=is_quiet)
            return EXIT_SUCCESS

        emit_info(
            f"[+] Architectural Drift Audit for Session: {session_id}",
            is_json=False,
            is_quiet=is_quiet,
        )
        emit_info(
            f"    Mode: {report.mode} | Drift Score: {report.drift_score:.4f} (0.0 = perfect match, 1.0 = total divergence)",
            is_json=False,
            is_quiet=is_quiet,
        )
        emit_info(
            f"    Summary: {report.summary['matching_count']} matching, {report.summary['missing_count']} missing, {report.summary['unexpected_count']} unexpected",
            is_json=False,
            is_quiet=is_quiet,
        )

        if report.discrepancies:
            headers = ["TYPE", "TARGET", "SEVERITY", "DESCRIPTION"]
            rows = [
                [
                    d.pik.get("discrepancy_type", ""),
                    d.pik.get("target_key", ""),
                    d.data.get("severity", "medium"),
                    d.data.get("description", ""),
                ]
                for d in report.discrepancies
            ]
            emit_info("\nDiscrepancies:", is_json=False, is_quiet=is_quiet)
            emit_table(headers, rows, is_json=False, is_quiet=is_quiet)
        else:
            emit_info(
                "[+] Zero discrepancies detected. Observed architecture conforms to baseline.",
                is_json=False,
                is_quiet=is_quiet,
            )

        if record:
            emit_info(
                f"[+] Recorded {len(report.discrepancies)} audit.drift findings to session graph.",
                is_json=False,
                is_quiet=is_quiet,
            )

        return EXIT_SUCCESS
    except Exception as e:
        emit_error_response(
            code="INTERNAL_ERROR",
            error=type(e).__name__,
            phase="execution",
            message=f"Failed to execute drift audit: {e}",
            next_step="Verify the session ID and baseline JSON file.",
            exit_code=EXIT_RUNTIME_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_RUNTIME_ERROR
