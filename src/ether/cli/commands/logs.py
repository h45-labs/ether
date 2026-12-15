"""Handlers for 'ether logs' subcommands."""

import os
from typing import Any

from ether import paths
from ether.cli.context import EXIT_SUCCESS, CliContext
from ether.cli.output import context_modes, emit_success_response
from ether.common.logging import get_recent_crash_summary
from ether.common.storage import StorageLifecycleManager


def handle_logs(args: Any, context: CliContext) -> int:
    """Display system log records, recent crash reports, or enforce log retention."""
    is_json, is_quiet = context_modes(context)
    if getattr(args, "prune", False):
        logs_dir = paths.get_default_logs_dir(context.data_dir)
        max_disk_mb = int(getattr(args, "max_disk_mb", 1000))
        max_age_days = int(getattr(args, "max_age_days", 30))
        include_forensic = bool(getattr(args, "include_forensic", False))

        report = StorageLifecycleManager.enforce_retention_policy(
            logs_dir=logs_dir,
            max_disk_mb=max_disk_mb,
            max_age_days=max_age_days,
            include_forensic=include_forensic,
        )
        human_text = "\n".join(
            [
                "[+] Log Retention Policy Enforced:",
                f"    Scanned:    {report.total_scanned_bytes / (1024 * 1024):.2f} MB",
                f"    Compressed: {report.compressed_files} files",
                f"    Pruned:     {report.pruned_files} files",
                f"    Freed:      {report.freed_bytes / (1024 * 1024):.2f} MB",
                f"    Protected:  {report.skipped_forensic_files} forensic logs preserved",
                f"    Remaining:  {report.remaining_bytes / (1024 * 1024):.2f} MB",
            ]
        )
        emit_success_response(
            report.to_dict(),
            human_text=human_text,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    show_crashes = bool(getattr(args, "crashes", False))
    lines_limit = int(getattr(args, "limit", 50))

    if show_crashes:
        crash = get_recent_crash_summary(context.data_dir, max_lines=lines_limit)
        if crash:
            human_text = "\n".join(
                [
                    f"Recent Crash [{crash['timestamp']}]:",
                    f"Summary: {crash['summary']}",
                    "\nTraceback:",
                    str(crash["block"]),
                ]
            )
            emit_success_response(
                crash,
                human_text=human_text,
                status="ok",
                is_json=is_json,
                is_quiet=is_quiet,
            )
        else:
            emit_success_response(
                {},
                human_text="[+] No unhandled crashes recorded in system log.",
                status="empty",
                is_json=is_json,
                is_quiet=is_quiet,
            )
        return EXIT_SUCCESS

    log_path = paths.get_system_log_path(context.data_dir)
    if not os.path.exists(log_path):
        emit_success_response(
            {"log_file": log_path, "lines": []},
            human_text=f"[+] No system log file at '{log_path}'.",
            status="empty",
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        all_lines = f.readlines()
        tail = all_lines[-lines_limit:]

    emit_success_response(
        {"log_file": log_path, "lines": [line.rstrip() for line in tail]},
        human_text="".join(tail).rstrip("\n") if tail else f"[+] System log '{log_path}' is empty.",
        status="ok" if tail else "empty",
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS
