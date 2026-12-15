"""Handlers for 'ether session' subcommands."""

from typing import Any

from ether import paths
from ether.cli.context import EXIT_RUNTIME_ERROR, EXIT_SUCCESS, EXIT_USAGE_ERROR, CliContext
from ether.cli.output import (
    context_modes,
    emit_error_response,
    emit_info,
    emit_success_response,
    emit_table,
)


async def handle_session_list(args: Any, context: CliContext) -> int:
    """List investigation sessions in the database."""
    is_json, is_quiet = context_modes(context)
    workspace_id = getattr(args, "workspace_id", None)

    async with context.open_store() as store:
        if workspace_id:
            sessions = await store.list_sessions(workspace_id)
        else:
            sessions = await store.list_all_sessions()

    if is_json:
        emit_success_response(
            {"total": len(sessions), "sessions": sessions},
            status="ok" if sessions else "empty",
            is_json=True,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    headers = ["SESSION ID", "WORKSPACE ID", "NAME", "CREATED AT"]
    rows = [
        [
            s.get("id", ""),
            s.get("workspace_id", ""),
            s.get("name", ""),
            str(s.get("created_at", ""))[:19],
        ]
        for s in sessions
    ]
    emit_table(headers, rows, is_json=False, is_quiet=is_quiet)
    return EXIT_SUCCESS


async def handle_session_create(args: Any, context: CliContext) -> int:
    """Create a new investigation session."""
    is_json, is_quiet = context_modes(context)
    name = getattr(args, "name", "New Session")
    workspace_id = getattr(args, "workspace_id", None)

    async with context.open_store() as store:
        if not workspace_id:
            ws_id, sess_id = await store.get_or_create_default_session()
            workspace_id = ws_id

        sess_id = await store.create_session(workspace_id, name)

    emit_success_response(
        {"session_id": sess_id, "workspace_id": workspace_id, "name": name},
        human_text=f"[+] Created session '{name}' (ID: {sess_id}) in workspace '{workspace_id}'",
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS


async def handle_session_verify_audit(args: Any, context: CliContext) -> int:
    """Verify cryptographic chain of custody and file hashes for a session's audit manifest."""
    from ether.common.forensic_log import ForensicLogManager

    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    if not session_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="Missing required session_id.",
            next_step="Provide a session_id: ether session verify-audit <session_id>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    is_valid, records = ForensicLogManager.verify_session_audit(
        session_id, data_dir=context.data_dir
    )
    status_label = "empty" if (is_valid and not records) else ("valid" if is_valid else "invalid")
    if is_json:
        if is_valid:
            emit_success_response(
                {
                    "session_id": session_id,
                    "valid": True,
                    "status": status_label,
                    "entries": records,
                },
                status=status_label,
                exit_code=EXIT_SUCCESS,
                is_json=True,
                is_quiet=is_quiet,
            )
            return EXIT_SUCCESS
        emit_error_response(
            code="CAPTURE_FAILED",
            error="AuditVerificationFailed",
            phase="capture",
            message="Forensic audit verification FAILED: Tampering or corruption detected.",
            next_step="Inspect 'entries' for tampered or missing audit records.",
            exit_code=EXIT_RUNTIME_ERROR,
            is_json=True,
            is_quiet=is_quiet,
            extra={
                "session_id": session_id,
                "valid": False,
                "status": "invalid",
                "entries": records,
            },
        )
        return EXIT_RUNTIME_ERROR

    if not records:
        emit_info(
            f"[-] No audit manifest found for session '{session_id}'.",
            is_json=False,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    headers = ["INDEX", "ACTION ID", "TOOL", "LOG FILE", "CHAIN", "FILE", "STATUS"]
    rows = []
    for r in records:
        rows.append(
            [
                str(r["index"]),
                str(r["action_id"])[:8],
                str(r["tool"]),
                str(r["log_file"]),
                "PASS" if r["hash_chain_valid"] else "FAIL",
                "PASS" if r["file_hash_valid"] else "FAIL",
                "VALID" if r["valid"] else "TAMPERED",
            ]
        )
    emit_table(headers, rows, is_json=False, is_quiet=is_quiet)
    if is_valid:
        emit_info(
            f"[+] Cryptographic audit chain verified: All {len(records)} entries intact.",
            is_json=False,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    emit_error_response(
        code="CAPTURE_FAILED",
        error="AuditVerificationFailed",
        phase="capture",
        message="Forensic audit verification FAILED: Tampering or corruption detected.",
        next_step="Re-run with --json to inspect failing audit entries.",
        exit_code=EXIT_RUNTIME_ERROR,
        is_json=False,
        is_quiet=is_quiet,
    )
    return EXIT_RUNTIME_ERROR


async def handle_session_close(args: Any, context: CliContext) -> int:
    """Seal a session as forensically closed and compress raw log spools to .log.gz."""
    from ether.common.forensic_log import ForensicLogManager

    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    if not session_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="Missing required session_id.",
            next_step="Provide a session_id: ether session close <session_id>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    async with context.open_store() as store:
        await store.close_session(session_id)

    compressed = ForensicLogManager.compress_session_logs(session_id, data_dir=context.data_dir)
    compressed_count = len(compressed)

    emit_success_response(
        {
            "session_id": session_id,
            "status": "CLOSED",
            "compressed_logs": compressed_count,
        },
        human_text=(
            f"[+] Forensically sealed session '{session_id}' "
            f"(compressed {compressed_count} log spool(s) to .log.gz)."
        ),
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS


async def handle_session_use(args: Any, context: CliContext) -> int:
    """Pin an existing session ID as the active default session."""
    is_json, is_quiet = context_modes(context)
    session_id = getattr(args, "session_id", None)
    if not session_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="session_id is required. Usage: ether session use <session_id>",
            next_step="Provide a valid session_id.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    async with context.open_store() as store:
        sess = await store.get_session(session_id)
        if sess is None:
            emit_error_response(
                code="INVALID_ARGUMENT",
                error="NotFound",
                phase="input",
                message=f"Session '{session_id}' not found.",
                next_step="Run 'ether session list' to inspect available sessions.",
                exit_code=EXIT_RUNTIME_ERROR,
                is_json=is_json,
                is_quiet=is_quiet,
                extra={"session_id": session_id},
            )
            return EXIT_RUNTIME_ERROR

    paths.atomic_create_file(context.active_session_file(), f"{session_id}\n")
    emit_success_response(
        {"active_session": session_id, "name": sess.get("name", "")},
        human_text=f"[+] Active session pinned to '{session_id}' ({sess.get('name', '')}).",
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS
