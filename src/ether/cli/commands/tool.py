"""Handlers for 'ether tool' subcommands."""

import shutil
from typing import Any

from ether.cli.context import EXIT_MISSING_DEP, EXIT_SUCCESS, EXIT_USAGE_ERROR, CliContext
from ether.cli.output import (
    context_modes,
    emit_error_response,
    emit_success_response,
    emit_table,
)


def handle_tool_list(args: Any, context: CliContext) -> int:
    """List all available tool adapters in ToolRegistry."""
    is_json, is_quiet = context_modes(context)
    registry = context.get_registry()
    if hasattr(registry, "list_tool_summaries"):
        entries = registry.list_tool_summaries()
    else:
        entries = []
        for name in sorted(registry.list_tools()):
            data = registry.get_tool(name) or {}
            manifest = data.get("manifest")
            adapter = data.get("adapter")
            meta = getattr(manifest, "meta", None)
            tier = getattr(meta, "execution_tier", "subprocess") if meta else "subprocess"
            binary = getattr(meta, "binary", name) if meta else name
            installed = bool(adapter.validate_install()) if adapter else False
            entries.append(
                {
                    "name": name,
                    "binary": binary,
                    "tier": tier,
                    "installed": installed,
                    "category": getattr(meta, "category", "general") if meta else "general",
                    "description": getattr(meta, "description", "") if meta else "",
                }
            )

    if is_json:
        emit_success_response(
            {"total": len(entries), "tools": entries},
            status="ok" if entries else "empty",
            is_json=True,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    headers = ["TOOL", "TIER", "BINARY", "INSTALLED", "CATEGORY", "DESCRIPTION"]
    rows = []
    for entry in entries:
        desc = entry.get("description", "")
        if len(desc) > 50:
            desc = desc[:47] + "..."
        installed_str = "yes" if entry.get("installed") else "no"
        rows.append(
            [
                entry["name"],
                entry.get("tier", "subprocess"),
                entry.get("binary", entry["name"]),
                installed_str,
                entry.get("category", "general"),
                desc,
            ]
        )

    emit_table(headers, rows, is_json=False, is_quiet=is_quiet)
    return EXIT_SUCCESS


def handle_tool_search(args: Any, context: CliContext) -> int:
    """Search registered tools by keyword, accepted schema, or produced schema."""
    is_json, is_quiet = context_modes(context)
    registry = context.get_registry()
    matches = registry.search_tools(
        query=getattr(args, "query", None),
        accepts=getattr(args, "accepts", None),
        produces=getattr(args, "produces", None),
        include_profiles=True,
    )

    if is_json:
        emit_success_response(
            {"total": len(matches), "tools": matches},
            status="ok" if matches else "empty",
            is_json=True,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    headers = ["TOOL", "TIER", "INSTALLED", "PROFILES", "SUMMARY"]
    rows = []
    for entry in matches:
        profs = ",".join(sorted((entry.get("profiles") or {}).keys())) or "-"
        summary = entry.get("one_line_summary") or entry.get("description", "")
        if len(summary) > 55:
            summary = summary[:52] + "..."
        rows.append(
            [
                entry["name"],
                entry.get("tier", "subprocess"),
                "yes" if entry.get("installed") else "no",
                profs,
                summary,
            ]
        )

    emit_table(headers, rows, is_json=False, is_quiet=is_quiet)
    return EXIT_SUCCESS


def handle_tool_info(args: Any, context: CliContext) -> int:
    """Display detailed manifest and capabilities for a specific tool."""
    is_json, is_quiet = context_modes(context)
    tool_name = getattr(args, "name", None)
    if not tool_name:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="Tool name is required.",
            next_step="Provide a tool name: ether tool info <name>.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    registry = context.get_registry()
    data = registry.get_tool(tool_name)
    if not data or not data.get("manifest"):
        emit_error_response(
            code="BINARY_MISSING",
            error="ToolNotFound",
            phase="input",
            message=f"Tool '{tool_name}' not found.",
            next_step="Check registered tools via 'ether tool list' or 'ether tool search'.",
            exit_code=EXIT_MISSING_DEP,
            is_json=is_json,
            is_quiet=is_quiet,
            extra={"tool_name": tool_name},
        )
        return EXIT_MISSING_DEP

    manifest = data["manifest"]
    meta = getattr(manifest, "meta", None)
    tier = getattr(meta, "execution_tier", "subprocess") if meta else "subprocess"
    binary = getattr(meta, "binary", tool_name) if meta else tool_name
    bin_path = shutil.which(binary) if binary else None
    adapter = data.get("adapter")
    is_installed = (
        adapter.validate_install() if (tier == "coroutine" and adapter) else (bin_path is not None)
    )

    from ether.gateway.preflight import get_tool_target_guidance

    recommended_flags: list[dict[str, Any]] = []
    profiles = getattr(manifest, "profiles", None) or {}
    for profile_name, flag_vec in profiles.items():
        recommended_flags.append({"profile": profile_name, "flags": list(flag_vec)})

    info = {
        "name": tool_name,
        "tier": tier,
        "execution_tier": tier,
        "binary": binary or "native",
        "binary_path": bin_path,
        "installed": is_installed,
        "category": getattr(meta, "category", "general") if meta else "general",
        "one_line_summary": getattr(meta, "one_line_summary", "") if meta else "",
        "description": getattr(meta, "description", "") if meta else "",
        "input_accepts": manifest.input.get("accepts", [])
        if isinstance(getattr(manifest, "input", None), dict)
        else [],
        "output_emits": (
            manifest.output.get("produces") or manifest.output.get("emits", [])
            if isinstance(getattr(manifest, "output", None), dict)
            else []
        ),
        "recommended_flags": recommended_flags,
        "target_guidance": get_tool_target_guidance(tool_name),
    }

    if tier == "coroutine":
        exec_line = f"Execution:   Native Async Coroutine ({'Ready' if is_installed else 'Dependencies missing'})"
    else:
        exec_line = f"Binary:      {info['binary']} ({'Installed: ' + str(bin_path) if bin_path else 'NOT FOUND'})"

    human_lines = [
        f"Tool:        {info['name']}",
        f"Tier:        {info['tier']}",
        exec_line,
        f"Category:    {info['category']}",
        f"Description: {info['description']}",
        f"Input:       {', '.join(info['input_accepts']) or 'None'}",
        f"Output:      {', '.join(info['output_emits']) or 'None'}",
    ]
    emit_success_response(
        info,
        human_text="\n".join(human_lines),
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS


def handle_tool_preview(args: Any) -> int:
    """Read config without constructing a context, store, registry or execution session."""
    from ether.config import EtherSettings
    from ether.registry.discovery import preview_operation

    as_json = bool(getattr(args, "json", False))
    is_quiet = bool(getattr(args, "quiet", False))
    try:
        settings = EtherSettings.load(
            data_dir=getattr(args, "data_dir", None),
            config_path=getattr(args, "config", None),
            cli_overrides={"gateway": {"policy": getattr(args, "policy", None)}},
        )
        if getattr(args, "tools", None) is not None or settings.paths.tools_dir is not None:
            raise ValueError("Custom registries are unavailable in static preview")
        result = preview_operation(
            args.name,
            policy=settings.gateway.policy,
            input_schema=getattr(args, "input_schema", None),
        )
    except (OSError, ValueError, TypeError):
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="Invalid static preview request.",
            next_step=(
                "Check the bundled operation name, input schema and configuration. "
                "Custom registries are unsupported."
            ),
            exit_code=2,
            is_json=as_json,
            is_quiet=is_quiet,
            emit_stderr=not as_json,
        )
        return 2

    human_lines = [
        f"{result['name']} — {result['summary']}",
        f"Configured policy {result['policy']}",
        f"Input schema {result['input_schema'] or 'missing'}",
        f"Accepts {', '.join(result['accepts']) or 'unspecified'}",
        f"Produces {', '.join(result['produces']) or 'unspecified'}",
        f"Missing requirements {', '.join(result['missing']) or 'none'}",
        f"Execution tier {result['constraints']['tier']}",
        f"Default timeout (seconds) {result['constraints']['default_timeout_seconds']}",
        f"Unverified checks {', '.join(result['checks'])}",
    ]
    emit_success_response(
        result,
        human_text="\n".join(human_lines),
        is_json=as_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS
