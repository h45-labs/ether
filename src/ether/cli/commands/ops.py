"""Handlers for high-velocity operational CLI commands: status, ps, kill, report."""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from html import escape
from typing import Any, Dict, List

from ether import paths
from ether.cli.commands.graph import _mask_credential_node
from ether.cli.context import EXIT_SUCCESS, EXIT_USAGE_ERROR, CliContext
from ether.cli.output import (
    context_modes,
    emit_error_response,
    emit_info,
    emit_success_response,
    emit_table,
)
from ether.common.secure_memory import sanitize_text_secrets
from ether.graph.crypto import CryptoEngine
from ether.graph.query import (
    MAX_QUERY_LIMIT,
    count_nodes_by_schema_type,
    count_session_edges,
    query_nodes_paginated,
    query_session_edges,
)
from ether.graph.telemetry import GraphTelemetryCompiler


async def handle_status(args: Any, context: CliContext) -> int:
    """Display one-glance operational status for the active or specified session."""
    async with context.open_session(args) as (store, session_id):
        sess = await store.get_session(session_id) or {}
        async with store.read_snapshot() as db:
            by_type = await count_nodes_by_schema_type(db, session_id=session_id)
            total_edges = await count_session_edges(db, session_id=session_id)
            vuln_types = [stype for stype in by_type if stype.startswith("vuln")]
            vuln_nodes = (
                await query_nodes_paginated(
                    db,
                    session_id=session_id,
                    where={"schema_type": vuln_types},
                    projection=("data",),
                    decode_data=store.decode_node_data,
                )
                if vuln_types
                else []
            )
        events = await store.timeline.query_timeline(session_id, limit=20)

    total_nodes = sum(by_type.values())
    sev_counts: Counter[str] = Counter()
    for n in vuln_nodes:
        data = n.get("data") or {}
        sev = str(data.get("severity", "unknown")).lower()
        sev_counts[sev] += 1

    active_jobs = [e for e in events if str(e.get("status", "")).lower() in ("running", "pending")]
    summary = {
        "session_id": session_id,
        "session_name": sess.get("name", ""),
        "status": "closed" if sess.get("closed") else "active",
        "policy": context.policy.value,
        "total_nodes": total_nodes,
        "total_edges": total_edges,
        "nodes_by_type": dict(sorted(by_type.items())),
        "vulnerabilities_by_severity": dict(sorted(sev_counts.items())),
        "active_jobs": len(active_jobs),
        "recent_actions": len(events),
    }

    is_json, is_quiet = context_modes(context)
    lines = [
        f"Session: {summary['session_id']} ({summary['session_name']}) "
        f"[{summary['status'].upper()} | policy={summary['policy']}]",
        f"Graph:   {summary['total_nodes']} nodes, {summary['total_edges']} edges | "
        f"Active jobs: {summary['active_jobs']} | Recent actions: {summary['recent_actions']}",
    ]
    if by_type:
        lines.append("\nNodes by type:")
        for stype, cnt in sorted(by_type.items()):
            lines.append(f"  - {stype}: {cnt}")
    if sev_counts:
        lines.append("\nVulnerabilities by severity:")
        for sev, cnt in sorted(sev_counts.items()):
            lines.append(f"  - {sev}: {cnt}")

    emit_success_response(
        summary,
        human_text="\n".join(lines),
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS


async def handle_ps(args: Any, context: CliContext) -> int:
    """List running and recent actions in the active or specified session."""
    is_json, is_quiet = context_modes(context)
    limit = int(getattr(args, "limit", 25))

    async with context.open_session(args) as (store, session_id):
        actions = await store.timeline.query_recent_actions(session_id, limit)

    if is_json:
        emit_success_response(
            {"session_id": session_id, "total": len(actions), "actions": actions},
            status="ok" if actions else "empty",
            is_json=True,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    if not actions:
        emit_info(
            f"No recorded actions for session '{session_id}'.",
            is_json=False,
            is_quiet=is_quiet,
        )
        return EXIT_SUCCESS

    emit_table(
        ["ACTION ID", "TOOL", "STATUS", "TIMESTAMP"],
        [
            [action["action_id"], action["tool_name"], action["status"], action["timestamp"]]
            for action in actions
        ],
        is_json=False,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS


async def handle_kill(args: Any, context: CliContext) -> int:
    """Mark a running or orphaned action as aborted/closed."""
    is_json, is_quiet = context_modes(context)
    action_id = getattr(args, "action_id", None)
    if not action_id:
        emit_error_response(
            code="INVALID_ARGUMENT",
            error="UsageError",
            phase="input",
            message="action_id is required. Usage: ether kill <action_id>",
            next_step="Provide an action_id to mark closed/aborted.",
            exit_code=EXIT_USAGE_ERROR,
            is_json=is_json,
            is_quiet=is_quiet,
        )
        return EXIT_USAGE_ERROR

    async with context.open_session(args) as (store, session_id):
        await store.timeline.mark_event_closed(action_id, session_id=session_id)
        compiler = GraphTelemetryCompiler(store, session_id)
        diff = await compiler.compute_graph_diff(action_id=action_id)

    emit_success_response(
        {
            "action_id": action_id,
            "session_id": session_id,
            "aborted": True,
            "diff": diff,
            "findings_count": diff.get("total_delta_count", 0),
        },
        human_text=f"[+] Marked action '{action_id}' closed/aborted in session '{session_id}'.",
        is_json=is_json,
        is_quiet=is_quiet,
    )
    return EXIT_SUCCESS


def _markdown_text(value: Any) -> str:
    return re.sub(r"([\\`*_\[\]])", r"\\\1", escape(" ".join(str(value).splitlines())))


async def handle_report(args: Any, context: CliContext) -> int:
    """Compile a Markdown or JSON engagement report from the session graph."""
    fmt = str(getattr(args, "format", "md")).lower()
    out_path = getattr(args, "output", None)
    unmask = bool(getattr(args, "unmask", False))

    async with context.open_session(args) as (store, session_id):
        sess = await store.get_session(session_id) or {}
        async with store.read_snapshot() as db:
            nodes = await query_nodes_paginated(
                db,
                session_id=session_id,
                projection=("id", "schema_type", "status", "pik", "data", "pik_json", "data_json"),
                decode_data=store.decode_node_data,
            )
            edges: List[Dict[str, Any]] = []
            offset = 0
            while True:
                edge_page = await query_session_edges(
                    db, session_id=session_id, limit=MAX_QUERY_LIMIT, offset=offset
                )
                edges.extend(edge_page)
                if len(edge_page) < MAX_QUERY_LIMIT:
                    break
                offset += len(edge_page)

    masked_nodes = [_mask_credential_node(n, unmask=unmask) for n in nodes]
    session_name = sess.get("name", "")
    if not unmask:
        session_name = sanitize_text_secrets(session_name)
        for node in masked_nodes:
            for attribute in ("pik", "data"):
                serialized = f"{attribute}_json"
                value = node.get(attribute)
                if isinstance(value, dict):
                    node[attribute] = CryptoEngine.redact_finding_data(
                        value, replacement="********"
                    )
                if serialized in node:
                    node[serialized] = json.dumps(node.get(attribute, {}))
    payload: Dict[str, Any] = {
        "session_id": session_id,
        "session_name": session_name,
        "status": "closed" if sess.get("closed") else "active",
        "total_nodes": len(masked_nodes),
        "total_edges": len(edges),
        "nodes": masked_nodes,
        "edges": edges,
    }

    if context.is_json or fmt == "json":
        rendered = json.dumps(payload, indent=2, default=str)
    else:
        by_type: Dict[str, List[Dict[str, Any]]] = {}
        for n in masked_nodes:
            by_type.setdefault(n.get("schema_type", "unknown"), []).append(n)
        lines: List[str] = [
            f"# Ether Engagement Report — {session_name or session_id}",
            "",
            f"- **Session ID:** `{session_id}`",
            f"- **Status:** `{payload['status']}`",
            f"- **Total Nodes:** {len(masked_nodes)}",
            f"- **Total Edges:** {len(edges)}",
            "",
        ]
        for stype in sorted(by_type):
            items = by_type[stype]
            lines.append(f"## {stype} ({len(items)})")
            for item in items:
                pik = item.get("pik", {})
                pik_str = (
                    ", ".join(f"{k}={v}" for k, v in pik.items())
                    if isinstance(pik, dict)
                    else str(pik)
                )
                lines.append(f"- `{item.get('id', '')[:12]}` — {pik_str}")
                data = item.get("data", {})
                for field, label in (
                    ("title", "Title"),
                    ("severity", "Severity"),
                    ("banner", "Banner"),
                    ("status_code", "Status code"),
                ):
                    value = data.get(field)
                    if value is not None and value != "":
                        lines.append(f"  - **{label}:** {_markdown_text(value)}")
            lines.append("")
        if edges:
            lines.append("## Edges")
            for edge in edges:
                source_id = edge["source_id"][:12]
                target_id = edge["target_id"][:12]
                relation = _markdown_text(edge["relation_type"])
                lines.append(f"- `{source_id}` → `{target_id}` ({relation})")
            lines.append("")
        rendered = "\n".join(lines)

    is_json, is_quiet = context_modes(context)
    if out_path:
        abs_out = os.path.abspath(os.path.expanduser(out_path))
        paths.atomic_create_file(abs_out, rendered + "\n")
        emit_success_response(
            {"session_id": session_id, "output": abs_out, "format": fmt},
            human_text=f"[+] Report written to {abs_out}",
            is_json=is_json,
            is_quiet=is_quiet,
        )
    elif is_json or fmt == "json":
        emit_success_response(
            payload,
            human_text=rendered,
            is_json=True,
            is_quiet=is_quiet,
        )
    else:
        emit_info(rendered, is_json=False, is_quiet=is_quiet)

    return EXIT_SUCCESS
