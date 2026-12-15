"""Deterministic session state reconstruction and canonical verification from event_log."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

import aiosqlite

from ether.schemas.base import BaseFinding

if TYPE_CHECKING:
    from ether.graph.store import GraphStore


class ReplayIncompleteError(ValueError):
    """Raised when event_log cannot deterministically reconstruct complete session state."""


@dataclass(frozen=True)
class CanonicalSessionState:
    """Canonical logical representation of a session's graph and metadata."""

    session_id: str
    state: Dict[str, Any]
    canonical_bytes: bytes
    sha256: str


@dataclass(frozen=True)
class ReplayVerificationResult:
    """Result of replaying a session into independent storage and comparing canonical bytes."""

    session_id: str
    matches: bool
    source_sha256: str
    replayed_sha256: str
    events_replayed: int
    mismatched_sections: Tuple[str, ...] = ()


def _parse_json_dict(raw: Any, *, field_name: str, event_id: Any) -> Dict[str, Any]:
    if raw is None or raw == "":
        return {}
    if not isinstance(raw, str):
        raise ReplayIncompleteError(
            f"Event id={event_id} has non-string {field_name}: {type(raw).__name__}"
        )
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReplayIncompleteError(
            f"Event id={event_id} has malformed JSON in {field_name}: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ReplayIncompleteError(
            f"Event id={event_id} expected JSON object in {field_name}, got {type(parsed).__name__}"
        )
    return parsed


def _parse_iso_datetime(raw: Any, *, field_name: str, event_id: Any) -> datetime:
    if not isinstance(raw, str) or not raw:
        raise ReplayIncompleteError(f"Event id={event_id} missing ISO timestamp '{field_name}'.")
    try:
        return datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ReplayIncompleteError(
            f"Event id={event_id} has invalid ISO timestamp '{field_name}': {exc}"
        ) from exc


class SessionReplayer:
    """Reconstructs canonical session state from event_log into independent GraphStore storage."""

    @staticmethod
    async def canonicalize_session(store: GraphStore, session_id: str) -> CanonicalSessionState:
        """Compute canonical logical bytes and SHA-256 digest for a session, independent of layout."""
        async with store.get_read_conn() as db:
            db.row_factory = aiosqlite.Row

            cursor = await db.execute(
                "SELECT id, workspace_id, name, status FROM sessions WHERE id = ?",
                (session_id,),
            )
            sess_row = await cursor.fetchone()
            if not sess_row:
                raise ReplayIncompleteError(f"Session '{session_id}' does not exist in store.")

            session_meta = {
                "id": sess_row["id"],
                "workspace_id": sess_row["workspace_id"],
                "name": sess_row["name"],
                "status": sess_row["status"],
            }

            cursor = await db.execute(
                """SELECT id, schema_type, pik_json, data_json, status,
                          action_id, created_action_id, observation_count,
                          ttl_seconds, anchor_hash
                   FROM nodes
                   WHERE session_id = ?
                   ORDER BY id ASC""",
                (session_id,),
            )
            node_rows = await cursor.fetchall()
            nodes: List[Dict[str, Any]] = []
            for row in node_rows:
                hydrated = store._hydrate_row(row)
                nodes.append(
                    {
                        "id": hydrated["id"],
                        "schema_type": hydrated["schema_type"],
                        "pik": hydrated.get("pik", {}),
                        "data": hydrated.get("data", {}),
                        "status": hydrated["status"],
                        "action_id": hydrated["action_id"],
                        "created_action_id": hydrated["created_action_id"],
                        "observation_count": int(hydrated["observation_count"] or 1),
                        "ttl_seconds": int(hydrated["ttl_seconds"] or 3600),
                        "anchor_hash": hydrated["anchor_hash"],
                    }
                )

            cursor = await db.execute(
                """SELECT source_id, target_id, relation_type, action_id
                   FROM edges
                   WHERE session_id = ?
                   ORDER BY source_id ASC, target_id ASC, relation_type ASC""",
                (session_id,),
            )
            edge_rows = await cursor.fetchall()
            edges = [
                {
                    "source_id": r["source_id"],
                    "target_id": r["target_id"],
                    "relation_type": r["relation_type"],
                    "action_id": r["action_id"],
                }
                for r in edge_rows
            ]

            cursor = await db.execute(
                """SELECT node_id, confidence, is_honeypot, is_tarpit, indicators
                   FROM node_beliefs
                   WHERE session_id = ?
                   ORDER BY node_id ASC""",
                (session_id,),
            )
            belief_rows = await cursor.fetchall()
            beliefs = [
                {
                    "node_id": r["node_id"],
                    "confidence": float(r["confidence"]),
                    "is_honeypot": bool(r["is_honeypot"]),
                    "is_tarpit": bool(r["is_tarpit"]),
                    "indicators": json.loads(r["indicators"]) if r["indicators"] else [],
                }
                for r in belief_rows
            ]

            cursor = await db.execute(
                """SELECT scope_type, scope_id, content
                   FROM notes
                   WHERE scope_type IN ('session', 'learning') AND scope_id = ?
                   ORDER BY scope_type ASC, scope_id ASC""",
                (session_id,),
            )
            note_rows = await cursor.fetchall()
            notes = [
                {
                    "scope_type": r["scope_type"],
                    "scope_id": r["scope_id"],
                    "content": r["content"] or "",
                }
                for r in note_rows
            ]

        state: Dict[str, Any] = {
            "session": session_meta,
            "nodes": nodes,
            "edges": edges,
            "beliefs": beliefs,
            "notes": notes,
        }
        canonical_bytes = json.dumps(
            state, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        digest = hashlib.sha256(canonical_bytes).hexdigest()
        return CanonicalSessionState(
            session_id=session_id,
            state=state,
            canonical_bytes=canonical_bytes,
            sha256=digest,
        )

    @staticmethod
    async def _ensure_workspace(
        target_store: GraphStore, workspace_id: str, name: Optional[str] = None
    ) -> None:
        ws_name = name or f"Replayed Workspace {workspace_id[:8]}"

        async def _op(db: aiosqlite.Connection) -> None:
            await db.execute(
                "INSERT OR IGNORE INTO workspaces (id, name) VALUES (?, ?)",
                (workspace_id, ws_name),
            )

        await target_store.run_write_operation(_op, enforce_open=False)

    @classmethod
    async def replay_session(
        cls,
        source_store: GraphStore,
        target_store: GraphStore,
        session_id: str,
    ) -> int:
        """Replay a single session's event_log into an independent target GraphStore."""
        if await target_store.get_session(session_id) is not None:
            raise ValueError(f"Target store already contains session '{session_id}'.")

        async with source_store.get_read_conn() as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                "SELECT * FROM event_log WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            )
            events = [dict(r) for r in await cursor.fetchall()]

        if not events:
            raise ReplayIncompleteError(f"No events found in event_log for session '{session_id}'.")

        first_schema = events[0].get("schema_type")
        if first_schema != "system.session.created":
            raise ReplayIncompleteError(
                f"Session '{session_id}' event_log is incomplete: expected initial "
                f"'system.session.created' event, got '{first_schema}'."
            )

        pending_findings: List[BaseFinding] = []
        pending_batch_id: Optional[str] = None
        pending_action_id: Optional[str] = None

        async def _flush_findings() -> None:
            nonlocal pending_findings, pending_batch_id, pending_action_id
            if pending_findings:
                await target_store.upsert_findings_batch(
                    session_id,
                    pending_findings,
                    action_id=pending_action_id,
                )
                pending_findings = []
                pending_batch_id = None
                pending_action_id = None

        replayed_count = 0
        for row in events:
            event_id = row.get("id")
            schema_type = row.get("schema_type")
            if not isinstance(schema_type, str) or not schema_type:
                raise ReplayIncompleteError(f"Event id={event_id} missing schema_type.")

            action_payload = _parse_json_dict(
                row.get("action_payload"), field_name="action_payload", event_id=event_id
            )
            _parse_json_dict(
                row.get("result_payload"), field_name="result_payload", event_id=event_id
            )

            # Audit-only entries that do not mutate graph tables
            if schema_type in (
                "system.event",
                "identity.migration",
                "system.close",
                "system.reopen",
                "system.evidence.expiry_denied",
                "system.evidence.expired",
            ):
                replayed_count += 1
                continue

            if not schema_type.startswith("system."):
                finding_raw = row.get("finding_json")
                if (
                    not isinstance(finding_raw, str)
                    or not finding_raw.strip()
                    or finding_raw.strip() == "{}"
                ):
                    raise ReplayIncompleteError(
                        f"Finding event id={event_id} ({schema_type}) has empty finding_json."
                    )
                try:
                    finding = BaseFinding.model_validate_json(finding_raw)
                except Exception as exc:
                    raise ReplayIncompleteError(
                        f"Finding event id={event_id} ({schema_type}) has invalid finding_json: {exc}"
                    ) from exc

                batch_id = action_payload.get("batch_id")
                action_id = action_payload.get("action_id")
                if (
                    pending_findings
                    and batch_id is not None
                    and batch_id == pending_batch_id
                    and action_id == pending_action_id
                ):
                    pending_findings.append(finding)
                else:
                    await _flush_findings()
                    pending_findings = [finding]
                    pending_batch_id = batch_id
                    pending_action_id = action_id
                replayed_count += 1
                continue

            await _flush_findings()

            if schema_type == "system.session.created":
                workspace_id = action_payload.get("workspace_id")
                name = action_payload.get("name")
                status = action_payload.get("status", "ACTIVE")
                if not isinstance(workspace_id, str) or not workspace_id:
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.session.created) missing workspace_id."
                    )
                if not isinstance(name, str) or not name:
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.session.created) missing name."
                    )
                await cls._ensure_workspace(target_store, workspace_id)
                await target_store.create_session(workspace_id, name, session_id=session_id)
                if status == "SYSTEM":

                    async def _set_system_status(db: aiosqlite.Connection) -> None:
                        await db.execute(
                            "UPDATE sessions SET status = 'SYSTEM' WHERE id = ?",
                            (session_id,),
                        )

                    await target_store.run_write_operation(_set_system_status, enforce_open=False)

            elif schema_type == "system.session.renamed":
                new_name = action_payload.get("name")
                if not isinstance(new_name, str) or not new_name:
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.session.renamed) missing name."
                    )
                await target_store.rename_session(session_id, new_name)

            elif schema_type == "system.session.moved":
                workspace_id = action_payload.get("workspace_id")
                if not isinstance(workspace_id, str) or not workspace_id:
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.session.moved) missing workspace_id."
                    )
                await cls._ensure_workspace(target_store, workspace_id)
                await target_store.move_session(session_id, workspace_id)

            elif schema_type == "system.session.closed":
                await target_store.close_session(session_id)

            elif schema_type == "system.session.reopened":
                await target_store.reopen_session(session_id)

            elif schema_type == "system.node.data_updated":
                node_id = action_payload.get("node_id")
                updates = action_payload.get("updates")
                if not isinstance(node_id, str) or not node_id or not isinstance(updates, dict):
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.node.data_updated) missing node_id or updates."
                    )
                await target_store.update_node_data(session_id, node_id, updates)

            elif schema_type == "system.edges.added":
                edges_raw = action_payload.get("edges")
                action_id = action_payload.get("action_id")
                if not isinstance(edges_raw, list):
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.edges.added) missing edges list."
                    )
                edges_tuples: List[Tuple[str, str, str]] = []
                for edge in edges_raw:
                    if not isinstance(edge, (list, tuple)) or len(edge) != 3:
                        raise ReplayIncompleteError(
                            f"Event id={event_id} (system.edges.added) has malformed edge: {edge!r}"
                        )
                    edges_tuples.append((str(edge[0]), str(edge[1]), str(edge[2])))
                await target_store.add_edges(session_id, edges_tuples, action_id=action_id)

            elif schema_type == "system.notes.saved":
                scope_type = action_payload.get("scope_type")
                scope_id = action_payload.get("scope_id")
                content = action_payload.get("content")
                if (
                    scope_type not in ("session", "learning")
                    or scope_id != session_id
                    or not isinstance(content, str)
                ):
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.notes.saved) missing scope_type, scope_id, or content."
                    )
                await target_store.save_notes(scope_type, scope_id, content)

            elif schema_type == "system.beliefs.upserted":
                beliefs = action_payload.get("beliefs")
                if not isinstance(beliefs, list):
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.beliefs.upserted) missing beliefs list."
                    )
                await target_store.upsert_node_beliefs_batch(session_id, beliefs)

            elif schema_type == "system.decay.reconciled":
                now_dt = _parse_iso_datetime(
                    action_payload.get("now"), field_name="now", event_id=event_id
                )
                await target_store.reconcile_state_decay(session_id, now=now_dt)

            elif schema_type == "system.nodes.pruned":
                max_age = action_payload.get("max_age_seconds")
                if not isinstance(max_age, int):
                    raise ReplayIncompleteError(
                        f"Event id={event_id} (system.nodes.pruned) missing integer max_age_seconds."
                    )
                now_dt = _parse_iso_datetime(
                    action_payload.get("now"), field_name="now", event_id=event_id
                )
                await target_store.prune_stale_nodes(
                    session_id, max_age_seconds=max_age, now=now_dt
                )

            else:
                raise ReplayIncompleteError(
                    f"Unsupported event schema_type '{schema_type}' at event id={event_id}."
                )

            replayed_count += 1

        await _flush_findings()
        return replayed_count

    @classmethod
    async def replay_and_verify(
        cls,
        source_store: GraphStore,
        target_store: GraphStore,
        session_id: str,
    ) -> ReplayVerificationResult:
        """Replay a session into target_store and verify byte-identical canonical logical state."""
        events_replayed = await cls.replay_session(source_store, target_store, session_id)
        source_canonical = await cls.canonicalize_session(source_store, session_id)
        replayed_canonical = await cls.canonicalize_session(target_store, session_id)

        mismatched = tuple(
            section
            for section in ("session", "nodes", "edges", "beliefs", "notes")
            if source_canonical.state.get(section) != replayed_canonical.state.get(section)
        )
        matches = (
            source_canonical.canonical_bytes == replayed_canonical.canonical_bytes
            and not mismatched
        )
        return ReplayVerificationResult(
            session_id=session_id,
            matches=matches,
            source_sha256=source_canonical.sha256,
            replayed_sha256=replayed_canonical.sha256,
            events_replayed=events_replayed,
            mismatched_sections=mismatched,
        )
