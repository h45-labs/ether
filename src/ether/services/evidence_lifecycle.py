"""Offline evidence summaries and explicit expiry for trusted host processes.

The host supplies session grants and private storage roots. Payload expiry
preserves manifests and records a separate receipt alongside the audit log.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple

from pydantic import BaseModel, Field

from ether.common.evidence import (
    DEFAULT_MAX_CAPTURE_BYTES,
    GOVERNANCE_POLICIES,
    discover_session_manifests,
    evaluate_manifest_retention,
    get_retention_policy,
    load_evidence_manifest,
    read_channel_text,
    redact_mapping_secrets,
    resolve_session_evidence_dir,
    validate_session_id,
    verify_evidence,
)
from ether.common.secure_memory import sanitize_text_secrets
from ether.graph.provenance import ProvenanceStore
from ether.graph.store import GraphStore


def _utc_now_iso(now: Optional[datetime] = None) -> str:
    if now is None:
        return datetime.now(timezone.utc).isoformat()
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc).isoformat()
    return now.astimezone(timezone.utc).isoformat()


def _canonical_json(data: Dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _create_private_file(path: Path, text: str) -> None:
    """Publish a complete 0600 file only if the destination is still vacant."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8") as tmp:
        tmp.write(text)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)


def _safe_action_stem(action_id: str) -> str:
    return "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in action_id)


def _check_no_symlink_components(path: Path, stop_at: Optional[Path] = None) -> None:
    """Reject symlinks on the target path and its child components."""
    candidate = path
    while True:
        if candidate.is_symlink():
            raise ValueError(f"Refusing symlinked path component: {candidate}")
        if stop_at is not None and candidate == stop_at:
            break
        parent = candidate.parent
        if parent == candidate:
            break
        # Stop once we reach an existing system root directory like /tmp or /var
        if candidate.name in ("tmp", "var", "home", "Users") and parent == Path("/"):
            break
        candidate = parent


def _validate_allowed_root(path: Path, allowed_roots: Optional[List[str]]) -> Path:
    _check_no_symlink_components(path)
    resolved = path.resolve(strict=False)
    if allowed_roots is not None:
        if not allowed_roots:
            raise PermissionError("No allowed_roots configured for path access.")
        allowed = [Path(r).resolve(strict=False) for r in allowed_roots]
        if not any(resolved == root or root in resolved.parents for root in allowed):
            raise PermissionError(f"Path '{path}' is outside allowed_roots.")
    return resolved


class EvidenceLifecycleAuthContext(BaseModel):
    """Fail-closed authorization context for evidence summary export and retention."""

    can_export_summary: bool = False
    can_preview_retention: bool = False
    can_expire_evidence: bool = False
    actor: str = "operator"
    reason: Optional[str] = None
    allowed_sessions: frozenset[str] = frozenset()
    allowed_roots: List[str] = Field(default_factory=list)

    def require_session(self, session_id: str) -> str:
        validate_session_id(session_id)
        if session_id not in self.allowed_sessions:
            raise PermissionError(f"Access denied for session '{session_id}'.")
        return session_id

    def require_export(self) -> None:
        if not self.can_export_summary:
            raise PermissionError("Evidence summary export requires can_export_summary=True.")

    def require_preview(self) -> None:
        if not self.can_preview_retention:
            raise PermissionError("Retention preview requires can_preview_retention=True.")

    def require_expire(self) -> str:
        if not self.can_expire_evidence:
            raise PermissionError("Evidence expiry requires can_expire_evidence=True.")
        if not self.reason or not self.reason.strip():
            raise PermissionError("Evidence expiry requires a non-empty authorization reason.")
        return self.reason.strip()

    def validate_path(self, path: Path) -> Path:
        return _validate_allowed_root(path, self.allowed_roots)


class EvidenceArtifactSummary(BaseModel):
    """Redacted summary and verification outcome for a single evidence artifact."""

    action_id: str
    session_id: str
    tool: str
    target: str
    started_at: str
    completed_at: str
    encoding: str
    retention_class: str
    retain_until: Optional[str]
    redaction_state: str
    channels: List[str]
    artifact_file: str
    artifact_sha256: str
    artifact_byte_size: int
    completeness: Dict[str, Any]
    verification: Dict[str, Any]
    retention: Dict[str, Any]
    status: Literal[
        "verified",
        "tampered",
        "missing",
        "expired",
        "cross_session_rejected",
        "symlink_rejected",
        "partial",
    ]
    unavailable_reason: Optional[str] = None
    channel_excerpts: Dict[str, str] = Field(default_factory=dict)


class ScopedProvenanceSummary(BaseModel):
    """Session-scoped, redacted provenance, import, and reinterpretation revision summary."""

    observation_count: int
    import_manifests: List[Dict[str, Any]] = Field(default_factory=list)
    revisions: List[Dict[str, Any]] = Field(default_factory=list)
    observations: List[Dict[str, Any]] = Field(default_factory=list)


class SessionEvidenceSummaryExport(BaseModel):
    """Offline redacted session evidence summary (#165, #173)."""

    export_version: str = "ether.evidence_summary.v1"
    exported_at: str
    exported_by: str
    session_id: str
    session_status: str
    session_closed: bool
    session_seal: Dict[str, Any]
    integrity_status: Literal["verified", "partial", "failed", "no_evidence"]
    evidence_items: List[EvidenceArtifactSummary] = Field(default_factory=list)
    unavailable_inputs: List[Dict[str, str]] = Field(default_factory=list)
    graph_summary: Dict[str, Any] = Field(default_factory=dict)
    provenance: ScopedProvenanceSummary
    audit_events: List[Dict[str, Any]] = Field(default_factory=list)
    retention_governance: Dict[str, Any] = Field(default_factory=dict)
    export_sha256: str


class RetentionPreviewItem(BaseModel):
    """Read-only retention evaluation for a single session evidence artifact."""

    action_id: str
    manifest_file: str
    artifact_file: str
    retention_class: str
    retain_until: Optional[str]
    expired_by_clock: bool
    eligible_for_expiry: bool
    denial_reasons: List[str] = Field(default_factory=list)
    verification_valid: bool
    artifact_absent: bool


class RetentionPreviewResult(BaseModel):
    """Read-only retention preview for a session (#173)."""

    session_id: str
    session_closed: bool
    evaluated_at: str
    items: List[RetentionPreviewItem] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    governance_policies: Dict[str, Any] = Field(default_factory=dict)


class EvidenceExpiryItem(BaseModel):
    """Outcome of processing a single evidence artifact during authorized expiry."""

    action_id: str
    artifact_file: str
    retention_class: str
    outcome: Literal["expired", "denied", "skipped", "already_absent", "dry_run"]
    reason: str
    tombstone_file: Optional[str] = None


class EvidenceExpiryResult(BaseModel):
    """Result of an explicitly authorized evidence expiry run for a closed session."""

    session_id: str
    actor: str
    reason: str
    executed_at: str
    dry_run: bool
    expired_count: int
    denied_count: int
    skipped_count: int
    items: List[EvidenceExpiryItem] = Field(default_factory=list)
    audit_logged: bool


def _resolve_validated_evidence_dir(
    session_id: str,
    *,
    auth: EvidenceLifecycleAuthContext,
    data_dir: Optional[str] = None,
    evidence_dir: Optional[Path] = None,
) -> Optional[Path]:
    if data_dir is not None:
        auth.validate_path(Path(data_dir))
    if evidence_dir is not None:
        auth.validate_path(Path(evidence_dir))
        return Path(evidence_dir)
    resolved = resolve_session_evidence_dir(session_id, data_dir=data_dir)
    auth.validate_path(resolved)
    return resolved


def _read_expiry_tombstone(evidence_dir: Path, action_id: str) -> Optional[Dict[str, Any]]:
    tombstone_path = evidence_dir / f"{_safe_action_stem(action_id)}.evidence.expired.json"
    if tombstone_path.is_symlink() or not tombstone_path.is_file():
        return None
    try:
        if tombstone_path.stat().st_size > 1024 * 1024:
            return None
        data = json.loads(tombstone_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _summarize_manifest_for_export(
    manifest_path: Path,
    session_id: str,
    *,
    include_redacted_excerpts: bool,
    max_excerpt_chars: int,
    now: Optional[datetime],
) -> Tuple[Optional[EvidenceArtifactSummary], Optional[Dict[str, str]]]:
    verification = verify_evidence(manifest_path, expected_session_id=session_id)
    try:
        manifest = load_evidence_manifest(manifest_path)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return None, {
            "source": manifest_path.name,
            "status": "corrupt_or_symlink",
            "reason": sanitize_text_secrets(str(exc)),
        }

    if manifest.session_id != session_id:
        return None, {
            "source": "manifest",
            "status": "cross_session_rejected",
            "reason": "session_mismatch",
        }
    retention_eval = evaluate_manifest_retention(manifest, now=now)
    tombstone = _read_expiry_tombstone(manifest_path.parent, manifest.action_id)

    status: Literal[
        "verified",
        "tampered",
        "missing",
        "expired",
        "cross_session_rejected",
        "symlink_rejected",
        "partial",
    ]
    unavailable_reason: Optional[str] = None

    if any("symlink" in err.lower() for err in verification.errors):
        status = "symlink_rejected"
        unavailable_reason = "; ".join(verification.errors)
    elif verification.absent:
        if (
            verification.manifest_valid
            and tombstone is not None
            and tombstone.get("session_id") == session_id
            and tombstone.get("action_id") == manifest.action_id
            and tombstone.get("artifact_sha256") == manifest.artifact_sha256
            and tombstone.get("manifest_sha256") == manifest.manifest_sha256
        ):
            status = "expired"
            unavailable_reason = "expired_by_policy"
        else:
            status = "missing"
            unavailable_reason = "; ".join(verification.errors) or "Missing evidence artifact."
    elif not verification.valid:
        status = "tampered"
        unavailable_reason = "; ".join(verification.errors) or "Integrity verification failed."
    elif not manifest.completeness.complete:
        status = "partial"
        unavailable_reason = (
            "Evidence capture was truncated, timed out, cancelled, or had stream errors."
        )
    else:
        status = "verified"

    excerpts: Dict[str, str] = {}
    if include_redacted_excerpts and verification.valid and manifest.session_id == session_id:
        artifact_path = manifest_path.parent / Path(manifest.artifact_file).name
        for channel in manifest.channels:
            try:
                text, _had_err = read_channel_text(
                    artifact_path,
                    channel=channel,
                    encoding="utf-8",
                    max_bytes=DEFAULT_MAX_CAPTURE_BYTES,
                )
                scrubbed = sanitize_text_secrets(text)
                if len(scrubbed) > max_excerpt_chars:
                    scrubbed = scrubbed[:max_excerpt_chars] + "...[TRUNCATED]"
                excerpts[channel] = scrubbed
            except (OSError, ValueError) as exc:
                excerpts[channel] = f"[UNAVAILABLE: {sanitize_text_secrets(str(exc))}]"

    # Withhold targets from summaries.
    safe_target = "[withheld]"

    summary = EvidenceArtifactSummary(
        action_id=manifest.action_id,
        session_id=manifest.session_id,
        tool=manifest.tool,
        target=safe_target,
        started_at=manifest.started_at,
        completed_at=manifest.completed_at,
        encoding=manifest.encoding,
        retention_class=manifest.retention_class,
        retain_until=manifest.retain_until,
        redaction_state="redacted"
        if manifest.redaction_state == "unredacted"
        else manifest.redaction_state,
        channels=list(manifest.channels),
        artifact_file=manifest.artifact_file,
        artifact_sha256=manifest.artifact_sha256,
        artifact_byte_size=manifest.artifact_byte_size,
        completeness=manifest.completeness.to_dict(),
        verification={
            "valid": verification.valid,
            "absent": verification.absent,
            "manifest_valid": verification.manifest_valid,
            "artifact_hash_valid": verification.artifact_hash_valid,
            "frames_valid": verification.frames_valid,
            "frame_count": verification.frame_count,
            "errors": list(verification.errors),
        },
        retention=retention_eval.to_dict(),
        status=status,
        unavailable_reason=unavailable_reason,
        channel_excerpts=excerpts,
    )

    unavailable_entry = (
        {
            "source": manifest.artifact_file,
            "status": status,
            "reason": unavailable_reason or status,
        }
        if unavailable_reason is not None
        else None
    )
    return summary, unavailable_entry


async def _collect_scoped_provenance(
    store: GraphStore,
    session_id: str,
    *,
    allowed_sessions: frozenset[str],
    extra_import_ids: Sequence[str] = (),
    extra_revision_ids: Sequence[str] = (),
) -> ScopedProvenanceSummary:
    prov_store = ProvenanceStore(store)
    observations = await prov_store.list_observations(session_id=session_id)

    import_ids: Set[str] = {
        obs.source_id
        for obs in observations
        if obs.source_kind in {"import", "artifact_import"} and obs.source_id
    }
    import_ids.update(i for i in extra_import_ids if i)

    revision_ids: Set[str] = {
        obs.revision_id for obs in observations if obs.revision_id is not None
    }
    revision_ids.update(r for r in extra_revision_ids if r)

    import_manifests: List[Dict[str, Any]] = []
    for imp_id in sorted(import_ids):
        imp = await prov_store.get_import_manifest(imp_id)
        if imp is None or imp.session_id != session_id:
            continue
        import_manifests.append(
            {
                "import_id": imp.import_id,
                "session_id": imp.session_id,
                "artifact_type": imp.artifact_type,
                "format_version": imp.format_version,
                "evidence_digest": imp.evidence_digest,
                "evidence_location": Path(imp.evidence_location).name,
                "interpreter_name": imp.interpreter_name,
                "interpreter_version": imp.interpreter_version,
                "schema_version": imp.schema_version,
                "config_digest": imp.config_digest,
                "actor": sanitize_text_secrets(imp.actor),
                "status": imp.status,
                "total_records": imp.total_records,
                "valid_records": imp.valid_records,
                "rejected_records": imp.rejected_records,
                "errors": [sanitize_text_secrets(e) for e in imp.errors],
                "imported_at": imp.imported_at,
            }
        )

    revisions: List[Dict[str, Any]] = []
    for rev_id in sorted(revision_ids):
        rev = await prov_store.get_reinterpretation_revision(rev_id)
        if rev is None or (
            rev.source_session_id != session_id and rev.target_session_id != session_id
        ):
            continue
        if rev.source_session_id not in allowed_sessions or (
            rev.target_session_id and rev.target_session_id not in allowed_sessions
        ):
            continue
        rev_obs = await prov_store.list_revision_observations(rev_id)
        revisions.append(
            {
                "revision_id": rev.revision_id,
                "source_import_id": rev.source_import_id,
                "source_session_id": rev.source_session_id,
                "target_session_id": rev.target_session_id,
                "source_evidence_digest": rev.source_evidence_digest,
                "source_hash_verified": rev.source_hash_verified,
                "interpreter_name": rev.interpreter_name,
                "interpreter_version": rev.interpreter_version,
                "schema_version": rev.schema_version,
                "config_digest": rev.config_digest,
                "status": rev.status,
                "output_digest": rev.output_digest,
                "valid_records": rev.valid_records,
                "rejected_records": rev.rejected_records,
                "observation_count": len(rev_obs),
                "errors": [sanitize_text_secrets(e) for e in rev.errors],
                "created_at": rev.created_at,
            }
        )

    obs_summaries: List[Dict[str, Any]] = []
    for obs in observations:
        obs_summaries.append(
            {
                "observation_id": obs.observation_id,
                "node_id": obs.node_id,
                "schema_type": obs.schema_type,
                "source_kind": obs.source_kind,
                "source_id": obs.source_id,
                "evidence_digest": obs.evidence_digest,
                "evidence_location": Path(obs.evidence_location).name,
                "interpreter_name": obs.interpreter_name,
                "interpreter_version": obs.interpreter_version,
                "claim_status": obs.claim_status,
                "verification_criteria": (
                    sanitize_text_secrets(obs.verification_criteria)
                    if obs.verification_criteria is not None
                    else None
                ),
                "observation_time": obs.observation_time,
                "interpretation_time": obs.interpretation_time,
                "revision_id": obs.revision_id,
                "observed_data": redact_mapping_secrets(obs.observed_data),
            }
        )

    return ScopedProvenanceSummary(
        observation_count=len(observations),
        import_manifests=import_manifests,
        revisions=revisions,
        observations=obs_summaries,
    )


async def export_session_evidence_summary(
    store: GraphStore,
    session_id: str,
    *,
    auth: EvidenceLifecycleAuthContext,
    data_dir: Optional[str] = None,
    evidence_dir: Optional[Path] = None,
    output_path: Optional[Path] = None,
    include_redacted_excerpts: bool = False,
    max_excerpt_chars: int = 1024,
    extra_import_ids: Sequence[str] = (),
    extra_revision_ids: Sequence[str] = (),
    now: Optional[datetime] = None,
    gateway: Optional[Any] = None,
    caller: Optional[Any] = None,
    session_grant: Optional[Any] = None,
    request_grant: Optional[Any] = None,
) -> SessionEvidenceSummaryExport:
    """Build (and optionally write) a redacted, session-scoped offline evidence summary."""
    auth.require_export()
    if not 0 <= max_excerpt_chars <= DEFAULT_MAX_CAPTURE_BYTES:
        raise ValueError("Invalid excerpt length")
    auth.require_session(session_id)

    resolved_evidence_dir = _resolve_validated_evidence_dir(
        session_id, auth=auth, data_dir=data_dir, evidence_dir=evidence_dir
    )
    if output_path is not None:
        out = Path(output_path)
        auth.validate_path(out)
        if out.is_symlink() or out.exists():
            raise FileExistsError(f"Refusing to overwrite or follow existing output path: {out}")

    if gateway is not None:
        from ether.schemas.power import Capability

        auth_paths = [resolved_evidence_dir]
        if output_path is not None:
            auth_paths.append(Path(output_path))
        await gateway.authorize_operation(
            caller=caller,
            operation=Capability.EXPORT,
            session_id=session_id,
            session_grant=session_grant,
            request_grant=request_grant,
            paths=auth_paths,
            requested_output_bytes=max_excerpt_chars if include_redacted_excerpts else None,
        )

    session = await store.get_session(session_id)
    if session is None:
        raise ValueError(f"Session '{session_id}' does not exist.")

    is_closed = await store.is_session_closed(session_id)
    seal_ok, seal_msg = await store.verify_session_seal(session_id)

    manifest_paths, discovery_errors = discover_session_manifests(
        session_id, data_dir=data_dir, evidence_dir=resolved_evidence_dir
    )

    evidence_items: List[EvidenceArtifactSummary] = []
    unavailable_inputs: List[Dict[str, str]] = [
        {
            "source": "evidence_dir",
            "status": "discovery_error",
            "reason": sanitize_text_secrets(err),
        }
        for err in discovery_errors
    ]

    for m_path in manifest_paths:
        item, unavail = _summarize_manifest_for_export(
            m_path,
            session_id,
            include_redacted_excerpts=include_redacted_excerpts,
            max_excerpt_chars=max_excerpt_chars,
            now=now,
        )
        if item is not None:
            evidence_items.append(item)
        if unavail is not None:
            unavailable_inputs.append(unavail)

    if not evidence_items and not unavailable_inputs:
        integrity_status: Literal["verified", "partial", "failed", "no_evidence"] = "no_evidence"
    elif (
        evidence_items
        and all(item.status == "verified" for item in evidence_items)
        and not unavailable_inputs
    ):
        integrity_status = "verified"
    elif any(item.status == "verified" for item in evidence_items):
        integrity_status = "partial"
    else:
        integrity_status = "failed"

    # Summary exports deliberately omit free-form node and event payloads.
    async with store.read_snapshot() as db:
        async with db.execute(
            "SELECT schema_type, COUNT(*) FROM nodes WHERE session_id = ? GROUP BY schema_type",
            (session_id,),
        ) as cursor:
            node_types = {row[0]: row[1] async for row in cursor}
        async with db.execute(
            "SELECT COUNT(*) FROM edges WHERE session_id = ?", (session_id,)
        ) as cursor:
            edge_count = (await cursor.fetchone())[0]
        async with db.execute(
            "SELECT id, timestamp, schema_type FROM event_log WHERE session_id = ? ORDER BY id",
            (session_id,),
        ) as cursor:
            redacted_events = [dict(row) async for row in cursor]

    provenance = await _collect_scoped_provenance(
        store,
        session_id,
        allowed_sessions=auth.allowed_sessions,
        extra_import_ids=extra_import_ids,
        extra_revision_ids=extra_revision_ids,
    )

    body: Dict[str, Any] = {
        "export_version": "ether.evidence_summary.v1",
        "exported_at": _utc_now_iso(now),
        "exported_by": sanitize_text_secrets(auth.actor),
        "session_id": session_id,
        "session_status": str(session.get("status", "UNKNOWN")),
        "session_closed": is_closed,
        "session_seal": {
            "verified": bool(seal_ok),
            "message": sanitize_text_secrets(seal_msg),
        },
        "integrity_status": integrity_status,
        "evidence_items": [item.model_dump() for item in evidence_items],
        "unavailable_inputs": unavailable_inputs,
        "graph_summary": {
            "node_count": sum(node_types.values()),
            "edge_count": edge_count,
            "node_types": node_types,
        },
        "provenance": provenance.model_dump(),
        "audit_events": redacted_events,
        "retention_governance": GOVERNANCE_POLICIES,
    }
    export_sha256 = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
    body["export_sha256"] = export_sha256

    export_obj = SessionEvidenceSummaryExport.model_validate(body)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _create_private_file(out, json.dumps(export_obj.model_dump(), indent=2) + "\n")

    return export_obj


async def preview_session_retention(
    store: GraphStore,
    session_id: str,
    *,
    auth: EvidenceLifecycleAuthContext,
    data_dir: Optional[str] = None,
    evidence_dir: Optional[Path] = None,
    now: Optional[datetime] = None,
    gateway: Optional[Any] = None,
    caller: Optional[Any] = None,
    session_grant: Optional[Any] = None,
    request_grant: Optional[Any] = None,
) -> RetentionPreviewResult:
    """Read-only preview of evidence retention eligibility for a session (#173)."""
    auth.require_preview()
    auth.require_session(session_id)

    resolved_evidence_dir = _resolve_validated_evidence_dir(
        session_id, auth=auth, data_dir=data_dir, evidence_dir=evidence_dir
    )
    if gateway is not None:
        from ether.schemas.power import Capability

        await gateway.authorize_operation(
            caller=caller,
            operation=Capability.READ,
            session_id=session_id,
            session_grant=session_grant,
            request_grant=request_grant,
            paths=[resolved_evidence_dir],
        )

    session = await store.get_session(session_id)
    if session is None:
        raise ValueError(f"Session '{session_id}' does not exist.")

    is_closed = await store.is_session_closed(session_id)
    manifest_paths, discovery_errors = discover_session_manifests(
        session_id, data_dir=data_dir, evidence_dir=resolved_evidence_dir
    )

    items: List[RetentionPreviewItem] = []
    errors: List[str] = [sanitize_text_secrets(e) for e in discovery_errors]

    for m_path in manifest_paths:
        verification = verify_evidence(m_path, expected_session_id=session_id)
        try:
            manifest = load_evidence_manifest(m_path)
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            errors.append(f"{m_path.name}: {sanitize_text_secrets(str(exc))}")
            continue

        retention_eval = evaluate_manifest_retention(manifest, now=now)
        policy = get_retention_policy(manifest.retention_class)
        denials: List[str] = []

        if manifest.session_id != session_id:
            errors.append("cross_session_mismatch")
            continue
        if not is_closed:
            denials.append("session_not_closed")
        if policy is None:
            denials.append("unknown_retention_policy")
        elif not policy.allow_expiry:
            denials.append(f"retention_class_{manifest.retention_class}_protected")
        if not retention_eval.expired:
            denials.append("retention_window_active")
        if verification.absent:
            denials.append("artifact_already_absent")
        elif not verification.valid:
            denials.append("integrity_verification_failed")

        items.append(
            RetentionPreviewItem(
                action_id=manifest.action_id,
                manifest_file=m_path.name,
                artifact_file=manifest.artifact_file,
                retention_class=manifest.retention_class,
                retain_until=manifest.retain_until,
                expired_by_clock=retention_eval.expired,
                eligible_for_expiry=len(denials) == 0,
                denial_reasons=denials,
                verification_valid=verification.valid,
                artifact_absent=verification.absent,
            )
        )

    return RetentionPreviewResult(
        session_id=session_id,
        session_closed=is_closed,
        evaluated_at=_utc_now_iso(now),
        items=items,
        errors=errors,
        governance_policies={str(k): v for k, v in GOVERNANCE_POLICIES.items()},
    )


async def expire_session_evidence(
    store: GraphStore,
    session_id: str,
    *,
    auth: EvidenceLifecycleAuthContext,
    data_dir: Optional[str] = None,
    evidence_dir: Optional[Path] = None,
    action_ids: Optional[Sequence[str]] = None,
    now: Optional[datetime] = None,
    dry_run: bool = False,
    gateway: Optional[Any] = None,
    caller: Optional[Any] = None,
    session_grant: Optional[Any] = None,
    request_grant: Optional[Any] = None,
) -> EvidenceExpiryResult:
    """Explicitly expire eligible raw evidence payloads for a CLOSED session with audit (#173).

    Preserves manifests, writes expiry tombstones without raw content, preserves findings,
    provenance, revisions, and audit logs, and fails closed on open sessions or tampering.
    """
    reason = auth.require_expire()
    auth.require_session(session_id)

    resolved_evidence_dir = _resolve_validated_evidence_dir(
        session_id, auth=auth, data_dir=data_dir, evidence_dir=evidence_dir
    )
    if gateway is not None:
        from ether.schemas.power import Capability

        await gateway.authorize_operation(
            caller=caller,
            operation=Capability.ADMIN,
            session_id=session_id,
            session_grant=session_grant,
            request_grant=request_grant,
            paths=[resolved_evidence_dir],
        )

    session = await store.get_session(session_id)
    if session is None:
        raise ValueError(f"Session '{session_id}' does not exist.")

    is_closed = await store.is_session_closed(session_id)
    if not is_closed:
        if not dry_run:
            await store.log_audit_event(
                session_id,
                "evidence.expiry_denied",
                json.dumps(
                    {
                        "actor": sanitize_text_secrets(auth.actor),
                        "reason": sanitize_text_secrets(reason),
                        "denial": "session_not_closed",
                    },
                    sort_keys=True,
                ),
                "DENIED",
            )
        raise PermissionError(f"Evidence expiry denied: session '{session_id}' is not CLOSED.")

    manifest_paths, discovery_errors = discover_session_manifests(
        session_id, data_dir=data_dir, evidence_dir=resolved_evidence_dir
    )
    if discovery_errors:
        raise ValueError(
            "Evidence expiry aborted due to unsafe evidence directory/manifests: "
            + "; ".join(discovery_errors)
        )

    target_actions = set(action_ids) if action_ids is not None else None
    executed_at = _utc_now_iso(now)
    items: List[EvidenceExpiryItem] = []
    expired_count = 0
    denied_count = 0
    skipped_count = 0

    for m_path in manifest_paths:
        manifest = load_evidence_manifest(m_path)
        if target_actions is not None and manifest.action_id not in target_actions:
            continue

        verification = verify_evidence(m_path, expected_session_id=session_id)
        retention_eval = evaluate_manifest_retention(manifest, now=now)
        policy = get_retention_policy(manifest.retention_class)

        if manifest.session_id != session_id:
            raise PermissionError("Evidence belongs to another session")

        if verification.absent:
            skipped_count += 1
            items.append(
                EvidenceExpiryItem(
                    action_id=manifest.action_id,
                    artifact_file=manifest.artifact_file,
                    retention_class=manifest.retention_class,
                    outcome="already_absent",
                    reason="artifact_already_missing",
                )
            )
            continue

        if not verification.valid:
            denied_count += 1
            items.append(
                EvidenceExpiryItem(
                    action_id=manifest.action_id,
                    artifact_file=manifest.artifact_file,
                    retention_class=manifest.retention_class,
                    outcome="denied",
                    reason="integrity_verification_failed",
                )
            )
            continue

        if policy is None or not policy.allow_expiry:
            denied_count += 1
            items.append(
                EvidenceExpiryItem(
                    action_id=manifest.action_id,
                    artifact_file=manifest.artifact_file,
                    retention_class=manifest.retention_class,
                    outcome="denied",
                    reason=f"retention_class_{manifest.retention_class}_protected",
                )
            )
            continue

        if not retention_eval.expired:
            skipped_count += 1
            items.append(
                EvidenceExpiryItem(
                    action_id=manifest.action_id,
                    artifact_file=manifest.artifact_file,
                    retention_class=manifest.retention_class,
                    outcome="skipped",
                    reason="retention_window_active",
                )
            )
            continue

        stem = _safe_action_stem(manifest.action_id)
        if (
            m_path.name != f"{stem}.evidence.manifest.json"
            or manifest.artifact_file != f"{stem}.evidence.jsonl"
        ):
            raise ValueError("Evidence filenames must match the action before expiry")
        artifact_path = m_path.parent / manifest.artifact_file
        if artifact_path.is_symlink() or not artifact_path.is_file():
            denied_count += 1
            items.append(
                EvidenceExpiryItem(
                    action_id=manifest.action_id,
                    artifact_file=manifest.artifact_file,
                    retention_class=manifest.retention_class,
                    outcome="denied",
                    reason="unsafe_or_missing_artifact",
                )
            )
            continue

        tombstone_name = f"{_safe_action_stem(manifest.action_id)}.evidence.expired.json"
        if dry_run:
            skipped_count += 1
            items.append(
                EvidenceExpiryItem(
                    action_id=manifest.action_id,
                    artifact_file=manifest.artifact_file,
                    retention_class=manifest.retention_class,
                    outcome="dry_run",
                    reason="eligible_for_expiry",
                    tombstone_file=tombstone_name,
                )
            )
            continue

        tombstone_path = m_path.parent / tombstone_name
        if tombstone_path.is_symlink():
            raise ValueError(f"Refusing symlinked tombstone path: {tombstone_path}")
        tombstone_payload = {
            "schema_version": "1.0",
            "action_id": manifest.action_id,
            "session_id": session_id,
            "retention_class": manifest.retention_class,
            "retain_until": manifest.retain_until,
            "expired_at": executed_at,
            "actor": sanitize_text_secrets(auth.actor),
            "reason": sanitize_text_secrets(reason),
            "artifact_file": manifest.artifact_file,
            "artifact_sha256": manifest.artifact_sha256,
            "manifest_sha256": manifest.manifest_sha256,
        }
        _create_private_file(tombstone_path, _canonical_json(tombstone_payload) + "\n")
        artifact_path.unlink()
        expired_count += 1
        items.append(
            EvidenceExpiryItem(
                action_id=manifest.action_id,
                artifact_file=manifest.artifact_file,
                retention_class=manifest.retention_class,
                outcome="expired",
                reason="expired_by_authorized_policy",
                tombstone_file=tombstone_name,
            )
        )

    audit_logged = False
    if not dry_run and (expired_count > 0 or denied_count > 0):
        audit_payload = {
            "actor": sanitize_text_secrets(auth.actor),
            "reason": sanitize_text_secrets(reason),
            "executed_at": executed_at,
            "expired_count": expired_count,
            "denied_count": denied_count,
            "skipped_count": skipped_count,
            "expired_actions": [item.action_id for item in items if item.outcome == "expired"],
        }
        await store.log_audit_event(
            session_id,
            "evidence.expired",
            _canonical_json(audit_payload),
            "EXPIRED" if expired_count > 0 else "NO_EXPIRY",
        )
        audit_logged = True

    return EvidenceExpiryResult(
        session_id=session_id,
        actor=sanitize_text_secrets(auth.actor),
        reason=sanitize_text_secrets(reason),
        executed_at=executed_at,
        dry_run=dry_run,
        expired_count=expired_count,
        denied_count=denied_count,
        skipped_count=skipped_count,
        items=items,
        audit_logged=audit_logged,
    )
