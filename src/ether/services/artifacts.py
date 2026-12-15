"""Offline-only untrusted artifact ingestion (#169) and reinterpretation revisions (#170).

Guarantees:
- Zero process execution, zero network calls, zero implicit follow-on actions.
- Independent read and write authorization via ArtifactAuthContext.
- Bounded validation before and during JSON decoding.
- Preserves sealed sessions (PermissionError / SessionSealedError on writes).
- Stores reinterpretation revisions outside sealed sessions with source hash verification.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Literal, Mapping, Optional, Protocol, Sequence, Tuple, Union

from pydantic import BaseModel, Field, ValidationError

from ether.common.canonicalize import canonicalize_mapping
from ether.common.exceptions import PolicyViolationError
from ether.graph.provenance import (
    ClaimStatus,
    ImportManifestRecord,
    ProvenanceRecord,
    ProvenanceStore,
    ReinterpretationRevision,
    canonical_json,
    normalize_utc_timestamp,
    sha256_canonical,
)
from ether.graph.store import GraphStore, SessionSealedError
from ether.schemas.base import BaseFinding, Relation

FORBIDDEN_FOLLOW_ON_KEYS = frozenset(
    {
        "follow_on_actions",
        "next_actions",
        "auto_execute",
        "execute",
        "command",
        "shell",
        "spawn",
    }
)


class ArtifactIngestLimits(BaseModel):
    """Resource bounds enforced before and during untrusted artifact parsing."""

    max_bytes: int = Field(default=10 * 1024 * 1024, gt=0, le=10 * 1024 * 1024)
    max_records: int = Field(default=10_000, gt=0, le=10_000)
    max_record_bytes: int = Field(default=64 * 1024, gt=0, le=64 * 1024)
    max_nesting_depth: int = Field(default=16, gt=0, le=16)


class ArtifactAuthContext(BaseModel):
    """Independent read and write authorization context for artifact operations."""

    can_read_artifact: bool = False
    can_write_graph: bool = False
    actor: str = "offline-importer"
    allowed_roots: Optional[List[str]] = None
    allowed_sessions: frozenset[str] | None = None

    def require_session(self, session_id: str) -> None:
        if not session_id or (
            self.allowed_sessions is not None and session_id not in self.allowed_sessions
        ):
            raise PermissionError("Offline access denied for this session.")


class ArtifactParseResult(BaseModel):
    """Result of bounded offline validation without graph mutation."""

    artifact_type: str
    format_version: str
    evidence_digest: str
    evidence_location: str
    interpreter_name: str
    interpreter_version: str
    schema_version: str
    config: Dict[str, Any] = Field(default_factory=dict)
    status: Literal["completed", "partial", "failed", "empty"]
    total_records: int
    valid_findings: List[BaseFinding] = Field(default_factory=list)
    valid_claim_statuses: List[ClaimStatus] = Field(default_factory=list)
    valid_criteria: List[Optional[str]] = Field(default_factory=list)
    valid_observation_times: List[Optional[str]] = Field(default_factory=list)
    valid_record_indices: List[int] = Field(default_factory=list)
    rejected_records: int = 0
    errors: List[str] = Field(default_factory=list)


class ArtifactIngestResult(BaseModel):
    """Result of offline artifact ingestion into GraphStore and ProvenanceStore."""

    import_id: str
    session_id: str
    status: Literal["completed", "partial", "failed", "empty"]
    evidence_digest: str
    evidence_location: str
    total_records: int
    valid_records: int
    rejected_records: int
    node_ids: List[str] = Field(default_factory=list)
    observation_ids: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)


class ReinterpretationResult(BaseModel):
    """Result of offline artifact reinterpretation (#170)."""

    revision: ReinterpretationRevision
    observations: List[ProvenanceRecord] = Field(default_factory=list)


class ArtifactInterpreter(Protocol):
    """Pure offline interpreter interface for #170 reinterpretation."""

    name: str
    version: str
    schema_version: str

    def interpret(
        self,
        payload: Dict[str, Any],
        config: Dict[str, Any],
    ) -> Tuple[List[BaseFinding], List[str]]: ...


class DefaultStructuredArtifactInterpreter:
    """Built-in bounded offline interpreter for structured ether.artifact.v1 payloads."""

    def __init__(
        self,
        *,
        name: str = "ether.structured_artifact",
        version: str = "1.0.0",
        schema_version: str = "1.0",
        limits: Optional[ArtifactIngestLimits] = None,
    ) -> None:
        self.name = name
        self.version = version
        self.schema_version = schema_version
        self.limits = limits or ArtifactIngestLimits()

    def interpret(
        self,
        payload: Dict[str, Any],
        config: Dict[str, Any],
    ) -> Tuple[List[BaseFinding], List[str]]:
        records = payload.get("records")
        if not isinstance(records, list):
            return [], ["Payload 'records' must be a list."]
        if len(records) > self.limits.max_records:
            return [], [
                f"Record count {len(records)} exceeds max_records {self.limits.max_records}."
            ]
        findings, _, _, _, _, errors = _validate_records_list(records, self.limits)
        return findings, errors


def compute_import_id(
    *,
    session_id: str,
    evidence_digest: str,
    evidence_location: str,
    interpreter_name: str,
    interpreter_version: str,
    schema_version: str,
    config_digest: str,
) -> str:
    """Compute a deterministic import identity distinct from action_id."""
    payload = {
        "session_id": session_id,
        "evidence_digest": evidence_digest,
        "evidence_location": evidence_location,
        "interpreter_name": interpreter_name,
        "interpreter_version": interpreter_version,
        "schema_version": schema_version,
        "config_digest": config_digest,
    }
    return f"imp_{sha256_canonical(payload)[:32]}"


def compute_revision_id(
    *,
    source_import_id: str,
    interpreter_name: str,
    interpreter_version: str,
    schema_version: str,
    config_digest: str,
    output_digest: str,
    target_session_id: Optional[str] = None,
) -> str:
    """Compute a deterministic revision identity for reinterpretation (#170)."""
    payload = {
        "source_import_id": source_import_id,
        "target_session_id": target_session_id,
        "interpreter_name": interpreter_name,
        "interpreter_version": interpreter_version,
        "schema_version": schema_version,
        "config_digest": config_digest,
        "output_digest": output_digest,
    }
    return f"rev_{sha256_canonical(payload)[:32]}"


def _check_nesting_depth(obj: Any, max_depth: int, current: int = 0) -> None:
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("Non-finite JSON number")
    if current > max_depth:
        raise ValueError(f"JSON nesting depth exceeds limit ({max_depth}).")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_nesting_depth(v, max_depth, current + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_nesting_depth(item, max_depth, current + 1)


def _has_forbidden_follow_on(mapping: Mapping[str, Any]) -> Optional[str]:
    for key in FORBIDDEN_FOLLOW_ON_KEYS:
        if key in mapping and mapping[key]:
            return key
    return None


def _read_artifact_bytes(
    source: Union[bytes, str, Path],
    *,
    auth: ArtifactAuthContext,
    limits: ArtifactIngestLimits,
    evidence_location: Optional[str] = None,
) -> Tuple[bytes, str]:
    if not auth.can_read_artifact:
        raise PermissionError(f"Actor '{auth.actor}' is not authorized to read artifacts.")

    if isinstance(source, bytes):
        if len(source) > limits.max_bytes:
            raise ValueError(
                f"Artifact size {len(source)} bytes exceeds max_bytes {limits.max_bytes}."
            )
        return source, evidence_location or "memory://artifact"

    resolved = Path(source).resolve()
    roots = [Path(root).resolve() for root in auth.allowed_roots or ()]
    allowed = next((root for root in roots if resolved.is_relative_to(root)), None)
    if allowed is None or resolved == allowed:
        raise PermissionError("Artifact path is outside allowed_roots.")
    # Walk from an open directory descriptor so a concurrent symlink swap
    # cannot redirect an authorized read into a different tree.
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        directory = os.open(allowed, flags | os.O_DIRECTORY)
        stack.callback(os.close, directory)
        parts = resolved.relative_to(allowed).parts
        for component in parts[:-1]:
            directory = os.open(component, flags | os.O_DIRECTORY, dir_fd=directory)
            stack.callback(os.close, directory)
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=directory)
        stack.callback(os.close, fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular artifact file.")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limits.max_bytes + 1)
    if len(raw) > limits.max_bytes:
        raise ValueError(f"Artifact size {len(raw)} bytes exceeds max_bytes {limits.max_bytes}.")
    return raw, evidence_location or str(resolved)


def _validate_records_list(
    records: Sequence[Any],
    limits: ArtifactIngestLimits,
) -> Tuple[
    List[BaseFinding],
    List[ClaimStatus],
    List[Optional[str]],
    List[Optional[str]],
    List[int],
    List[str],
]:
    findings: List[BaseFinding] = []
    claim_statuses: List[ClaimStatus] = []
    criteria_list: List[Optional[str]] = []
    obs_times: List[Optional[str]] = []
    indices: List[int] = []
    errors: List[str] = []

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f"record[{idx}]: expected object, got {type(rec).__name__}")
            continue

        try:
            _check_nesting_depth(rec, limits.max_nesting_depth)
        except ValueError as exc:
            errors.append(f"record[{idx}]: {exc}")
            continue

        rec_bytes = len(canonical_json(rec).encode("utf-8"))
        if rec_bytes > limits.max_record_bytes:
            errors.append(
                f"record[{idx}]: size {rec_bytes} exceeds max_record_bytes {limits.max_record_bytes}"
            )
            continue

        forbidden_key = _has_forbidden_follow_on(rec)
        if forbidden_key is not None:
            errors.append(
                f"record[{idx}]: rejected implicit follow-on action directive '{forbidden_key}'"
            )
            continue

        schema_type = rec.get("schema_type")
        pik = rec.get("pik")
        if not isinstance(schema_type, str) or not schema_type.strip():
            errors.append(f"record[{idx}]: missing or invalid schema_type")
            continue
        if not isinstance(pik, dict) or not pik:
            errors.append(f"record[{idx}]: missing or empty pik")
            continue

        data = rec.get("data", {})
        if not isinstance(data, dict):
            errors.append(f"record[{idx}]: data must be an object")
            continue

        parent_rel = None
        if rec.get("parent") is not None:
            try:
                parent_rel = Relation.model_validate(rec["parent"])
            except ValidationError as exc:
                errors.append(
                    f"record[{idx}]: invalid parent relation ({exc.error_count()} errors)"
                )
                continue

        assoc_rels: List[Relation] = []
        if rec.get("associations") is not None:
            if not isinstance(rec["associations"], list):
                errors.append(f"record[{idx}]: associations must be a list")
                continue
            try:
                assoc_rels = [Relation.model_validate(a) for a in rec["associations"]]
            except ValidationError as exc:
                errors.append(f"record[{idx}]: invalid associations ({exc.error_count()} errors)")
                continue

        try:
            finding = BaseFinding(
                schema_type=schema_type.strip(),
                schema_version=str(rec.get("schema_version", "1.0")),
                pik=pik,
                parent=parent_rel,
                associations=assoc_rels,
                data=data,
                status=rec.get("status", "confirmed"),
                ttl_seconds=int(rec.get("ttl_seconds", 3600)),
                anchor_hash=rec.get("anchor_hash"),
            )
        except (ValidationError, ValueError, TypeError, OverflowError):
            errors.append(f"record[{idx}]: validation failed")
            continue

        claim_status = rec.get("claim_status", "observed")
        if claim_status not in ("observed", "inferred", "disputed"):
            errors.append(f"record[{idx}]: invalid claim_status")
            continue

        stamp = rec.get("observation_time")
        criteria = rec.get("verification_criteria")
        try:
            if stamp is not None:
                if not isinstance(stamp, str):
                    raise ValueError
                normalize_utc_timestamp(stamp)
            if criteria is not None and not isinstance(criteria, str):
                raise ValueError
        except (ValueError, OverflowError):
            errors.append(f"record[{idx}]: invalid observation metadata")
            continue
        findings.append(finding)
        claim_statuses.append(claim_status)
        criteria_list.append(rec.get("verification_criteria"))
        obs_times.append(rec.get("observation_time"))
        indices.append(idx)

    return findings, claim_statuses, criteria_list, obs_times, indices, errors


def _parse_artifact_bytes(
    raw: bytes,
    *,
    evidence_location: str,
    limits: ArtifactIngestLimits,
) -> ArtifactParseResult:
    evidence_digest = hashlib.sha256(raw).hexdigest()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Malformed artifact JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Artifact root must be a JSON object.")

    _check_nesting_depth(payload, limits.max_nesting_depth)

    forbidden = _has_forbidden_follow_on(payload)
    if forbidden is not None:
        raise PolicyViolationError(
            f"Implicit follow-on action directive '{forbidden}' is forbidden in offline artifacts."
        )

    artifact_type = str(payload.get("artifact_type", "ether.artifact.v1"))
    format_version = str(payload.get("format_version", "1.0"))
    if artifact_type != "ether.artifact.v1" or format_version != "1.0":
        raise ValueError("Unsupported offline artifact version")
    raw_source = payload.get("source")
    source_meta: Dict[str, Any] = raw_source if isinstance(raw_source, dict) else {}
    interpreter_name = str(source_meta.get("interpreter_name", "ether.structured_artifact"))
    interpreter_version = str(source_meta.get("interpreter_version", "1.0.0"))
    schema_version = str(source_meta.get("schema_version", format_version))
    raw_cfg = source_meta.get("config")
    config = canonicalize_mapping(dict(raw_cfg) if isinstance(raw_cfg, dict) else {})

    records = payload.get("records")
    if not isinstance(records, list):
        raise ValueError("Artifact 'records' field must be a list.")

    if len(records) > limits.max_records:
        raise ValueError(
            f"Artifact record count {len(records)} exceeds max_records {limits.max_records}."
        )

    findings, claim_statuses, criteria_list, obs_times, indices, errors = _validate_records_list(
        records, limits
    )
    total = len(records)
    valid = len(findings)
    rejected = len(errors)

    if total == 0:
        status: Literal["completed", "partial", "failed", "empty"] = "empty"
    elif valid > 0 and rejected == 0:
        status = "completed"
    elif valid > 0 and rejected > 0:
        status = "partial"
    else:
        status = "failed"

    return ArtifactParseResult(
        artifact_type=artifact_type,
        format_version=format_version,
        evidence_digest=evidence_digest,
        evidence_location=evidence_location,
        interpreter_name=interpreter_name,
        interpreter_version=interpreter_version,
        schema_version=schema_version,
        config=config,
        status=status,
        total_records=total,
        valid_findings=findings,
        valid_claim_statuses=claim_statuses,
        valid_criteria=criteria_list,
        valid_observation_times=obs_times,
        valid_record_indices=indices,
        rejected_records=rejected,
        errors=errors,
    )


def preview_artifact(
    source: Union[bytes, str, Path],
    *,
    auth: Optional[ArtifactAuthContext] = None,
    limits: Optional[ArtifactIngestLimits] = None,
    evidence_location: Optional[str] = None,
) -> ArtifactParseResult:
    """Validate and preview an untrusted artifact offline without writing to any store."""
    active_auth = auth or ArtifactAuthContext()
    active_limits = limits or ArtifactIngestLimits()
    raw, resolved_location = _read_artifact_bytes(
        source, auth=active_auth, limits=active_limits, evidence_location=evidence_location
    )
    return _parse_artifact_bytes(raw, evidence_location=resolved_location, limits=active_limits)


async def ingest_artifact(
    store: GraphStore,
    provenance_store: ProvenanceStore,
    session_id: str,
    source: Union[bytes, str, Path],
    *,
    auth: Optional[ArtifactAuthContext] = None,
    limits: Optional[ArtifactIngestLimits] = None,
    evidence_location: Optional[str] = None,
    interpretation_time: Optional[datetime | str] = None,
    gateway: Optional[Any] = None,
    caller: Optional[Any] = None,
    session_grant: Optional[Any] = None,
    request_grant: Optional[Any] = None,
) -> ArtifactIngestResult:
    """Ingest a bounded untrusted artifact offline into GraphStore and ProvenanceStore (#169)."""
    if provenance_store.store is not store:
        raise ValueError("Provenance and graph storage must share a database handle")
    active_auth = auth or ArtifactAuthContext()
    active_limits = limits or ArtifactIngestLimits()

    if not active_auth.can_read_artifact:
        raise PermissionError(f"Actor '{active_auth.actor}' is not authorized to read artifacts.")
    if not active_auth.can_write_graph:
        raise PermissionError(f"Actor '{active_auth.actor}' is not authorized to write to graph.")

    active_auth.require_session(session_id)
    if gateway is not None:
        from ether.schemas.power import Capability

        src_paths = (
            [source]
            if isinstance(source, Path)
            or (isinstance(source, str) and not source.lstrip().startswith(("{", "[")))
            else []
        )
        await gateway.authorize_operation(
            caller=caller,
            operation=Capability.EVIDENCE_ADD,
            session_id=session_id,
            session_grant=session_grant,
            request_grant=request_grant,
            paths=src_paths,
            requested_output_bytes=active_limits.max_bytes,
        )
    if await store.is_session_closed(session_id):
        raise SessionSealedError(f"Session '{session_id}' is forensically sealed and closed.")

    raw, resolved_location = _read_artifact_bytes(
        source, auth=active_auth, limits=active_limits, evidence_location=evidence_location
    )
    parsed = _parse_artifact_bytes(raw, evidence_location=resolved_location, limits=active_limits)

    config_digest = sha256_canonical(parsed.config)
    import_id = compute_import_id(
        session_id=session_id,
        evidence_digest=parsed.evidence_digest,
        evidence_location=parsed.evidence_location,
        interpreter_name=parsed.interpreter_name,
        interpreter_version=parsed.interpreter_version,
        schema_version=parsed.schema_version,
        config_digest=config_digest,
    )

    interp_ts = normalize_utc_timestamp(interpretation_time or datetime.now(UTC))

    node_ids = [store.generate_node_id(f.schema_type, f.pik) for f in parsed.valid_findings]
    observations: List[ProvenanceRecord] = []
    for idx, finding in enumerate(parsed.valid_findings):
        nid = node_ids[idx]
        obs = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=nid,
            finding=finding,
            source_kind="import",
            source_id=import_id,
            evidence_digest=parsed.evidence_digest,
            evidence_location=parsed.evidence_location,
            interpreter_name=parsed.interpreter_name,
            interpreter_version=parsed.interpreter_version,
            config=parsed.config,
            observation_time=parsed.valid_observation_times[idx] or finding.timestamp,
            interpretation_time=interp_ts,
            claim_status=parsed.valid_claim_statuses[idx],
            verification_criteria=parsed.valid_criteria[idx],
            record_index=parsed.valid_record_indices[idx],
        )
        observations.append(obs)

    manifest = ImportManifestRecord(
        import_id=import_id,
        session_id=session_id,
        artifact_type=parsed.artifact_type,
        format_version=parsed.format_version,
        evidence_digest=parsed.evidence_digest,
        evidence_location=parsed.evidence_location,
        interpreter_name=parsed.interpreter_name,
        interpreter_version=parsed.interpreter_version,
        schema_version=parsed.schema_version,
        config=parsed.config,
        config_digest=config_digest,
        actor=active_auth.actor,
        status=parsed.status,
        total_records=parsed.total_records,
        valid_records=len(parsed.valid_findings),
        rejected_records=parsed.rejected_records,
        errors=parsed.errors,
        imported_at=interp_ts,
    )
    await provenance_store.record_import_manifest(manifest, parsed.valid_findings, observations)

    persisted = await provenance_store.list_observations(session_id, source_id=import_id)
    obs_ids = [obs.observation_id for obs in sorted(persisted, key=lambda obs: obs.record_index)]
    return ArtifactIngestResult(
        import_id=import_id,
        session_id=session_id,
        status=parsed.status,
        evidence_digest=parsed.evidence_digest,
        evidence_location=parsed.evidence_location,
        total_records=parsed.total_records,
        valid_records=len(parsed.valid_findings),
        rejected_records=parsed.rejected_records,
        node_ids=node_ids,
        observation_ids=obs_ids,
        errors=parsed.errors,
    )


async def reinterpret_artifact(
    store: GraphStore,
    provenance_store: ProvenanceStore,
    import_id: str,
    retained_source: Optional[Union[bytes, str, Path]],
    *,
    interpreter: Optional[ArtifactInterpreter] = None,
    config: Optional[Mapping[str, Any]] = None,
    auth: Optional[ArtifactAuthContext] = None,
    limits: Optional[ArtifactIngestLimits] = None,
    target_session_id: Optional[str] = None,
    interpretation_time: Optional[datetime | str] = None,
    gateway: Optional[Any] = None,
    caller: Optional[Any] = None,
    session_grant: Optional[Any] = None,
    request_grant: Optional[Any] = None,
) -> ReinterpretationResult:
    """Reinterpret a saved artifact as an independently attributable revision (#170).

    - Keeps original import manifest, observations, and source hashes intact.
    - Stores derived revisions outside sealed sessions.
    - Never reports missing or altered retained inputs as complete.
    """
    if provenance_store.store is not store:
        raise ValueError("Provenance and graph storage must share a database handle")
    active_auth = auth or ArtifactAuthContext()
    active_limits = limits or ArtifactIngestLimits()
    active_interpreter: ArtifactInterpreter = interpreter or DefaultStructuredArtifactInterpreter(
        limits=active_limits
    )

    if not active_auth.can_read_artifact:
        raise PermissionError(f"Actor '{active_auth.actor}' is not authorized to read artifacts.")

    if not active_auth.can_write_graph:
        raise PermissionError("Revision storage requires write authorization.")
    if gateway is not None:
        from ether.schemas.power import Capability

        src_paths = (
            [retained_source]
            if isinstance(retained_source, Path)
            or (
                isinstance(retained_source, str)
                and not retained_source.lstrip().startswith(("{", "["))
            )
            else []
        )
        await gateway.authorize_operation(
            caller=caller,
            operation=Capability.EVIDENCE_ADD,
            session_id=target_session_id,
            session_grant=session_grant,
            request_grant=request_grant,
            paths=src_paths,
            requested_output_bytes=active_limits.max_bytes,
        )
    if target_session_id is not None:
        active_auth.require_session(target_session_id)
        if await store.is_session_closed(target_session_id):
            raise SessionSealedError(
                f"Target session '{target_session_id}' is forensically sealed and closed."
            )

    manifest = await provenance_store.get_import_manifest(import_id)
    if manifest is None:
        raise KeyError(f"Unknown import_id: {import_id}")

    active_auth.require_session(manifest.session_id)
    norm_config = canonicalize_mapping(dict(config or {}))
    config_digest = sha256_canonical(norm_config)
    now_ts = normalize_utc_timestamp(interpretation_time or datetime.now(UTC))

    # 1. Verify retained input presence and digest integrity.
    raw_bytes: Optional[bytes] = None
    missing_reason: Optional[str] = None
    if retained_source is None:
        missing_reason = "Retained artifact input is missing (None)."
    else:
        try:
            raw_bytes, _ = _read_artifact_bytes(
                retained_source,
                auth=active_auth,
                limits=active_limits,
                evidence_location=manifest.evidence_location,
            )
        except FileNotFoundError as exc:
            missing_reason = str(exc)

    if raw_bytes is None:
        rev_id = compute_revision_id(
            target_session_id=target_session_id,
            source_import_id=import_id,
            interpreter_name=active_interpreter.name,
            interpreter_version=active_interpreter.version,
            schema_version=active_interpreter.schema_version,
            config_digest=config_digest,
            output_digest="missing_input",
        )
        revision = ReinterpretationRevision(
            revision_id=rev_id,
            source_import_id=import_id,
            source_session_id=manifest.session_id,
            source_evidence_digest=manifest.evidence_digest,
            source_hash_verified=False,
            interpreter_name=active_interpreter.name,
            interpreter_version=active_interpreter.version,
            schema_version=active_interpreter.schema_version,
            config=norm_config,
            config_digest=config_digest,
            status="incomplete_missing_input",
            output_digest="",
            target_session_id=target_session_id,
            errors=[missing_reason or "Retained artifact input is missing."],
            created_at=now_ts,
        )
        await provenance_store.record_reinterpretation_revision(revision, [])
        return ReinterpretationResult(revision=revision, observations=[])

    actual_digest = hashlib.sha256(raw_bytes).hexdigest()
    if actual_digest != manifest.evidence_digest:
        rev_id = compute_revision_id(
            target_session_id=target_session_id,
            source_import_id=import_id,
            interpreter_name=active_interpreter.name,
            interpreter_version=active_interpreter.version,
            schema_version=active_interpreter.schema_version,
            config_digest=config_digest,
            output_digest=f"altered:{actual_digest}",
        )
        revision = ReinterpretationRevision(
            revision_id=rev_id,
            source_import_id=import_id,
            source_session_id=manifest.session_id,
            source_evidence_digest=manifest.evidence_digest,
            source_hash_verified=False,
            interpreter_name=active_interpreter.name,
            interpreter_version=active_interpreter.version,
            schema_version=active_interpreter.schema_version,
            config=norm_config,
            config_digest=config_digest,
            status="incomplete_altered_input",
            output_digest="",
            target_session_id=target_session_id,
            errors=[
                f"Retained artifact digest mismatch: expected {manifest.evidence_digest}, got {actual_digest}."
            ],
            created_at=now_ts,
        )
        await provenance_store.record_reinterpretation_revision(revision, [])
        return ReinterpretationResult(revision=revision, observations=[])

    # 2. Decode & run offline interpreter.
    payload = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Retained artifact root must be a JSON object.")
    _check_nesting_depth(payload, active_limits.max_nesting_depth)
    forbidden = _has_forbidden_follow_on(payload)
    if forbidden is not None:
        raise PolicyViolationError(
            f"Implicit follow-on action directive '{forbidden}' is forbidden."
        )

    findings, errors = active_interpreter.interpret(payload, norm_config)

    canonical_output_items = [
        {
            "node_id": store.generate_node_id(f.schema_type, f.pik),
            "schema_type": f.schema_type,
            "schema_version": f.schema_version,
            "pik": f.pik,
            "data": f.data,
            "status": f.status,
        }
        for f in findings
    ]
    output_digest = sha256_canonical(canonical_output_items)

    rev_id = compute_revision_id(
        target_session_id=target_session_id,
        source_import_id=import_id,
        interpreter_name=active_interpreter.name,
        interpreter_version=active_interpreter.version,
        schema_version=active_interpreter.schema_version,
        config_digest=config_digest,
        output_digest=output_digest,
    )

    observations: List[ProvenanceRecord] = []
    for idx, finding in enumerate(findings):
        nid = store.generate_node_id(finding.schema_type, finding.pik)
        obs = ProvenanceRecord.from_finding(
            session_id=target_session_id or manifest.session_id,
            node_id=nid,
            finding=finding,
            source_kind="reinterpretation",
            source_id=rev_id,
            evidence_digest=manifest.evidence_digest,
            evidence_location=manifest.evidence_location,
            interpreter_name=active_interpreter.name,
            interpreter_version=active_interpreter.version,
            config=norm_config,
            observation_time=finding.timestamp,
            interpretation_time=now_ts,
            claim_status="inferred",
            record_index=idx,
            revision_id=rev_id,
        )
        observations.append(obs)

    if findings and not errors:
        rev_status: Literal["complete", "partial", "failed"] = "complete"
    elif findings and errors:
        rev_status = "partial"
    elif not findings and errors:
        rev_status = "failed"
    else:
        rev_status = "complete"

    revision = ReinterpretationRevision(
        revision_id=rev_id,
        source_import_id=import_id,
        source_session_id=manifest.session_id,
        source_evidence_digest=manifest.evidence_digest,
        source_hash_verified=True,
        interpreter_name=active_interpreter.name,
        interpreter_version=active_interpreter.version,
        schema_version=active_interpreter.schema_version,
        config=norm_config,
        config_digest=config_digest,
        status=rev_status,
        output_digest=output_digest,
        target_session_id=target_session_id,
        valid_records=len(findings),
        rejected_records=len(errors),
        errors=errors,
        created_at=now_ts,
    )

    await provenance_store.record_reinterpretation_revision(revision, observations, findings)

    saved = await provenance_store.get_reinterpretation_revision(rev_id)
    if saved is None:
        raise RuntimeError("Revision unavailable after persistence")
    return ReinterpretationResult(
        revision=saved, observations=await provenance_store.list_revision_observations(rev_id)
    )
