"""Independent observation provenance, deterministic conflict resolution, and revision storage.

Implements:
- #167: Persist observation provenance independently of entity identity (PIK / node_id).
- #168: Preserve conflicting observations and derive a deterministic, permutation-invariant view.
- #170 (storage layer): Persist reinterpretation revisions outside sealed sessions.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Dict, List, Literal, Mapping, Optional, Sequence, Tuple

import aiosqlite
from pydantic import BaseModel, Field

from ether.common.canonicalize import canonicalize_mapping
from ether.graph.store import GraphStore
from ether.schemas.base import BaseFinding

SourceKind = Literal["action", "import", "reinterpretation"]
ClaimStatus = Literal["observed", "inferred", "verified", "disputed", "superseded"]

_DEFAULT_CLAIM_STATUS_PRIORITY: Dict[str, int] = {
    "verified": 4,
    "observed": 3,
    "inferred": 2,
    "disputed": 1,
    "superseded": 0,
}

PROVENANCE_DDL = """
CREATE TABLE IF NOT EXISTS provenance_observations (
    observation_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    schema_type TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    pik_json TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_id TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    evidence_location TEXT NOT NULL,
    interpreter_name TEXT NOT NULL,
    interpreter_version TEXT NOT NULL,
    config_json TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    observation_time TEXT NOT NULL,
    interpretation_time TEXT NOT NULL,
    observed_data_json TEXT NOT NULL,
    claim_status TEXT NOT NULL DEFAULT 'observed',
    verification_criteria TEXT,
    record_index INTEGER NOT NULL DEFAULT 0,
    revision_id TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_prov_obs_session_node
    ON provenance_observations(session_id, node_id);
CREATE INDEX IF NOT EXISTS idx_prov_obs_source
    ON provenance_observations(session_id, source_kind, source_id);
CREATE INDEX IF NOT EXISTS idx_prov_obs_digest
    ON provenance_observations(evidence_digest);

CREATE TABLE IF NOT EXISTS artifact_imports (
    import_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    artifact_type TEXT NOT NULL,
    format_version TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    evidence_location TEXT NOT NULL,
    interpreter_name TEXT NOT NULL,
    interpreter_version TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    config_json TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    actor TEXT NOT NULL,
    status TEXT NOT NULL,
    total_records INTEGER NOT NULL DEFAULT 0,
    valid_records INTEGER NOT NULL DEFAULT 0,
    rejected_records INTEGER NOT NULL DEFAULT 0,
    errors_json TEXT NOT NULL DEFAULT '[]',
    imported_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifact_imports_session
    ON artifact_imports(session_id, imported_at DESC);

CREATE TABLE IF NOT EXISTS reinterpretation_revisions (
    revision_id TEXT PRIMARY KEY,
    source_import_id TEXT NOT NULL,
    source_session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    source_evidence_digest TEXT NOT NULL,
    source_hash_verified INTEGER NOT NULL,
    interpreter_name TEXT NOT NULL,
    interpreter_version TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    config_json TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    output_digest TEXT NOT NULL,
    target_session_id TEXT,
    valid_records INTEGER NOT NULL DEFAULT 0,
    rejected_records INTEGER NOT NULL DEFAULT 0,
    errors_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reinterp_rev_import
    ON reinterpretation_revisions(source_import_id, created_at DESC);

CREATE TABLE IF NOT EXISTS revision_observations (
    observation_id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL,
    source_import_id TEXT NOT NULL,
    source_session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    schema_type TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    pik_json TEXT NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'reinterpretation',
    source_id TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    evidence_location TEXT NOT NULL,
    interpreter_name TEXT NOT NULL,
    interpreter_version TEXT NOT NULL,
    config_json TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    observation_time TEXT NOT NULL,
    interpretation_time TEXT NOT NULL,
    observed_data_json TEXT NOT NULL,
    claim_status TEXT NOT NULL DEFAULT 'observed',
    verification_criteria TEXT,
    record_index INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (revision_id) REFERENCES reinterpretation_revisions(revision_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_rev_obs_revision_node
    ON revision_observations(revision_id, node_id);
"""


def canonical_json(value: Any) -> str:
    """Serialize any JSON-compatible structure into deterministic canonical JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_canonical(value: Any) -> str:
    """Compute a deterministic SHA-256 hex digest of a canonical JSON structure."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def normalize_utc_timestamp(ts: datetime | str) -> str:
    """Normalize a datetime or ISO-8601 string into canonical UTC ISO-8601 format."""
    if isinstance(ts, str):
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    else:
        parsed = ts
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    else:
        parsed = parsed.astimezone(UTC)
    return parsed.isoformat(timespec="microseconds")


def compute_observation_id(
    *,
    session_id: str,
    node_id: str,
    source_kind: SourceKind,
    source_id: str,
    evidence_digest: str,
    evidence_location: str,
    interpreter_name: str,
    interpreter_version: str,
    schema_version: str,
    config_digest: str,
    observation_time: str,
    interpretation_time: str,
    observed_data_digest: str,
    record_index: int = 0,
    revision_id: Optional[str] = None,
) -> str:
    """Compute deterministic observation identity independent of entity PIK."""
    payload = {
        "session_id": session_id,
        "node_id": node_id,
        "source_kind": source_kind,
        "source_id": source_id,
        "evidence_digest": evidence_digest,
        "evidence_location": evidence_location,
        "interpreter_name": interpreter_name,
        "interpreter_version": interpreter_version,
        "schema_version": schema_version,
        "config_digest": config_digest,
        "observation_time": observation_time,
        "interpretation_time": interpretation_time,
        "observed_data_digest": observed_data_digest,
        "record_index": record_index,
        "revision_id": revision_id,
    }
    return f"obs_{sha256_canonical(payload)[:32]}"


class ProvenanceRecord(BaseModel):
    """Attributable observation record stored independently of entity identity."""

    observation_id: str
    session_id: str
    node_id: str
    schema_type: str
    schema_version: str
    pik: Dict[str, Any]
    source_kind: SourceKind
    source_id: str
    evidence_digest: str
    evidence_location: str
    interpreter_name: str
    interpreter_version: str
    config: Dict[str, Any] = Field(default_factory=dict)
    config_digest: str
    observation_time: str
    interpretation_time: str
    observed_data: Dict[str, Any] = Field(default_factory=dict)
    claim_status: ClaimStatus = "observed"
    verification_criteria: Optional[str] = None
    record_index: int = 0
    revision_id: Optional[str] = None

    @classmethod
    def from_finding(
        cls,
        *,
        session_id: str,
        node_id: str,
        finding: BaseFinding,
        source_kind: SourceKind,
        source_id: str,
        evidence_digest: str,
        evidence_location: str,
        interpreter_name: str,
        interpreter_version: str,
        config: Optional[Mapping[str, Any]] = None,
        observation_time: datetime | str | None = None,
        interpretation_time: datetime | str | None = None,
        claim_status: ClaimStatus = "observed",
        verification_criteria: Optional[str] = None,
        record_index: int = 0,
        revision_id: Optional[str] = None,
    ) -> "ProvenanceRecord":
        """Build a ProvenanceRecord from a BaseFinding without altering its PIK or node_id."""
        norm_config = canonicalize_mapping(dict(config or {}))
        cfg_digest = sha256_canonical(norm_config)
        obs_time = normalize_utc_timestamp(observation_time or finding.timestamp)
        interp_time = normalize_utc_timestamp(interpretation_time or finding.timestamp)
        norm_data = canonicalize_mapping(dict(finding.data))
        data_digest = sha256_canonical(norm_data)
        obs_id = compute_observation_id(
            session_id=session_id,
            node_id=node_id,
            source_kind=source_kind,
            source_id=source_id,
            evidence_digest=evidence_digest,
            evidence_location=evidence_location,
            interpreter_name=interpreter_name,
            interpreter_version=interpreter_version,
            schema_version=finding.schema_version,
            config_digest=cfg_digest,
            observation_time=obs_time,
            interpretation_time=interp_time,
            observed_data_digest=data_digest,
            record_index=record_index,
            revision_id=revision_id,
        )
        return cls(
            observation_id=obs_id,
            session_id=session_id,
            node_id=node_id,
            schema_type=finding.schema_type,
            schema_version=finding.schema_version,
            pik=dict(finding.pik),
            source_kind=source_kind,
            source_id=source_id,
            evidence_digest=evidence_digest,
            evidence_location=evidence_location,
            interpreter_name=interpreter_name,
            interpreter_version=interpreter_version,
            config=norm_config,
            config_digest=cfg_digest,
            observation_time=obs_time,
            interpretation_time=interp_time,
            observed_data=norm_data,
            claim_status=claim_status,
            verification_criteria=verification_criteria,
            record_index=record_index,
            revision_id=revision_id,
        )

    def to_canonical_json(self) -> str:
        """Return deterministic canonical JSON representation."""
        return canonical_json(self.model_dump(mode="json"))

    def canonical_digest(self) -> str:
        """Return SHA-256 digest of the canonical record representation."""
        return sha256_canonical(self.model_dump(mode="json"))


class ConflictResolutionPolicy(BaseModel):
    """Explicit deterministic conflict resolution policy (no manufactured confidence scores)."""

    claim_status_priority: Dict[str, int] = Field(
        default_factory=lambda: dict(_DEFAULT_CLAIM_STATUS_PRIORITY)
    )
    prefer_latest_observation: bool = True
    prefer_latest_interpretation: bool = True


class CompetingValue(BaseModel):
    """One distinct competing value for a field, with all supporting observations."""

    value: Any
    canonical_value_json: str
    observation_ids: List[str]
    best_observation_id: str
    claim_status: ClaimStatus
    observation_time: str
    interpretation_time: str
    evidence_digest: str
    source_kind: SourceKind
    source_id: str


class FieldConflict(BaseModel):
    """Inspectable disagreement record for a single node attribute."""

    field: str
    canonical_value: Any
    winning_observation_id: str
    resolution_reason: str
    has_conflict: bool
    alternatives: List[CompetingValue]


class ResolvedNodeView(BaseModel):
    """Deterministic derived view of a node across all competing observations."""

    session_id: str
    node_id: str
    schema_type: str
    pik: Dict[str, Any]
    canonical_data: Dict[str, Any]
    conflicts: Dict[str, FieldConflict]
    disputed_fields: List[str]
    observation_count: int
    has_conflicts: bool


class ImportManifestRecord(BaseModel):
    """Stored metadata for an offline artifact import (#169)."""

    import_id: str
    session_id: str
    artifact_type: str
    format_version: str
    evidence_digest: str
    evidence_location: str
    interpreter_name: str
    interpreter_version: str
    schema_version: str
    config: Dict[str, Any] = Field(default_factory=dict)
    config_digest: str
    actor: str
    status: str
    total_records: int
    valid_records: int
    rejected_records: int
    errors: List[str] = Field(default_factory=list)
    imported_at: str


class ReinterpretationRevision(BaseModel):
    """Metadata for a reinterpretation revision stored outside sealed sessions (#170)."""

    revision_id: str
    source_import_id: str
    source_session_id: str
    source_evidence_digest: str
    source_hash_verified: bool
    interpreter_name: str
    interpreter_version: str
    schema_version: str
    config: Dict[str, Any] = Field(default_factory=dict)
    config_digest: str
    status: Literal[
        "complete",
        "partial",
        "failed",
        "incomplete_missing_input",
        "incomplete_altered_input",
    ]
    output_digest: str
    target_session_id: Optional[str] = None
    valid_records: int = 0
    rejected_records: int = 0
    errors: List[str] = Field(default_factory=list)
    created_at: str


def _parse_ts_epoch(iso_ts: str) -> float:
    return datetime.fromisoformat(iso_ts.replace("Z", "+00:00")).timestamp()


def _rank_key(
    record: ProvenanceRecord,
    value: Any,
    policy: ConflictResolutionPolicy,
) -> Tuple[Any, ...]:
    """Total deterministic sort key for picking the winning observation (smallest wins with negations)."""
    status_rank = policy.claim_status_priority.get(record.claim_status, 0)
    obs_epoch = _parse_ts_epoch(record.observation_time)
    interp_epoch = _parse_ts_epoch(record.interpretation_time)
    obs_key = -obs_epoch if policy.prefer_latest_observation else obs_epoch
    interp_key = -interp_epoch if policy.prefer_latest_interpretation else interp_epoch
    val_json = canonical_json(value)
    return (
        -status_rank,
        obs_key,
        interp_key,
        val_json,
        record.evidence_digest,
        record.source_kind,
        record.source_id,
        record.observation_id,
    )


def _determine_resolution_reason(
    winner: ProvenanceRecord,
    winner_val: Any,
    runner_up: ProvenanceRecord,
    runner_up_val: Any,
    policy: ConflictResolutionPolicy,
) -> str:
    w_status = policy.claim_status_priority.get(winner.claim_status, 0)
    r_status = policy.claim_status_priority.get(runner_up.claim_status, 0)
    if w_status != r_status:
        return "claim_status"
    if _parse_ts_epoch(winner.observation_time) != _parse_ts_epoch(runner_up.observation_time):
        return "observation_time"
    if _parse_ts_epoch(winner.interpretation_time) != _parse_ts_epoch(
        runner_up.interpretation_time
    ):
        return "interpretation_time"
    if canonical_json(winner_val) != canonical_json(runner_up_val):
        return "tie_break_canonical_value"
    if winner.evidence_digest != runner_up.evidence_digest:
        return "tie_break_evidence_digest"
    return "tie_break_observation_id"


def resolve_observations(
    observations: Sequence[ProvenanceRecord],
    *,
    policy: Optional[ConflictResolutionPolicy] = None,
) -> Optional[ResolvedNodeView]:
    """Derive a deterministic, permutation-invariant view from competing observations."""
    if not observations:
        return None

    active_policy = policy or ConflictResolutionPolicy()
    # Sort observations deterministically up front so nothing depends on input order.
    sorted_obs = sorted(observations, key=lambda o: o.observation_id)
    first = sorted_obs[0]

    all_fields: set[str] = set()
    for obs in sorted_obs:
        for k, v in obs.observed_data.items():
            if v is not None:
                all_fields.add(k)

    canonical_data: Dict[str, Any] = {}
    conflicts: Dict[str, FieldConflict] = {}
    disputed_fields: List[str] = []

    for field in sorted(all_fields):
        candidates: List[Tuple[Tuple[Any, ...], ProvenanceRecord, Any]] = []
        grouped: Dict[str, List[Tuple[Tuple[Any, ...], ProvenanceRecord, Any]]] = {}
        for obs in sorted_obs:
            if field not in obs.observed_data or obs.observed_data[field] is None:
                continue
            val = obs.observed_data[field]
            rk = _rank_key(obs, val, active_policy)
            item = (rk, obs, val)
            candidates.append(item)
            grouped.setdefault(canonical_json(val), []).append(item)

        if not candidates:
            continue

        candidates.sort(key=lambda c: c[0])
        _, winner_obs, winner_val = candidates[0]
        canonical_data[field] = winner_val

        alternatives: List[CompetingValue] = []
        for val_json, group_items in grouped.items():
            group_items.sort(key=lambda c: c[0])
            _, best_obs, best_val = group_items[0]
            alternatives.append(
                CompetingValue(
                    value=best_val,
                    canonical_value_json=val_json,
                    observation_ids=sorted(item[1].observation_id for item in group_items),
                    best_observation_id=best_obs.observation_id,
                    claim_status=best_obs.claim_status,
                    observation_time=best_obs.observation_time,
                    interpretation_time=best_obs.interpretation_time,
                    evidence_digest=best_obs.evidence_digest,
                    source_kind=best_obs.source_kind,
                    source_id=best_obs.source_id,
                )
            )

        # Sort alternatives deterministically by the rank of their best supporting observation.
        alt_rank = {
            canonical_json(c[2]): c[0]
            for c in reversed(candidates)  # best rank per value wins when iterating reversed
        }
        alternatives.sort(key=lambda a: alt_rank[a.canonical_value_json])

        has_field_conflict = len(alternatives) > 1
        if has_field_conflict:
            disputed_fields.append(field)
            # Find highest-ranked candidate with a different value for resolution reason.
            runner_up_obs = winner_obs
            runner_up_val = winner_val
            winner_json = canonical_json(winner_val)
            for _, cand_obs, cand_val in candidates[1:]:
                if canonical_json(cand_val) != winner_json:
                    runner_up_obs = cand_obs
                    runner_up_val = cand_val
                    break
            reason = _determine_resolution_reason(
                winner_obs, winner_val, runner_up_obs, runner_up_val, active_policy
            )
        else:
            reason = "uncontested"

        conflicts[field] = FieldConflict(
            field=field,
            canonical_value=winner_val,
            winning_observation_id=winner_obs.observation_id,
            resolution_reason=reason,
            has_conflict=has_field_conflict,
            alternatives=alternatives,
        )

    return ResolvedNodeView(
        session_id=first.session_id,
        node_id=first.node_id,
        schema_type=first.schema_type,
        pik=dict(first.pik),
        canonical_data=canonical_data,
        conflicts=conflicts,
        disputed_fields=disputed_fields,
        observation_count=len(sorted_obs),
        has_conflicts=bool(disputed_fields),
    )


class ProvenanceStore:
    """Sidecar repository using GraphStore's public write-queue and read-pool interfaces."""

    def __init__(self, store: GraphStore) -> None:
        self.store = store
        self._initialized = False

    async def initialize(self) -> None:
        """Create provenance, import, and revision sidecar tables if they do not exist."""
        if self._initialized:
            return

        async def _op(db: aiosqlite.Connection) -> None:
            # executescript commits implicitly, breaking the shared writer transaction.
            for statement in PROVENANCE_DDL.split(";"):
                if statement.strip():
                    await db.execute(statement)

        await self.store.run_write_operation(_op, enforce_open=False)
        self._initialized = True

    async def record_observations(
        self,
        session_id: str,
        records: Sequence[ProvenanceRecord],
    ) -> List[str]:
        """Persist attributable observations for an open session (enforces sealing)."""
        await self.initialize()

        async def _op(db: aiosqlite.Connection) -> None:
            await self._insert_observations(db, session_id, records)

        await self.store.run_write_operation(_op, session_id=session_id)
        return [r.observation_id for r in records]

    async def _insert_observations(
        self, db: aiosqlite.Connection, session_id: str, records: Sequence[ProvenanceRecord]
    ) -> None:
        if any(record.session_id != session_id for record in records):
            raise ValueError("Observation session mismatch")
        rows = [
            (
                r.observation_id,
                session_id,
                r.node_id,
                r.schema_type,
                r.schema_version,
                canonical_json(r.pik),
                r.source_kind,
                r.source_id,
                r.evidence_digest,
                r.evidence_location,
                r.interpreter_name,
                r.interpreter_version,
                canonical_json(r.config),
                r.config_digest,
                r.observation_time,
                r.interpretation_time,
                self.store.encode_observation(r.schema_type, r.observed_data),
                r.claim_status,
                r.verification_criteria,
                r.record_index,
                r.revision_id,
            )
            for r in records
        ]

        await db.executemany(
            """
                INSERT OR IGNORE INTO provenance_observations (
                    observation_id, session_id, node_id, schema_type, schema_version,
                    pik_json, source_kind, source_id, evidence_digest, evidence_location,
                    interpreter_name, interpreter_version, config_json, config_digest,
                    observation_time, interpretation_time, observed_data_json,
                    claim_status, verification_criteria, record_index, revision_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            rows,
        )

    async def list_observations(
        self,
        session_id: str,
        node_id: Optional[str] = None,
        source_id: Optional[str] = None,
    ) -> List[ProvenanceRecord]:
        """Read attributable observations for a session (works on open and sealed sessions)."""
        await self.initialize()
        query = """
            SELECT observation_id, session_id, node_id, schema_type, schema_version,
                   pik_json, source_kind, source_id, evidence_digest, evidence_location,
                   interpreter_name, interpreter_version, config_json, config_digest,
                   observation_time, interpretation_time, observed_data_json,
                   claim_status, verification_criteria, record_index, revision_id
            FROM provenance_observations
            WHERE session_id = ?
        """
        params: List[Any] = [session_id]
        if node_id is not None:
            query += " AND node_id = ?"
            params.append(node_id)
        if source_id is not None:
            query += " AND source_id = ?"
            params.append(source_id)
        query += " ORDER BY observation_id ASC"

        async with self.store.get_read_conn() as db:
            cursor = await db.execute(query, tuple(params))
            rows = await cursor.fetchall()

        return [
            ProvenanceRecord(
                observation_id=row[0],
                session_id=row[1],
                node_id=row[2],
                schema_type=row[3],
                schema_version=row[4],
                pik=json.loads(row[5]),
                source_kind=row[6],
                source_id=row[7],
                evidence_digest=row[8],
                evidence_location=row[9],
                interpreter_name=row[10],
                interpreter_version=row[11],
                config=json.loads(row[12]),
                config_digest=row[13],
                observation_time=row[14],
                interpretation_time=row[15],
                observed_data=self.store.decode_node_data(row[3], row[16]),
                claim_status=row[17],
                verification_criteria=row[18],
                record_index=int(row[19]),
                revision_id=row[20],
            )
            for row in rows
        ]

    async def resolve_node(
        self,
        session_id: str,
        node_id: str,
        *,
        policy: Optional[ConflictResolutionPolicy] = None,
    ) -> Optional[ResolvedNodeView]:
        """Resolve competing observations for a node into a deterministic view (read-only)."""
        obs = await self.list_observations(session_id=session_id, node_id=node_id)
        return resolve_observations(obs, policy=policy)

    async def record_import_manifest(
        self,
        manifest: ImportManifestRecord,
        findings: Sequence[BaseFinding] = (),
        records: Sequence[ProvenanceRecord] = (),
    ) -> None:
        """Persist an offline import manifest (enforces session sealing)."""
        await self.initialize()

        async def _op(db: aiosqlite.Connection) -> bool:
            cursor = await db.execute(
                """
                INSERT OR IGNORE INTO artifact_imports (
                    import_id, session_id, artifact_type, format_version,
                    evidence_digest, evidence_location, interpreter_name,
                    interpreter_version, schema_version, config_json, config_digest,
                    actor, status, total_records, valid_records, rejected_records,
                    errors_json, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    manifest.import_id,
                    manifest.session_id,
                    manifest.artifact_type,
                    manifest.format_version,
                    manifest.evidence_digest,
                    manifest.evidence_location,
                    manifest.interpreter_name,
                    manifest.interpreter_version,
                    manifest.schema_version,
                    canonical_json(manifest.config),
                    manifest.config_digest,
                    manifest.actor,
                    manifest.status,
                    manifest.total_records,
                    manifest.valid_records,
                    manifest.rejected_records,
                    canonical_json(manifest.errors),
                    manifest.imported_at,
                ),
            )

            if not cursor.rowcount:
                return False
            await self._insert_observations(db, manifest.session_id, records)
            return True

        await self.store.persist_offline_batch(
            manifest.session_id, findings, manifest.import_id, _op
        )

    async def get_import_manifest(self, import_id: str) -> Optional[ImportManifestRecord]:
        """Fetch an import manifest by ID."""
        await self.initialize()
        async with self.store.get_read_conn() as db:
            cursor = await db.execute(
                """
                SELECT import_id, session_id, artifact_type, format_version,
                       evidence_digest, evidence_location, interpreter_name,
                       interpreter_version, schema_version, config_json, config_digest,
                       actor, status, total_records, valid_records, rejected_records,
                       errors_json, imported_at
                FROM artifact_imports
                WHERE import_id = ?
                """,
                (import_id,),
            )
            row = await cursor.fetchone()
        if not row:
            return None
        return ImportManifestRecord(
            import_id=row[0],
            session_id=row[1],
            artifact_type=row[2],
            format_version=row[3],
            evidence_digest=row[4],
            evidence_location=row[5],
            interpreter_name=row[6],
            interpreter_version=row[7],
            schema_version=row[8],
            config=json.loads(row[9]),
            config_digest=row[10],
            actor=row[11],
            status=row[12],
            total_records=int(row[13]),
            valid_records=int(row[14]),
            rejected_records=int(row[15]),
            errors=json.loads(row[16]),
            imported_at=row[17],
        )

    async def record_reinterpretation_revision(
        self,
        revision: ReinterpretationRevision,
        observations: Sequence[ProvenanceRecord],
        findings: Sequence[BaseFinding] = (),
    ) -> None:
        """Persist a reinterpretation revision outside sealed sessions (#170).

        If target_session_id is provided, enforces that target_session_id is not sealed.
        The source_session_id is never mutated.
        """
        await self.initialize()
        obs_rows = [
            (
                r.observation_id,
                revision.revision_id,
                revision.source_import_id,
                revision.source_session_id,
                r.node_id,
                r.schema_type,
                r.schema_version,
                canonical_json(r.pik),
                "reinterpretation",
                revision.revision_id,
                r.evidence_digest,
                r.evidence_location,
                r.interpreter_name,
                r.interpreter_version,
                canonical_json(r.config),
                r.config_digest,
                r.observation_time,
                r.interpretation_time,
                self.store.encode_observation(r.schema_type, r.observed_data),
                r.claim_status,
                r.verification_criteria,
                r.record_index,
            )
            for r in observations
        ]

        async def _op(db: aiosqlite.Connection) -> bool:
            cursor = await db.execute(
                """
                INSERT OR IGNORE INTO reinterpretation_revisions (
                    revision_id, source_import_id, source_session_id,
                    source_evidence_digest, source_hash_verified,
                    interpreter_name, interpreter_version, schema_version,
                    config_json, config_digest, status, output_digest,
                    target_session_id, valid_records, rejected_records,
                    errors_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    revision.revision_id,
                    revision.source_import_id,
                    revision.source_session_id,
                    revision.source_evidence_digest,
                    int(revision.source_hash_verified),
                    revision.interpreter_name,
                    revision.interpreter_version,
                    revision.schema_version,
                    canonical_json(revision.config),
                    revision.config_digest,
                    revision.status,
                    revision.output_digest,
                    revision.target_session_id,
                    revision.valid_records,
                    revision.rejected_records,
                    canonical_json(revision.errors),
                    revision.created_at,
                ),
            )
            if not cursor.rowcount:
                return False
            if obs_rows:
                await db.executemany(
                    """
                    INSERT OR IGNORE INTO revision_observations (
                        observation_id, revision_id, source_import_id, source_session_id,
                        node_id, schema_type, schema_version, pik_json, source_kind,
                        source_id, evidence_digest, evidence_location,
                        interpreter_name, interpreter_version, config_json, config_digest,
                        observation_time, interpretation_time, observed_data_json,
                        claim_status, verification_criteria, record_index
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    obs_rows,
                )

            if revision.target_session_id is not None:
                await self._insert_observations(db, revision.target_session_id, observations)
            return True

        if revision.target_session_id is None:
            await self.store.run_write_operation(_op, enforce_open=False)
        else:
            await self.store.persist_offline_batch(
                revision.target_session_id, findings, revision.revision_id, _op
            )

    async def get_reinterpretation_revision(
        self, revision_id: str
    ) -> Optional[ReinterpretationRevision]:
        """Fetch a reinterpretation revision by ID."""
        await self.initialize()
        async with self.store.get_read_conn() as db:
            cursor = await db.execute(
                """
                SELECT revision_id, source_import_id, source_session_id,
                       source_evidence_digest, source_hash_verified,
                       interpreter_name, interpreter_version, schema_version,
                       config_json, config_digest, status, output_digest,
                       target_session_id, valid_records, rejected_records,
                       errors_json, created_at
                FROM reinterpretation_revisions
                WHERE revision_id = ?
                """,
                (revision_id,),
            )
            row = await cursor.fetchone()
        if not row:
            return None
        return ReinterpretationRevision(
            revision_id=row[0],
            source_import_id=row[1],
            source_session_id=row[2],
            source_evidence_digest=row[3],
            source_hash_verified=bool(row[4]),
            interpreter_name=row[5],
            interpreter_version=row[6],
            schema_version=row[7],
            config=json.loads(row[8]),
            config_digest=row[9],
            status=row[10],
            output_digest=row[11],
            target_session_id=row[12],
            valid_records=int(row[13]),
            rejected_records=int(row[14]),
            errors=json.loads(row[15]),
            created_at=row[16],
        )

    async def list_revision_observations(self, revision_id: str) -> List[ProvenanceRecord]:
        """List derived observations belonging to a reinterpretation revision."""
        await self.initialize()
        async with self.store.get_read_conn() as db:
            cursor = await db.execute(
                """
                SELECT observation_id, COALESCE(
                    (SELECT target_session_id FROM reinterpretation_revisions r
                     WHERE r.revision_id = revision_observations.revision_id), source_session_id),
                       node_id, schema_type, schema_version,
                       pik_json, source_kind, source_id, evidence_digest, evidence_location,
                       interpreter_name, interpreter_version, config_json, config_digest,
                       observation_time, interpretation_time, observed_data_json,
                       claim_status, verification_criteria, record_index, revision_id
                FROM revision_observations
                WHERE revision_id = ?
                ORDER BY record_index ASC, observation_id ASC
                """,
                (revision_id,),
            )
            rows = await cursor.fetchall()
        return [
            ProvenanceRecord(
                observation_id=row[0],
                session_id=row[1],
                node_id=row[2],
                schema_type=row[3],
                schema_version=row[4],
                pik=json.loads(row[5]),
                source_kind=row[6],
                source_id=row[7],
                evidence_digest=row[8],
                evidence_location=row[9],
                interpreter_name=row[10],
                interpreter_version=row[11],
                config=json.loads(row[12]),
                config_digest=row[13],
                observation_time=row[14],
                interpretation_time=row[15],
                observed_data=self.store.decode_node_data(row[3], row[16]),
                claim_status=row[17],
                verification_criteria=row[18],
                record_index=int(row[19]),
                revision_id=row[20],
            )
            for row in rows
        ]
