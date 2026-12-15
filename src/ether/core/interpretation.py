"""Decoupled L0-L3 offline interpretation pipeline (#166).

Separates:
- L0: Execution record (what ran and what was captured; mechanism only)
- L1: Structured artifact extraction (bounded parsing + structural validation)
- L2: Declarative field mapping (allowlisted transforms, required/PIK validation)
- L3: Domain interpretation (BaseFinding construction + domain semantics)

Preserves SourceReference attribution on every retained observation and diagnostic,
keeps trust/permission/assurance metadata independent (granting zero execution
authority), and retains valid observations on partial failures.
"""

from __future__ import annotations

import hashlib
import io
import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from pydantic import ValidationError

from ether.common.evidence import (
    DEFAULT_MAX_CAPTURE_BYTES,
    EvidenceManifest,
    load_evidence_manifest,
    read_channel_bytes,
    verify_evidence,
)
from ether.schemas.base import BaseFinding

InterpretationLayer = Literal["L0", "L1", "L2", "L3"]
InterpretationStatus = Literal["complete", "partial", "failed", "empty"]
AllowedTransform = Literal["identity", "strip", "lower", "upper", "int", "float", "bool", "str"]

DEFAULT_MAX_RECORDS = 100_000
DEFAULT_MAX_RECORD_BYTES = 256 * 1024  # 256 KiB per record
DEFAULT_MAX_TOTAL_BYTES = DEFAULT_MAX_CAPTURE_BYTES


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True)
class InterpretationPolicyContext:
    """Independent trust, permission, and assurance metadata for interpretation.

    Interpretation never grants execution authority (grants_execution_authority is always False).
    """

    trust_level: str = "untrusted"
    permission_scope: str = "read_only"
    assurance_level: str = "unverified"
    grants_execution_authority: Literal[False] = False


@dataclass(frozen=True)
class SourceReference:
    """Attributable pointer back to exact captured evidence without polluting entity PIK."""

    action_id: str
    evidence_digest: str
    channel: str
    record_index: int
    line_number: int
    raw_digest: str


@dataclass(frozen=True)
class InterpretationDiagnostic:
    """Structured diagnostic for a record or artifact failure at a specific layer."""

    layer: InterpretationLayer
    code: str
    message: str
    source_ref: Optional[SourceReference] = None


@dataclass(frozen=True)
class L0ExecutionRecord:
    """L0: Pure execution & capture record (no domain interpretation, no execution authority)."""

    action_id: str
    session_id: str
    tool_name: str
    target_ref: str
    exit_code: Optional[int]
    evidence_digest: str
    channel: str
    encoding: str
    complete: bool
    truncated: bool
    redaction_state: str
    timed_out: bool = False
    tarpit_aborted: bool = False
    cancelled: bool = False
    stream_errors: Tuple[str, ...] = ()

    @classmethod
    def from_manifest(
        cls, manifest: EvidenceManifest, *, channel: str = "stdout"
    ) -> L0ExecutionRecord:
        """Construct an L0ExecutionRecord from a verified/loaded EvidenceManifest."""
        return cls(
            action_id=manifest.action_id,
            session_id=manifest.session_id,
            tool_name=manifest.tool,
            target_ref=manifest.target,
            exit_code=manifest.completeness.exit_code,
            evidence_digest=manifest.channel_sha256.get(channel, manifest.artifact_sha256),
            channel=channel,
            encoding=manifest.encoding,
            complete=manifest.completeness.complete,
            truncated=manifest.completeness.truncated,
            redaction_state=manifest.redaction_state,
            timed_out=manifest.completeness.timed_out,
            tarpit_aborted=manifest.completeness.tarpit_aborted,
            cancelled=manifest.completeness.cancelled,
            stream_errors=manifest.completeness.stream_errors,
        )


@dataclass(frozen=True)
class L1Record:
    """L1: Validated structured record extracted from raw evidence."""

    data: Dict[str, Any]
    source_ref: SourceReference


@dataclass(frozen=True)
class L1ExtractionResult:
    """Result of L1 structured artifact extraction."""

    records: Tuple[L1Record, ...]
    diagnostics: Tuple[InterpretationDiagnostic, ...]
    total_lines: int
    resource_truncated: bool = False


class L1ArtifactReader:
    """Bounded, offline L1 reader extracting structured records from raw text."""

    def __init__(
        self,
        *,
        record_format: Literal["jsonl", "kv", "lines"] = "jsonl",
        max_records: int = DEFAULT_MAX_RECORDS,
        max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    ) -> None:
        if max_records <= 0 or max_record_bytes <= 0 or max_total_bytes <= 0:
            raise ValueError("Resource bounds must be positive integers")
        self.record_format = record_format
        self.max_records = max_records
        self.max_record_bytes = max_record_bytes
        self.max_total_bytes = max_total_bytes

    def extract(
        self,
        raw_text: str,
        *,
        action_id: str,
        evidence_digest: str,
        channel: str = "stdout",
    ) -> L1ExtractionResult:
        """Extract L1 records from raw text, retaining valid records on partial failures."""
        records: List[L1Record] = []
        diagnostics: List[InterpretationDiagnostic] = []
        total_bytes = 0
        total_lines = 0
        resource_truncated = False

        for line_number, raw_line in enumerate(io.StringIO(raw_text, newline=None), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            if len(records) + len(diagnostics) >= self.max_records:
                resource_truncated = True
                diagnostics.append(
                    InterpretationDiagnostic(
                        layer="L1",
                        code="L1_MAX_RECORDS_EXCEEDED",
                        message=f"Exceeded max_records={self.max_records}",
                    )
                )
                break

            line_bytes = len(stripped.encode("utf-8", errors="replace"))
            if total_bytes + line_bytes > self.max_total_bytes:
                resource_truncated = True
                diagnostics.append(
                    InterpretationDiagnostic(
                        layer="L1",
                        code="L1_MAX_TOTAL_BYTES_EXCEEDED",
                        message=f"Exceeded max_total_bytes={self.max_total_bytes}",
                    )
                )
                break

            record_index = total_lines
            total_lines += 1
            total_bytes += line_bytes

            source_ref = SourceReference(
                action_id=action_id,
                evidence_digest=evidence_digest,
                channel=channel,
                record_index=record_index,
                line_number=line_number,
                raw_digest=_sha256_text(stripped),
            )

            if line_bytes > self.max_record_bytes:
                diagnostics.append(
                    InterpretationDiagnostic(
                        layer="L1",
                        code="L1_RECORD_TOO_LARGE",
                        message=f"Record byte size {line_bytes} exceeds max_record_bytes={self.max_record_bytes}",
                        source_ref=source_ref,
                    )
                )
                continue

            if self.record_format == "jsonl":
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    diagnostics.append(
                        InterpretationDiagnostic(
                            layer="L1",
                            code="L1_INVALID_JSON",
                            message=f"Malformed JSON record: {exc.msg}",
                            source_ref=source_ref,
                        )
                    )
                    continue
                if not isinstance(parsed, dict):
                    diagnostics.append(
                        InterpretationDiagnostic(
                            layer="L1",
                            code="L1_NON_OBJECT_RECORD",
                            message=f"Expected JSON object, got {type(parsed).__name__}",
                            source_ref=source_ref,
                        )
                    )
                    continue
                records.append(L1Record(data=parsed, source_ref=source_ref))

            elif self.record_format == "kv":
                if "=" not in stripped:
                    diagnostics.append(
                        InterpretationDiagnostic(
                            layer="L1",
                            code="L1_INVALID_KV",
                            message="Expected key=value pairs",
                            source_ref=source_ref,
                        )
                    )
                    continue
                kv_data: Dict[str, Any] = {}
                for token in stripped.split():
                    if "=" in token:
                        k, v = token.split("=", 1)
                        if k:
                            kv_data[k] = v
                if not kv_data:
                    diagnostics.append(
                        InterpretationDiagnostic(
                            layer="L1",
                            code="L1_EMPTY_KV",
                            message="No valid key=value pairs found",
                            source_ref=source_ref,
                        )
                    )
                    continue
                records.append(L1Record(data=kv_data, source_ref=source_ref))

            else:  # "lines"
                records.append(L1Record(data={"raw_line": stripped}, source_ref=source_ref))

        return L1ExtractionResult(
            records=tuple(records),
            diagnostics=tuple(diagnostics),
            total_lines=total_lines,
            resource_truncated=resource_truncated,
        )


def _apply_transform(value: Any, transform: AllowedTransform) -> Any:
    if transform == "identity":
        return value
    if transform == "strip":
        return str(value).strip()
    if transform == "lower":
        return str(value).strip().lower()
    if transform == "upper":
        return str(value).strip().upper()
    if transform == "str":
        return str(value)
    if transform == "int":
        if isinstance(value, bool):
            raise ValueError("Cannot coerce bool to int")
        return int(value)
    if transform == "float":
        if isinstance(value, bool):
            raise ValueError("Cannot coerce bool to float")
        return float(value)
    if transform == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            low = value.strip().lower()
            if low in ("true", "1", "yes"):
                return True
            if low in ("false", "0", "no"):
                return False
        raise ValueError(f"Cannot coerce {value!r} to bool")
    raise ValueError(f"Unsupported transform: {transform}")


@dataclass(frozen=True)
class L2MappingSpec:
    """Bounded declarative mapping specification from L1 fields to schema fields."""

    schema_type: str
    field_map: Dict[str, str]
    pik_fields: Tuple[str, ...]
    required_fields: Tuple[str, ...] = ()
    transforms: Dict[str, AllowedTransform] = field(default_factory=dict)
    static_fields: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class L2MappedRecord:
    """L2: Declaratively mapped record ready for L3 domain interpretation."""

    schema_type: str
    pik: Dict[str, Any]
    data: Dict[str, Any]
    source_ref: SourceReference


@dataclass(frozen=True)
class L2MappingResult:
    """Result of L2 declarative mapping."""

    records: Tuple[L2MappedRecord, ...]
    diagnostics: Tuple[InterpretationDiagnostic, ...]


class L2DeclarativeMapper:
    """Pure declarative mapper translating L1Records into L2MappedRecords."""

    def __init__(self, spec: L2MappingSpec) -> None:
        self.spec = spec

    def map_records(self, l1_records: Tuple[L1Record, ...]) -> L2MappingResult:
        mapped: List[L2MappedRecord] = []
        diagnostics: List[InterpretationDiagnostic] = []

        for rec in l1_records:
            out_data: Dict[str, Any] = dict(self.spec.static_fields)
            failed = False

            for src_key, dst_key in self.spec.field_map.items():
                if src_key not in rec.data:
                    continue
                raw_val = rec.data[src_key]
                transform = self.spec.transforms.get(dst_key, "identity")
                try:
                    out_data[dst_key] = _apply_transform(raw_val, transform)
                except (ValueError, TypeError) as exc:
                    diagnostics.append(
                        InterpretationDiagnostic(
                            layer="L2",
                            code="L2_TRANSFORM_ERROR",
                            message=f"Field '{dst_key}' transform '{transform}' failed: {exc}",
                            source_ref=rec.source_ref,
                        )
                    )
                    failed = True
                    break

            if failed:
                continue

            missing_req = [
                f
                for f in self.spec.required_fields
                if f not in out_data or out_data[f] is None or out_data[f] == ""
            ]
            if missing_req:
                diagnostics.append(
                    InterpretationDiagnostic(
                        layer="L2",
                        code="L2_MISSING_REQUIRED_FIELD",
                        message=f"Missing required field(s): {', '.join(missing_req)}",
                        source_ref=rec.source_ref,
                    )
                )
                continue

            missing_pik = [
                f
                for f in self.spec.pik_fields
                if f not in out_data or out_data[f] is None or out_data[f] == ""
            ]
            if missing_pik:
                diagnostics.append(
                    InterpretationDiagnostic(
                        layer="L2",
                        code="L2_MISSING_PIK_FIELD",
                        message=f"Missing PIK field(s): {', '.join(missing_pik)}",
                        source_ref=rec.source_ref,
                    )
                )
                continue

            pik = {k: out_data[k] for k in self.spec.pik_fields}
            mapped.append(
                L2MappedRecord(
                    schema_type=self.spec.schema_type,
                    pik=pik,
                    data=out_data,
                    source_ref=rec.source_ref,
                )
            )

        return L2MappingResult(records=tuple(mapped), diagnostics=tuple(diagnostics))


@dataclass(frozen=True)
class L3Observation:
    """L3: Interpreted domain finding paired with its attributable SourceReference."""

    finding: BaseFinding
    source_ref: SourceReference
    layer: Literal["L3"] = "L3"


@dataclass(frozen=True)
class InterpretationOutcome:
    """Complete decoupled outcome across L0-L3, keeping process and interpretation independent."""

    l0_record: Optional[L0ExecutionRecord]
    policy_context: InterpretationPolicyContext
    status: InterpretationStatus
    records_total: int
    records_retained: int
    records_failed: int
    observations: Tuple[L3Observation, ...]
    diagnostics: Tuple[InterpretationDiagnostic, ...]
    l1_count: int
    l2_count: int
    l3_count: int
    resource_truncated: bool = False


class L3DomainInterpreter:
    """Offline L3 interpreter converting L2MappedRecords into BaseFinding observations."""

    def __init__(
        self,
        *,
        domain_validator: Optional[Callable[[L2MappedRecord], BaseFinding]] = None,
    ) -> None:
        self.domain_validator = domain_validator

    def interpret_mapped(
        self,
        l2_records: Tuple[L2MappedRecord, ...],
    ) -> Tuple[Tuple[L3Observation, ...], Tuple[InterpretationDiagnostic, ...]]:
        observations: List[L3Observation] = []
        diagnostics: List[InterpretationDiagnostic] = []

        for rec in l2_records:
            try:
                if self.domain_validator is not None:
                    finding = self.domain_validator(rec)
                else:
                    finding = BaseFinding(
                        schema_type=rec.schema_type,
                        pik=dict(rec.pik),
                        data=dict(rec.data),
                    )
                observations.append(L3Observation(finding=finding, source_ref=rec.source_ref))
            except (ValidationError, ValueError, TypeError, KeyError) as exc:
                diagnostics.append(
                    InterpretationDiagnostic(
                        layer="L3",
                        code="L3_DOMAIN_INTERPRETATION_ERROR",
                        message=f"Domain interpretation failed: {exc}",
                        source_ref=rec.source_ref,
                    )
                )

        return tuple(observations), tuple(diagnostics)


def interpret_raw_evidence(
    raw_text: str,
    *,
    action_id: str,
    evidence_digest: str,
    mapping_spec: L2MappingSpec,
    channel: str = "stdout",
    record_format: Literal["jsonl", "kv", "lines"] = "jsonl",
    l0_record: Optional[L0ExecutionRecord] = None,
    policy_context: Optional[InterpretationPolicyContext] = None,
    domain_validator: Optional[Callable[[L2MappedRecord], BaseFinding]] = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> InterpretationOutcome:
    """Run the full offline L1 -> L2 -> L3 interpretation pipeline over raw evidence text."""
    ctx = policy_context or InterpretationPolicyContext()
    reader = L1ArtifactReader(
        record_format=record_format,
        max_records=max_records,
        max_record_bytes=max_record_bytes,
        max_total_bytes=max_total_bytes,
    )
    l1_res = reader.extract(
        raw_text,
        action_id=action_id,
        evidence_digest=evidence_digest,
        channel=channel,
    )
    mapper = L2DeclarativeMapper(mapping_spec)
    l2_res = mapper.map_records(l1_res.records)
    l3_obs, l3_diags = L3DomainInterpreter(domain_validator=domain_validator).interpret_mapped(
        l2_res.records
    )

    all_diags = l1_res.diagnostics + l2_res.diagnostics + l3_diags
    retained = len(l3_obs)
    failed = len(all_diags)
    total = l1_res.total_lines

    if total == 0 and not all_diags:
        status: InterpretationStatus = "empty"
    elif retained > 0 and failed == 0 and not l1_res.resource_truncated:
        status = "complete"
    elif retained > 0:
        status = "partial"
    else:
        status = "failed"

    return InterpretationOutcome(
        l0_record=l0_record,
        policy_context=ctx,
        status=status,
        records_total=total,
        records_retained=retained,
        records_failed=failed,
        observations=l3_obs,
        diagnostics=all_diags,
        l1_count=len(l1_res.records),
        l2_count=len(l2_res.records),
        l3_count=retained,
        resource_truncated=l1_res.resource_truncated,
    )


def interpret_evidence_manifest(
    manifest_path: Path,
    *,
    mapping_spec: L2MappingSpec,
    channel: str = "stdout",
    record_format: Literal["jsonl", "kv", "lines"] = "jsonl",
    policy_context: Optional[InterpretationPolicyContext] = None,
    domain_validator: Optional[Callable[[L2MappedRecord], BaseFinding]] = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> InterpretationOutcome:
    """Verify an EvidenceManifest and interpret a single channel offline without execution."""
    ctx = policy_context or InterpretationPolicyContext()
    verification = verify_evidence(manifest_path)
    if not verification.valid:
        diag = InterpretationDiagnostic(
            layer="L0",
            code="L0_EVIDENCE_ABSENT" if verification.absent else "L0_EVIDENCE_INVALID",
            message="; ".join(verification.errors) or "Evidence verification failed",
        )
        return InterpretationOutcome(
            l0_record=None,
            policy_context=ctx,
            status="failed",
            records_total=0,
            records_retained=0,
            records_failed=1,
            observations=(),
            diagnostics=(diag,),
            l1_count=0,
            l2_count=0,
            l3_count=0,
        )

    manifest = load_evidence_manifest(manifest_path)
    l0 = L0ExecutionRecord.from_manifest(manifest, channel=channel)
    artifact_path = manifest_path.parent / manifest.artifact_file
    raw = read_channel_bytes(artifact_path, channel=channel, max_bytes=max_total_bytes + 1)
    limited = len(raw) > max_total_bytes
    if not limited and hashlib.sha256(raw).hexdigest() != manifest.channel_sha256.get(channel):
        diag = InterpretationDiagnostic(
            layer="L0", code="L0_CHANNEL_INVALID", message="Missing or altered evidence channel"
        )
        return InterpretationOutcome(l0, ctx, "failed", 0, 0, 1, (), (diag,), 0, 0, 0)
    if limited:
        # Never interpret a record sliced by the byte limit.
        raw = raw[:max_total_bytes].rpartition(b"\n")[0]
    raw_text = raw.decode("utf-8", errors="replace")
    had_decode_errors = "\ufffd" in raw_text
    outcome = interpret_raw_evidence(
        raw_text,
        action_id=manifest.action_id,
        evidence_digest=l0.evidence_digest,
        mapping_spec=mapping_spec,
        channel=channel,
        record_format=record_format,
        l0_record=l0,
        policy_context=ctx,
        domain_validator=domain_validator,
        max_records=max_records,
        max_record_bytes=max_record_bytes,
        max_total_bytes=max_total_bytes,
    )
    problems = []
    if limited or not l0.complete or l0.redaction_state == "redacted":
        problems.append(
            InterpretationDiagnostic(
                layer="L0",
                code="L0_INCOMPLETE_INPUT",
                message="Evidence was limited, incomplete or redacted.",
            )
        )
    if had_decode_errors:
        problems.append(
            InterpretationDiagnostic(
                layer="L1",
                code="L1_ENCODING_REPLACEMENT",
                message="Channel contained invalid byte sequences replaced during UTF-8 decoding",
            )
        )
    if problems:
        return replace(
            outcome,
            status="partial" if outcome.records_retained else "failed",
            diagnostics=tuple(problems) + outcome.diagnostics,
            resource_truncated=outcome.resource_truncated or limited or l0.truncated,
        )
    return outcome
