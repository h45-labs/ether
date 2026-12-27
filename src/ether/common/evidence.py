"""Attributable evidence capture, bounded buffering, and tamper-evident verification (#165).

Distinguishes exact parser inputs (per-channel raw byte frames in capture order) from
human-readable display logs (LogSpooler), enforces bounded memory/disk capture,
applies default secret redaction, and rejects missing or tampered artifacts.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import json
import logging
import os
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Literal, Optional, Tuple
from uuid import UUID

from ether import paths
from ether.common.secure_memory import DEFAULT_SENSITIVE_KEYS, sanitize_text_secrets

logger = logging.getLogger(__name__)

EvidenceChannel = Literal["stdout", "stderr", "artifact"]
RedactionState = Literal["clean", "redacted", "unredacted"]
RetentionClass = Literal["ephemeral", "session", "forensic", "archived"]
GovernanceArtifactClass = Literal["evidence", "revisions", "findings", "audit_metadata"]

DEFAULT_MAX_CAPTURE_BYTES = 16 * 1024 * 1024  # 16 MiB per action artifact
DEFAULT_MAX_BUFFER_BYTES = 2 * 1024 * 1024  # 2 MiB in-memory ring buffer
DEFAULT_MAX_BUFFER_FRAMES = 4096

_SENSITIVE_KEY_SUBSTRINGS: Tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "ssh_key",
    "credential",
    "authorization",
    "bearer",
    "cookie",
)


@dataclass(frozen=True)
class RetentionClassPolicy:
    """Explicit retention and expiry rules for an evidence retention class (#173)."""

    retention_class: RetentionClass
    ttl_days: Optional[int]
    allow_expiry: bool
    preserve_audit_metadata: bool
    preserve_provenance: bool
    description: str


RETENTION_POLICIES: Dict[str, RetentionClassPolicy] = {
    "ephemeral": RetentionClassPolicy(
        retention_class="ephemeral",
        ttl_days=1,
        allow_expiry=True,
        preserve_audit_metadata=True,
        preserve_provenance=True,
        description="Transient evidence eligible for authorized expiry after 1 day.",
    ),
    "session": RetentionClassPolicy(
        retention_class="session",
        ttl_days=30,
        allow_expiry=True,
        preserve_audit_metadata=True,
        preserve_provenance=True,
        description="Standard session evidence eligible for authorized expiry after 30 days.",
    ),
    "forensic": RetentionClassPolicy(
        retention_class="forensic",
        ttl_days=365,
        allow_expiry=True,
        preserve_audit_metadata=True,
        preserve_provenance=True,
        description="Long-lived forensic evidence eligible for authorized expiry after 365 days.",
    ),
    "archived": RetentionClassPolicy(
        retention_class="archived",
        ttl_days=None,
        allow_expiry=False,
        preserve_audit_metadata=True,
        preserve_provenance=True,
        description="Indefinitely archived evidence; never eligible for expiry.",
    ),
}

GOVERNANCE_POLICIES: Dict[GovernanceArtifactClass, Dict[str, Any]] = {
    "evidence": {
        "auto_delete": False,
        "requires_closed_session": True,
        "requires_explicit_auth": True,
        "preserves_manifest_and_tombstone": True,
        "description": "Raw captured evidence payloads governed by RetentionClassPolicy.",
    },
    "revisions": {
        "auto_delete": False,
        "expirable": False,
        "description": "Reinterpretation revisions are preserved independently of raw evidence expiry.",
    },
    "findings": {
        "auto_delete": False,
        "expirable": False,
        "description": "Normalized graph findings remain sealed in session storage.",
    },
    "audit_metadata": {
        "auto_delete": False,
        "expirable": False,
        "description": "Audit logs, manifests, and expiry tombstones are retained indefinitely.",
    },
}


@dataclass(frozen=True)
class RetentionEvaluation:
    """Clock-evaluated retention state for a single evidence manifest (#173)."""

    action_id: str
    session_id: str
    retention_class: str
    completed_at: str
    retain_until: Optional[str]
    evaluated_at: str
    policy_known: bool
    allow_expiry: bool
    expired: bool
    seconds_remaining: Optional[float]
    status: Literal["active", "expired", "archived", "unknown_policy", "invalid_timestamp"]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def get_retention_policy(retention_class: str) -> Optional[RetentionClassPolicy]:
    """Return the RetentionClassPolicy for a retention class, or None if unknown."""
    return RETENTION_POLICIES.get(retention_class)


def _normalize_utc(dt: Optional[datetime] = None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_utc(raw: str) -> datetime:
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def evaluate_manifest_retention(
    manifest: EvidenceManifest, *, now: Optional[datetime] = None
) -> RetentionEvaluation:
    """Evaluate a manifest's retention window against an explicit or current UTC clock."""
    current = _normalize_utc(now)
    policy = get_retention_policy(manifest.retention_class)
    if policy is None:
        return RetentionEvaluation(
            action_id=manifest.action_id,
            session_id=manifest.session_id,
            retention_class=manifest.retention_class,
            completed_at=manifest.completed_at,
            retain_until=manifest.retain_until,
            evaluated_at=current.isoformat(),
            policy_known=False,
            allow_expiry=False,
            expired=False,
            seconds_remaining=None,
            status="unknown_policy",
        )

    if not policy.allow_expiry or manifest.retain_until is None:
        return RetentionEvaluation(
            action_id=manifest.action_id,
            session_id=manifest.session_id,
            retention_class=manifest.retention_class,
            completed_at=manifest.completed_at,
            retain_until=manifest.retain_until,
            evaluated_at=current.isoformat(),
            policy_known=True,
            allow_expiry=policy.allow_expiry,
            expired=False,
            seconds_remaining=None,
            status="archived" if not policy.allow_expiry else "invalid_timestamp",
        )

    try:
        retain_dt = _parse_iso_utc(manifest.retain_until)
    except ValueError:
        return RetentionEvaluation(
            action_id=manifest.action_id,
            session_id=manifest.session_id,
            retention_class=manifest.retention_class,
            completed_at=manifest.completed_at,
            retain_until=manifest.retain_until,
            evaluated_at=current.isoformat(),
            policy_known=True,
            allow_expiry=False,
            expired=False,
            seconds_remaining=None,
            status="invalid_timestamp",
        )

    remaining = (retain_dt - current).total_seconds()
    is_expired = remaining <= 0.0
    return RetentionEvaluation(
        action_id=manifest.action_id,
        session_id=manifest.session_id,
        retention_class=manifest.retention_class,
        completed_at=manifest.completed_at,
        retain_until=manifest.retain_until,
        evaluated_at=current.isoformat(),
        policy_known=True,
        allow_expiry=policy.allow_expiry,
        expired=is_expired,
        seconds_remaining=remaining,
        status="expired" if is_expired else "active",
    )


def redact_mapping_secrets(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and secret patterns in structured data."""
    if _depth > 32:
        return "[REDACTED_DEPTH]"
    if isinstance(value, dict):
        redacted: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lowered = key_str.lower()
            if lowered in DEFAULT_SENSITIVE_KEYS or any(
                sub in lowered for sub in _SENSITIVE_KEY_SUBSTRINGS
            ):
                redacted[key_str] = "[REDACTED]"
            else:
                redacted[key_str] = redact_mapping_secrets(v, _depth=_depth + 1)
        return redacted
    if isinstance(value, list):
        return [redact_mapping_secrets(item, _depth=_depth + 1) for item in value]
    if isinstance(value, tuple):
        return [redact_mapping_secrets(item, _depth=_depth + 1) for item in value]
    if isinstance(value, str):
        return sanitize_text_secrets(value)
    return value


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_file_sha256(file_path: Path) -> str:
    if not file_path.is_file():
        raise FileNotFoundError(f"Evidence file does not exist: {file_path}")
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_json(data: Dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass(frozen=True)
class EvidenceFrame:
    """Single captured evidence frame preserving channel, order, time, encoding, and digest."""

    seq: int
    channel: str
    captured_at: str
    encoding: str
    byte_length: int
    payload_b64: str
    sha256: str
    redaction_state: str
    had_encoding_errors: bool = False

    def decode_bytes(self) -> bytes:
        """Decode the base64-encoded payload back to exact bytes."""
        return base64.b64decode(self.payload_b64.encode("ascii"), validate=True)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceFrame:
        return cls(
            seq=int(data["seq"]),
            channel=str(data["channel"]),
            captured_at=str(data["captured_at"]),
            encoding=str(data["encoding"]),
            byte_length=int(data["byte_length"]),
            payload_b64=str(data["payload_b64"]),
            sha256=str(data["sha256"]),
            redaction_state=str(data["redaction_state"]),
            had_encoding_errors=bool(data.get("had_encoding_errors", False)),
        )


@dataclass(frozen=True)
class EvidenceCompleteness:
    """Completeness and truncation accounting for captured evidence."""

    complete: bool
    truncated: bool
    bytes_captured: int
    bytes_dropped: int
    frames_captured: int
    frames_dropped: int
    timed_out: bool = False
    tarpit_aborted: bool = False
    cancelled: bool = False
    stream_errors: Tuple[str, ...] = ()
    exit_code: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["stream_errors"] = list(self.stream_errors)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceCompleteness:
        return cls(
            complete=bool(data["complete"]),
            truncated=bool(data["truncated"]),
            bytes_captured=int(data["bytes_captured"]),
            bytes_dropped=int(data["bytes_dropped"]),
            frames_captured=int(data["frames_captured"]),
            frames_dropped=int(data["frames_dropped"]),
            timed_out=bool(data.get("timed_out", False)),
            tarpit_aborted=bool(data.get("tarpit_aborted", False)),
            cancelled=bool(data.get("cancelled", False)),
            stream_errors=tuple(str(x) for x in data.get("stream_errors", ())),
            exit_code=data.get("exit_code"),
        )


@dataclass(frozen=True)
class EvidenceManifest:
    """Tamper-evident manifest describing an attributable captured evidence artifact."""

    schema_version: str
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
    channels: Tuple[str, ...]
    artifact_file: str
    artifact_sha256: str
    artifact_byte_size: int
    channel_sha256: Dict[str, str]
    completeness: EvidenceCompleteness
    manifest_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "action_id": self.action_id,
            "session_id": self.session_id,
            "tool": self.tool,
            "target": self.target,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "encoding": self.encoding,
            "retention_class": self.retention_class,
            "retain_until": self.retain_until,
            "redaction_state": self.redaction_state,
            "channels": list(self.channels),
            "artifact_file": self.artifact_file,
            "artifact_sha256": self.artifact_sha256,
            "artifact_byte_size": self.artifact_byte_size,
            "channel_sha256": dict(self.channel_sha256),
            "completeness": self.completeness.to_dict(),
            "manifest_sha256": self.manifest_sha256,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> EvidenceManifest:
        return cls(
            schema_version=str(data.get("schema_version", "1.0")),
            action_id=str(data["action_id"]),
            session_id=str(data["session_id"]),
            tool=str(data["tool"]),
            target=str(data["target"]),
            started_at=str(data["started_at"]),
            completed_at=str(data["completed_at"]),
            encoding=str(data["encoding"]),
            retention_class=str(data["retention_class"]),
            retain_until=data.get("retain_until"),
            redaction_state=str(data["redaction_state"]),
            channels=tuple(str(c) for c in data.get("channels", ())),
            artifact_file=str(data["artifact_file"]),
            artifact_sha256=str(data["artifact_sha256"]),
            artifact_byte_size=int(data["artifact_byte_size"]),
            channel_sha256={str(k): str(v) for k, v in data.get("channel_sha256", {}).items()},
            completeness=EvidenceCompleteness.from_dict(data["completeness"]),
            manifest_sha256=str(data["manifest_sha256"]),
        )


@dataclass(frozen=True)
class EvidenceVerificationResult:
    """Outcome of verifying an evidence manifest and its artifact file."""

    valid: bool
    absent: bool
    manifest_valid: bool
    artifact_hash_valid: bool
    frames_valid: bool
    frame_count: int
    errors: Tuple[str, ...] = ()


class BoundedEvidenceBuffer:
    """In-memory ring buffer of EvidenceFrame items bounded by both byte size and frame count."""

    def __init__(
        self,
        max_bytes: int = DEFAULT_MAX_BUFFER_BYTES,
        max_frames: int = DEFAULT_MAX_BUFFER_FRAMES,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if max_frames <= 0:
            raise ValueError("max_frames must be positive")
        self.max_bytes = max_bytes
        self.max_frames = max_frames
        self._frames: Deque[EvidenceFrame] = deque()
        self._current_bytes: int = 0
        self._evicted_frames: int = 0
        self._evicted_bytes: int = 0

    @property
    def current_bytes(self) -> int:
        return self._current_bytes

    @property
    def evicted_frames(self) -> int:
        return self._evicted_frames

    @property
    def evicted_bytes(self) -> int:
        return self._evicted_bytes

    def append(self, frame: EvidenceFrame) -> bool:
        """Append a frame, evicting oldest frames to stay within bounds.

        Returns False if the single frame itself exceeds max_bytes and cannot be buffered.
        """
        if frame.byte_length > self.max_bytes:
            self._evicted_frames += 1
            self._evicted_bytes += frame.byte_length
            return False

        while self._frames and (
            len(self._frames) >= self.max_frames
            or (self._current_bytes + frame.byte_length) > self.max_bytes
        ):
            oldest = self._frames.popleft()
            self._current_bytes -= oldest.byte_length
            self._evicted_frames += 1
            self._evicted_bytes += oldest.byte_length

        self._frames.append(frame)
        self._current_bytes += frame.byte_length
        return True

    def snapshot(self, channel: Optional[str] = None) -> List[EvidenceFrame]:
        """Return buffered frames in capture order, optionally filtered by channel."""
        if channel is None:
            return list(self._frames)
        return [f for f in self._frames if f.channel == channel]

    def clear(self) -> None:
        self._frames.clear()
        self._current_bytes = 0


def validate_session_id(session_id: str) -> str:
    """Validate that session_id is a single safe path segment."""
    if (
        not session_id
        or session_id in {".", ".."}
        or "/" in session_id
        or "\\" in session_id
        or Path(session_id).name != session_id
    ):
        raise ValueError("Invalid evidence session")
    return session_id


def resolve_session_evidence_dir(session_id: str, data_dir: Optional[str] = None) -> Path:
    """Resolve the evidence directory path for a session without creating directories.

    Rejects symlinked session or evidence directories.
    """
    validate_session_id(session_id)
    # Read-only discovery must not create state before scope checks.
    if data_dir is None:
        default = os.environ.get(paths.ENV_DATA_DIR) or f"~/{paths.DEFAULT_DATA_DIR_NAME}"
        data_dir = os.path.abspath(os.path.expanduser(default))
    base = Path(data_dir) / "logs"
    sessions_dir = base / "sessions"
    session_dir = sessions_dir / session_id
    evidence_dir = session_dir / "evidence"
    for candidate in (base, sessions_dir, session_dir, evidence_dir):
        if candidate.is_symlink():
            raise ValueError(f"Unsafe symlinked evidence directory component: {candidate}")
    return evidence_dir


def get_session_evidence_dir(session_id: str, data_dir: Optional[str] = None) -> Path:
    """Return (and create with 0o700) the evidence directory for a session."""
    evidence_dir = resolve_session_evidence_dir(session_id, data_dir=data_dir)
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if evidence_dir.is_symlink():
        raise ValueError("Unsafe symlinked evidence directory")
    return evidence_dir


def discover_session_manifests(
    session_id: str,
    *,
    data_dir: Optional[str] = None,
    evidence_dir: Optional[Path] = None,
) -> Tuple[List[Path], List[str]]:
    """Safely discover *.evidence.manifest.json files for a session without creating dirs.

    Returns (manifest_paths, errors). Symlinked directories or manifest files are rejected.
    """
    validate_session_id(session_id)
    errors: List[str] = []
    if evidence_dir is not None:
        target_dir = Path(evidence_dir)
        if target_dir.is_symlink():
            return [], [f"Unsafe symlinked evidence directory: {target_dir}"]
    else:
        try:
            target_dir = resolve_session_evidence_dir(session_id, data_dir=data_dir)
        except ValueError as exc:
            return [], [str(exc)]

    if not target_dir.exists():
        return [], []
    if not target_dir.is_dir():
        return [], [f"Evidence path is not a directory: {target_dir}"]

    manifests: List[Path] = []
    for entry in sorted(target_dir.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".evidence.manifest.json"):
            continue
        if entry.is_symlink():
            errors.append(f"Refusing symlinked evidence manifest: {entry.name}")
            continue
        if not entry.is_file():
            errors.append(f"Invalid non-file evidence manifest: {entry.name}")
            continue
        manifests.append(entry)
    return manifests, errors


class EvidenceCaptureWriter:
    """Captures exact channel-separated raw evidence before interpretation (#165).

    Unlike LogSpooler (which strips ANSI, collapses \\r, mixes streams, and injects
    display headers/footers), EvidenceCaptureWriter records exact per-channel byte frames
    in capture order with digests, encoding, redaction state, retention, and bounded size.
    """

    def __init__(
        self,
        *,
        session_id: str,
        action_id: str,
        tool: str,
        target: str,
        evidence_dir: Optional[Path] = None,
        data_dir: Optional[str] = None,
        encoding: str = "utf-8",
        retention_class: RetentionClass = "session",
        redact_secrets: bool = True,
        max_capture_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
        max_buffer_bytes: int = DEFAULT_MAX_BUFFER_BYTES,
        max_buffer_frames: int = DEFAULT_MAX_BUFFER_FRAMES,
    ) -> None:
        if max_capture_bytes <= 0:
            raise ValueError("max_capture_bytes must be positive")
        self.session_id = str(session_id)
        self.action_id = str(action_id)
        self.tool = str(tool)
        self.target = "[withheld]" if redact_secrets else str(target)
        self.encoding = encoding
        self.retention_class = retention_class
        self.redact_secrets = redact_secrets
        self.max_capture_bytes = max_capture_bytes

        self.evidence_dir = (
            Path(evidence_dir)
            if evidence_dir is not None
            else get_session_evidence_dir(self.session_id, data_dir=data_dir)
        )
        self.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        safe_action = "".join(
            ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in self.action_id
        )
        self.artifact_path = self.evidence_dir / f"{safe_action}.evidence.jsonl"
        self.manifest_path = self.evidence_dir / f"{safe_action}.evidence.manifest.json"

        self._started_at = _utc_now_iso()
        self._seq = 0
        self._bytes_captured = 0
        self._bytes_dropped = 0
        self._frames_captured = 0
        self._frames_dropped = 0
        self._truncated = False
        self._any_redacted = False
        self._any_encoding_errors = False
        self._channels_seen: List[str] = []
        self._channel_hashers: Dict[str, Any] = {}
        self._decoders: Dict[str, codecs.IncrementalDecoder] = {}
        self._buffer = BoundedEvidenceBuffer(
            max_bytes=max_buffer_bytes, max_frames=max_buffer_frames
        )
        self._closed = False
        self._finalized_manifest: Optional[EvidenceManifest] = None

        # Never truncate an earlier action or follow a pre-existing symlink.
        if self.evidence_dir.is_symlink() or self.manifest_path.exists():
            raise FileExistsError("Unsafe or occupied evidence directory")
        fd = os.open(self.artifact_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._file = os.fdopen(fd, "w", encoding="utf-8")
        self._pending: dict[EvidenceChannel, bytes] = {}
        self._discarding: set[EvidenceChannel] = set()

    def record_stream(self, channel: EvidenceChannel, chunk: bytes) -> None:
        """Redact complete records, even if a secret spans transport reads."""
        if not self.redact_secrets:
            self.record_bytes(channel, chunk)
            return
        if channel in self._discarding:
            discarded, separator, chunk = chunk.partition(b"\n")
            self._bytes_dropped += len(discarded) + len(separator)
            if not separator:
                return
            self._discarding.remove(channel)
        pending = self._pending.pop(channel, b"") + chunk
        complete, separator, tail = pending.rpartition(b"\n")
        if separator:
            self.record_bytes(channel, complete + separator)
        if len(tail) > 256 * 1024:
            self._bytes_dropped += len(tail)
            self._frames_dropped += 1
            self._truncated = True
            self._discarding.add(channel)
        elif tail:
            self._pending[channel] = tail

    @property
    def buffer(self) -> BoundedEvidenceBuffer:
        return self._buffer

    @property
    def bytes_captured(self) -> int:
        return self._bytes_captured

    @property
    def bytes_dropped(self) -> int:
        return self._bytes_dropped

    @property
    def truncated(self) -> bool:
        return self._truncated

    def _get_decoder(self, channel: str) -> codecs.IncrementalDecoder:
        decoder = self._decoders.get(channel)
        if decoder is None:
            decoder = codecs.getincrementaldecoder(self.encoding)(errors="replace")
            self._decoders[channel] = decoder
        return decoder

    def record_bytes(self, channel: EvidenceChannel, data: bytes) -> Optional[EvidenceFrame]:
        """Record a raw byte chunk on a specific channel in capture order."""
        if self._closed:
            raise RuntimeError("Cannot record evidence after EvidenceCaptureWriter is closed")
        if not data:
            return None

        if channel not in self._channels_seen:
            self._channels_seen.append(channel)
        if channel not in self._channel_hashers:
            self._channel_hashers[channel] = hashlib.sha256()

        decoder = self._get_decoder(channel)
        decoded_text = decoder.decode(data, final=False)
        had_errors = "\ufffd" in decoded_text
        if had_errors:
            self._any_encoding_errors = True

        payload_bytes = data
        frame_redaction: RedactionState = "unredacted"
        if self.redact_secrets:
            sanitized = sanitize_text_secrets(decoded_text)
            if sanitized != decoded_text:
                payload_bytes = sanitized.encode(self.encoding, errors="replace")
                frame_redaction = "redacted"
                self._any_redacted = True
            else:
                frame_redaction = "clean"

        remaining = self.max_capture_bytes - self._bytes_captured
        if remaining <= 0 or self._frames_captured >= 65536:
            self._truncated = True
            self._bytes_dropped += len(payload_bytes)
            self._frames_dropped += 1
            return None

        if len(payload_bytes) > remaining:
            self._truncated = True
            self._bytes_dropped += len(payload_bytes) - remaining
            payload_bytes = payload_bytes[:remaining]

        seq = self._seq
        self._seq += 1
        frame = EvidenceFrame(
            seq=seq,
            channel=channel,
            captured_at=_utc_now_iso(),
            encoding=f"{self.encoding}-replaced" if had_errors else self.encoding,
            byte_length=len(payload_bytes),
            payload_b64=base64.b64encode(payload_bytes).decode("ascii"),
            sha256=_compute_bytes_sha256(payload_bytes),
            redaction_state=frame_redaction,
            had_encoding_errors=had_errors,
        )

        self._channel_hashers[channel].update(payload_bytes)
        self._bytes_captured += len(payload_bytes)
        self._frames_captured += 1
        self._buffer.append(frame)

        self._file.write(_canonical_json(frame.to_dict()) + "\n")
        return frame

    def record_text(self, channel: EvidenceChannel, text: str) -> Optional[EvidenceFrame]:
        """Record a text chunk on a specific channel by encoding with the configured encoding."""
        if not text:
            return None
        return self.record_bytes(channel, text.encode(self.encoding, errors="replace"))

    def finalize(
        self,
        *,
        exit_code: Optional[int] = None,
        timed_out: bool = False,
        tarpit_aborted: bool = False,
        cancelled: bool = False,
        stream_errors: Tuple[str, ...] = (),
    ) -> EvidenceManifest:
        """Flush and close the artifact file, compute digests, and write the manifest."""
        if self._finalized_manifest is not None:
            return self._finalized_manifest

        if not self._closed:
            for channel, pending in self._pending.items():
                self.record_bytes(channel, pending)
            self._pending.clear()
            for decoder in self._decoders.values():
                tail = decoder.decode(b"", final=True)
                if "\ufffd" in tail:
                    self._any_encoding_errors = True
            self._file.flush()
            self._file.close()
            self._closed = True

        artifact_sha256 = _compute_file_sha256(self.artifact_path)
        artifact_byte_size = self.artifact_path.stat().st_size

        is_complete = (
            not self._truncated
            and not timed_out
            and not tarpit_aborted
            and not cancelled
            and not stream_errors
        )
        completeness = EvidenceCompleteness(
            complete=is_complete,
            truncated=self._truncated,
            bytes_captured=self._bytes_captured,
            bytes_dropped=self._bytes_dropped,
            frames_captured=self._frames_captured,
            frames_dropped=self._frames_dropped,
            timed_out=timed_out,
            tarpit_aborted=tarpit_aborted,
            cancelled=cancelled,
            stream_errors=tuple(stream_errors),
            exit_code=exit_code,
        )

        if not self.redact_secrets:
            overall_redaction = "unredacted"
        elif self._any_redacted:
            overall_redaction = "redacted"
        else:
            overall_redaction = "clean"

        completed_at = _utc_now_iso()
        policy = get_retention_policy(self.retention_class)
        retention_days = policy.ttl_days if policy else None
        retain_until = (
            (datetime.now(timezone.utc) + timedelta(days=retention_days)).isoformat()
            if retention_days is not None
            else None
        )

        channel_digests = {ch: hasher.hexdigest() for ch, hasher in self._channel_hashers.items()}
        encoding_label = f"{self.encoding}-replaced" if self._any_encoding_errors else self.encoding

        body = {
            "schema_version": "1.0",
            "action_id": self.action_id,
            "session_id": self.session_id,
            "tool": self.tool,
            "target": self.target,
            "started_at": self._started_at,
            "completed_at": completed_at,
            "encoding": encoding_label,
            "retention_class": self.retention_class,
            "retain_until": retain_until,
            "redaction_state": overall_redaction,
            "channels": list(self._channels_seen),
            "artifact_file": self.artifact_path.name,
            "artifact_sha256": artifact_sha256,
            "artifact_byte_size": artifact_byte_size,
            "channel_sha256": channel_digests,
            "completeness": completeness.to_dict(),
        }
        manifest_sha256 = _compute_bytes_sha256(_canonical_json(body).encode("utf-8"))
        body["manifest_sha256"] = manifest_sha256

        manifest = EvidenceManifest.from_dict(body)
        paths.atomic_create_file(
            str(self.manifest_path), _canonical_json(manifest.to_dict()) + "\n"
        )

        self._finalized_manifest = manifest
        return manifest


def load_evidence_manifest(manifest_path: Path) -> EvidenceManifest:
    """Load an EvidenceManifest from disk."""
    if manifest_path.is_symlink() or manifest_path.stat().st_size > 1024 * 1024:
        raise ValueError("Invalid evidence manifest")
    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return EvidenceManifest.from_dict(data)


def verify_evidence(
    manifest_path: Path,
    artifact_path: Optional[Path] = None,
    *,
    expected_session_id: Optional[str] = None,
) -> EvidenceVerificationResult:
    """Verify an evidence manifest and its artifact file against tamper and absence.

    A missing manifest or missing artifact NEVER verifies successfully (absent=True, valid=False).
    """
    if manifest_path.is_symlink() or manifest_path.parent.is_symlink():
        return EvidenceVerificationResult(
            valid=False,
            absent=False,
            manifest_valid=False,
            artifact_hash_valid=False,
            frames_valid=False,
            frame_count=0,
            errors=(f"Refusing symlinked evidence manifest: {manifest_path}",),
        )

    if not manifest_path.is_file():
        return EvidenceVerificationResult(
            valid=False,
            absent=True,
            manifest_valid=False,
            artifact_hash_valid=False,
            frames_valid=False,
            frame_count=0,
            errors=(f"Missing evidence manifest: {manifest_path}",),
        )

    try:
        manifest = load_evidence_manifest(manifest_path)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return EvidenceVerificationResult(
            valid=False,
            absent=False,
            manifest_valid=False,
            artifact_hash_valid=False,
            frames_valid=False,
            frame_count=0,
            errors=(f"Corrupt evidence manifest: {exc}",),
        )

    return _verify_loaded_manifest(manifest_path, manifest, artifact_path, expected_session_id)


def recover_evidence_manifest(
    session_id: str, action_id: str, data_dir: Optional[str]
) -> Optional[EvidenceManifest]:
    """Read one authorized, retained manifest and verify the same snapshot we return."""

    key = str(UUID(action_id))
    folder = resolve_session_evidence_dir(session_id, data_dir)
    path = folder / f"{key}.evidence.manifest.json"
    artifact = folder / f"{key}.evidence.jsonl"
    if path.is_symlink() or artifact.is_symlink():
        raise ValueError("Evidence integrity check failed")
    if not path.is_file():
        return None
    try:
        manifest = load_evidence_manifest(path)
        if manifest.action_id != key or manifest.session_id != session_id:
            raise ValueError("Evidence identity mismatch")
        verification = _verify_loaded_manifest(path, manifest, artifact, session_id)
        if not verification.manifest_valid:
            raise ValueError("Invalid manifest")
        retention = evaluate_manifest_retention(manifest)
    except FileNotFoundError:
        return None
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as exc:
        raise ValueError("Evidence integrity check failed") from exc
    if verification.absent or retention.expired:
        return None
    if not verification.valid or retention.status not in {"active", "archived"}:
        raise ValueError("Evidence integrity check failed")
    return manifest


def _verify_loaded_manifest(
    manifest_path: Path,
    manifest: EvidenceManifest,
    artifact_path: Optional[Path],
    expected_session_id: Optional[str],
) -> EvidenceVerificationResult:
    errors: List[str] = []
    manifest_dict = manifest.to_dict()
    recorded_manifest_sha = manifest_dict.pop("manifest_sha256", "")
    recomputed_manifest_sha = _compute_bytes_sha256(_canonical_json(manifest_dict).encode("utf-8"))
    manifest_valid = recorded_manifest_sha == recomputed_manifest_sha
    if not manifest_valid:
        errors.append("Manifest digest mismatch")

    if expected_session_id is not None and manifest.session_id != expected_session_id:
        errors.append(
            f"Manifest session_id mismatch: expected '{expected_session_id}', got '{manifest.session_id}'"
        )
        return EvidenceVerificationResult(
            valid=False,
            absent=False,
            manifest_valid=False,
            artifact_hash_valid=False,
            frames_valid=False,
            frame_count=0,
            errors=tuple(errors),
        )

    resolved_artifact = (
        artifact_path
        if artifact_path is not None
        else manifest_path.parent / Path(manifest.artifact_file).name
    )
    if resolved_artifact.name != manifest.artifact_file:
        errors.append("Artifact filename mismatch")
        return EvidenceVerificationResult(
            valid=False,
            absent=False,
            manifest_valid=manifest_valid,
            artifact_hash_valid=False,
            frames_valid=False,
            frame_count=0,
            errors=tuple(errors),
        )

    if resolved_artifact.is_symlink() or not resolved_artifact.is_file():
        errors.append(f"Missing evidence artifact: {resolved_artifact}")
        return EvidenceVerificationResult(
            valid=False,
            absent=True,
            manifest_valid=manifest_valid,
            artifact_hash_valid=False,
            frames_valid=False,
            frame_count=0,
            errors=tuple(errors),
        )

    actual_size = resolved_artifact.stat().st_size
    if actual_size > 64 * 1024 * 1024 or actual_size != manifest.artifact_byte_size:
        return EvidenceVerificationResult(
            False, False, manifest_valid, False, False, 0, ("Artifact size mismatch",)
        )
    actual_sha = _compute_file_sha256(resolved_artifact)
    artifact_hash_valid = (
        actual_sha == manifest.artifact_sha256 and actual_size == manifest.artifact_byte_size
    )
    if not artifact_hash_valid:
        errors.append("Artifact hash or byte size mismatch")

    frames_valid = True
    frame_count = 0
    expected_seq = 0
    channel_hashers: Dict[str, Any] = {}

    try:
        with open(resolved_artifact, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                frame = EvidenceFrame.from_dict(json.loads(stripped))
                frame_bytes = frame.decode_bytes()
                if len(frame_bytes) != frame.byte_length:
                    frames_valid = False
                    errors.append(f"Frame {line_num} byte_length mismatch")
                if _compute_bytes_sha256(frame_bytes) != frame.sha256:
                    frames_valid = False
                    errors.append(f"Frame {line_num} sha256 mismatch")
                if frame.seq != expected_seq:
                    frames_valid = False
                    errors.append(
                        f"Frame {line_num} sequence gap: expected {expected_seq}, got {frame.seq}"
                    )
                expected_seq = frame.seq + 1
                channel_hashers.setdefault(frame.channel, hashlib.sha256()).update(frame_bytes)
                frame_count += 1
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        frames_valid = False
        errors.append(f"Frame parse error: {exc}")

    if set(channel_hashers) != set(manifest.channel_sha256):
        frames_valid = False
        errors.append("Channel inventory mismatch")
    for ch, expected_ch_sha in manifest.channel_sha256.items():
        actual_ch_sha = channel_hashers[ch].hexdigest() if ch in channel_hashers else ""
        if actual_ch_sha != expected_ch_sha:
            frames_valid = False
            errors.append(f"Channel '{ch}' digest mismatch")

    if frame_count != manifest.completeness.frames_captured:
        frames_valid = False
        errors.append(
            f"Captured frame count mismatch: expected {manifest.completeness.frames_captured}, got {frame_count}"
        )

    return EvidenceVerificationResult(
        valid=manifest_valid and artifact_hash_valid and frames_valid,
        absent=False,
        manifest_valid=manifest_valid,
        artifact_hash_valid=artifact_hash_valid,
        frames_valid=frames_valid,
        frame_count=frame_count,
        errors=tuple(errors),
    )


def read_channel_bytes(
    artifact_path: Path,
    channel: str = "stdout",
    max_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> bytes:
    """Reconstruct exact captured bytes for a single channel from an evidence artifact."""
    if artifact_path.is_symlink():
        raise ValueError(f"Refusing symlinked evidence artifact: {artifact_path}")
    if not artifact_path.is_file():
        raise FileNotFoundError(f"Evidence artifact not found: {artifact_path}")

    chunks: List[bytes] = []
    total = 0
    with open(artifact_path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            frame = EvidenceFrame.from_dict(json.loads(stripped))
            if frame.channel != channel:
                continue
            raw = frame.decode_bytes()
            if total + len(raw) > max_bytes:
                remaining = max_bytes - total
                if remaining > 0:
                    chunks.append(raw[:remaining])
                break
            chunks.append(raw)
            total += len(raw)
    return b"".join(chunks)


def read_channel_text(
    artifact_path: Path,
    channel: str = "stdout",
    encoding: str = "utf-8",
    errors: str = "replace",
    max_bytes: int = DEFAULT_MAX_CAPTURE_BYTES,
) -> Tuple[str, bool]:
    """Incrementally decode a single channel's exact bytes across frame boundaries.

    Preserves multi-byte UTF-8 sequences split across chunks and returns (text, had_errors).
    """
    if artifact_path.is_symlink():
        raise ValueError(f"Refusing symlinked evidence artifact: {artifact_path}")
    if not artifact_path.is_file():
        raise FileNotFoundError(f"Evidence artifact not found: {artifact_path}")

    decoder = codecs.getincrementaldecoder(encoding)(errors=errors)
    parts: List[str] = []
    total = 0
    had_errors = False

    with open(artifact_path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            frame = EvidenceFrame.from_dict(json.loads(stripped))
            if frame.channel != channel:
                continue
            raw = frame.decode_bytes()
            if total + len(raw) > max_bytes:
                remaining = max_bytes - total
                if remaining > 0:
                    piece = decoder.decode(raw[:remaining], final=False)
                    if "\ufffd" in piece:
                        had_errors = True
                    parts.append(piece)
                break
            piece = decoder.decode(raw, final=False)
            if "\ufffd" in piece:
                had_errors = True
            parts.append(piece)
            total += len(raw)

    tail = decoder.decode(b"", final=True)
    if "\ufffd" in tail:
        had_errors = True
    if tail:
        parts.append(tail)

    return "".join(parts), had_errors
