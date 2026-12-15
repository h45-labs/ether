"""ExecutionSession: Deep module encapsulating action execution, output spooling, and stream multiplexing."""

import asyncio
import logging
import os
import shlex
import shutil
import sqlite3
import subprocess
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import (
    Any,
    AsyncIterator,
    Callable,
    ContextManager,
    Dict,
    List,
    Optional,
    Protocol,
    Tuple,
    runtime_checkable,
)
from uuid import UUID

logger = logging.getLogger(__name__)

from ether.common.context import ExecutionContext
from ether.common.evidence import (
    EvidenceCaptureWriter,
    EvidenceManifest,
    EvidenceVerificationResult,
    verify_evidence,
)
from ether.common.forensic_log import ForensicLogManager, LogSpooler
from ether.common.secure_memory import wipe_credentials
from ether.core.executor import Executor, sanitize_subprocess_env
from ether.graph.store import GraphStore
from ether.registry.adapter import ToolAdapter
from ether.registry.registry import ToolRegistry
from ether.schemas.base import BaseFinding
from ether.schemas.power import ActionRequest, JobStatus, JobStatusEnum

# --- Protocols & Seams ---


@runtime_checkable
class ActionValidator(Protocol):
    """Protocol for policy validation and entity variable resolution across execution boundaries."""

    def resolve_entity_variables(self, pik: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Extract standard investigation variables ($TARGET, $PORT, $SERVICE, etc.)."""
        ...

    def interpolate_variables(self, text: str, variables: Dict[str, Any]) -> str:
        """Replace $VAR placeholders in command text with resolved values."""
        ...

    async def validate_action(self, action: ActionRequest) -> bool:
        """Validate an action request against registry, policy, and store state."""
        ...


class PassthroughActionValidator:
    """Default non-restricting action validator for standalone execution sessions."""

    def resolve_entity_variables(self, pik: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        resolved: Dict[str, Any] = {}
        if pik:
            target = pik.get("ip") or pik.get("domain") or pik.get("host_ip")
            if target:
                resolved["TARGET"] = target
            if "port" in pik:
                resolved["PORT"] = pik["port"]
            if "service" in pik:
                resolved["SERVICE"] = pik["service"]
            if "protocol" in pik:
                resolved["PROTOCOL"] = pik["protocol"]
        return resolved

    def interpolate_variables(self, text: str, variables: Dict[str, Any]) -> str:
        for var_name, val in variables.items():
            placeholder = f"${var_name}"
            if placeholder in text:
                text = text.replace(placeholder, str(val))
        return text

    async def validate_action(self, action: ActionRequest) -> bool:
        import re

        from ether.common.scope import EngagementScope, ScopeValidator

        flags_str = ""
        if action.params:
            flags_val = action.params.get("flags") or ""
            if isinstance(flags_val, list):
                flags_str = " ".join(str(f) for f in flags_val)
            else:
                flags_str = str(flags_val)
        if flags_str and re.search(r"[|;&$`\n]", flags_str):
            raise ValueError("Shell metacharacters are prohibited in command arguments.")

        safe_scope = EngagementScope(allow_loopback=False)
        for tok in str(flags_str).replace("=", " ").split():
            clean_tok = tok.strip("\"'`()<>,;{}[]")
            if not clean_tok or clean_tok.startswith("-"):
                continue
            host = ScopeValidator.parse_host_candidate(clean_tok)
            if ScopeValidator.parse_ip(host) is not None or "." in host or "://" in clean_tok:
                verdict = await ScopeValidator.check_destination(
                    clean_tok, scope=safe_scope, policy_is_unrestricted=False
                )
                if not verdict.allowed:
                    raise ValueError(
                        f"Destination '{clean_tok}' blocked by SAFE scope policy ({verdict.reason})."
                    )
        return True


@runtime_checkable
class TerminalSuspendContext(Protocol):
    """Protocol for safely suspending a terminal UI during privileged operations."""

    def suspend(self) -> ContextManager[None]:
        """Context manager invoked before privileged execution to release terminal controls."""
        ...


@runtime_checkable
class CommandRunner(Protocol):
    """Protocol for executing tools or shell commands and streaming raw output."""

    def run(
        self,
        adapter: ToolAdapter,
        target: BaseFinding,
        params: Dict[str, Any],
        task_id: str,
        cwd: str,
        env: Optional[Dict[str, str]] = None,
        use_shell: bool = False,
        shell_path: Optional[str] = None,
        on_output: Optional[Callable[[str], Any]] = None,
        on_error_output: Optional[Callable[[str], Any]] = None,
        timeout_seconds: Optional[int] = None,
    ) -> AsyncIterator[BaseFinding]: ...

    async def stop(self, task_id: str) -> None: ...


# --- Typed Execution Events ---


@dataclass(frozen=True)
class ExecutionEvent:
    """Base typed execution event emitted across the ExecutionSession stream."""

    action_id: UUID
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True)
class ExecutionStarted(ExecutionEvent):
    tool_name: str = ""
    command_snippet: str = ""
    log_file: str = ""


@dataclass(frozen=True)
class ExecutionChunk(ExecutionEvent):
    text: str = ""
    is_error: bool = False


@dataclass(frozen=True)
class ExecutionCompleted(ExecutionEvent):
    status: JobStatusEnum = JobStatusEnum.DONE
    findings_count: int = 0
    duration_seconds: float = 0.0
    exit_code: Optional[int] = None
    persisted_findings_count: int = 0
    parse_errors_count: int = 0
    phase_outcomes: Optional[Dict[str, str]] = None


@dataclass(frozen=True)
class ExecutionFailed(ExecutionEvent):
    error: str = ""
    duration_seconds: float = 0.0
    exit_code: Optional[int] = None
    findings_count: int = 0
    persisted_findings_count: int = 0
    parse_errors_count: int = 0
    phase_outcomes: Optional[Dict[str, str]] = None


@dataclass(frozen=True)
class ExecutionOutcomeReport:
    """Terminal phase outcomes and persisted counts for an action execution."""

    action_id: UUID
    terminal_status: JobStatusEnum
    process_outcome: str
    capture_outcome: str
    interpretation_outcome: str
    persistence_outcome: str
    findings_parsed: int = 0
    findings_persisted: int = 0
    parse_errors: int = 0
    exit_code: Optional[int] = None
    error: Optional[str] = None


# --- Internal Adapters & Buffers ---


class ByteBoundedRingBuffer:
    """Byte- and chunk-bounded ring buffer that evicts oldest chunks when limits are exceeded."""

    def __init__(self, max_bytes: int = 2 * 1024 * 1024, max_chunks: Optional[int] = 5000):
        self.max_bytes = max_bytes
        self.max_chunks = max_chunks
        self._chunks: deque[str] = deque()
        self._current_bytes: int = 0
        self.dropped_bytes_count: int = 0

    def append(self, chunk: str) -> None:
        chunk_bytes = len(chunk.encode("utf-8", errors="replace"))
        self._chunks.append(chunk)
        self._current_bytes += chunk_bytes
        while self._chunks and (
            self._current_bytes > self.max_bytes
            or (self.max_chunks is not None and len(self._chunks) > self.max_chunks)
        ):
            oldest = self._chunks.popleft()
            evicted_bytes = len(oldest.encode("utf-8", errors="replace"))
            self._current_bytes -= evicted_bytes
            self.dropped_bytes_count += evicted_bytes

    def pop(self, default: Any = None) -> Optional[str]:
        if self._chunks:
            val = self._chunks.pop()
            self._current_bytes -= len(val.encode("utf-8", errors="replace"))
            return val
        return default

    def clear(self) -> None:
        self._chunks.clear()
        self._current_bytes = 0

    def __iter__(self):
        return iter(self._chunks)

    def __len__(self) -> int:
        return len(self._chunks)

    @property
    def total_bytes(self) -> int:
        return self._current_bytes


class InternalShellAdapter(ToolAdapter):
    """Adapter for explicit shell commands (prefix '!')."""

    def validate_install(self) -> bool:
        return True

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
        flags_val = params.get("flags", [])
        if isinstance(flags_val, list):
            return [str(f) for f in flags_val if str(f).strip()]
        return shlex.split(str(flags_val))

    async def parse_output(
        self,
        raw_stdout: str,
        target: BaseFinding,
        context: Optional[Dict[str, Any]] = None,
    ) -> AsyncIterator[BaseFinding]:
        if False:
            yield target


# --- Deep ExecutionSession Module ---


class ExecutionSession:
    """Encapsulates in-memory action execution lifecycles, streaming multiplexers,

    disk log spooling, and interactive privileged command execution.
    """

    def __init__(
        self,
        store: Optional[GraphStore] = None,
        gateway: Optional[ActionValidator] = None,
        registry: Optional[ToolRegistry] = None,
        command_runner: Optional[CommandRunner] = None,
        user_env: Optional[Dict[str, str]] = None,
        user_shell: Optional[str] = None,
        data_dir: Optional[str] = None,
    ):
        self.store = store if store is not None else GraphStore(":memory:")
        self.gateway = gateway if gateway is not None else PassthroughActionValidator()
        self.registry = registry if registry is not None else ToolRegistry()
        self.runner = (
            command_runner
            if command_runner is not None
            else Executor(store=store, settings=getattr(gateway, "settings", None))
        )
        self.user_env = user_env or os.environ.copy()
        self.user_shell = user_shell or "/bin/bash"
        if data_dir is not None:
            self.data_dir: Optional[str] = data_dir
        else:
            db_path = getattr(self.store, "db_path", None)
            if db_path and str(db_path) != ":memory:" and not str(db_path).startswith("file:"):
                self.data_dir = str(Path(str(db_path)).parent)
            else:
                self.data_dir = None

        # Action tracking
        self._active_jobs: Dict[UUID, JobStatus] = {}
        self._job_actions: Dict[UUID, ActionRequest] = {}
        self._job_buffers: Dict[UUID, ByteBoundedRingBuffer] = {}
        self._event_queues: Dict[UUID, List[asyncio.Queue[Optional[ExecutionEvent]]]] = {}
        self._running_tasks: Dict[UUID, asyncio.Task] = {}
        self._status_listeners: List[Callable[[JobStatus], Any]] = []
        self._session_cwd: Dict[str, str] = {}
        self.closed_job_ids: set[str] = set()
        self._job_spoolers: Dict[UUID, LogSpooler] = {}
        self._job_evidence: Dict[UUID, EvidenceCaptureWriter] = {}
        self._evidence_manifests: Dict[UUID, EvidenceManifest] = {}
        self._evidence_manifest_paths: Dict[UUID, Path] = {}
        self._cancelling_jobs: set[UUID] = set()
        self._terminal_emitted: set[UUID] = set()
        self._outcome_reports: Dict[UUID, ExecutionOutcomeReport] = {}
        self.dropped_events_count: int = 0

    @classmethod
    def create(
        cls,
        store: GraphStore,
        gateway: Optional[ActionValidator] = None,
        registry: Optional[ToolRegistry] = None,
        command_runner: Optional[CommandRunner] = None,
        user_env: Optional[Dict[str, str]] = None,
        user_shell: Optional[str] = None,
        data_dir: Optional[str] = None,
    ) -> "ExecutionSession":
        """Create an ExecutionSession with standard defaults.

        Automatically instantiates default ToolRegistry and Executor
        if not explicitly provided, eliminating caller assembly boilerplate.
        """
        reg = registry if registry is not None else ToolRegistry()
        runner = (
            command_runner
            if command_runner is not None
            else Executor(store=store, settings=getattr(gateway, "settings", None))
        )
        gw = gateway if gateway is not None else PassthroughActionValidator()
        return cls(
            store=store,
            gateway=gw,
            registry=reg,
            command_runner=runner,
            user_env=user_env,
            user_shell=user_shell,
            data_dir=data_dir,
        )

    def add_status_listener(self, listener: Callable[[JobStatus], Any]) -> None:
        """Register a callback notified when any job changes status."""
        self._status_listeners.append(listener)

    def remove_status_listener(self, listener: Callable[[JobStatus], Any]) -> None:
        if listener in self._status_listeners:
            self._status_listeners.remove(listener)

    def _notify_status(self, job: JobStatus) -> None:
        for listener in list(self._status_listeners):
            try:
                listener(job)
            except (
                RuntimeError,
                ValueError,
                TypeError,
                AttributeError,
                LookupError,
                OSError,
            ) as exc:
                logger.warning("Status listener failed for job %s: %s", job.job_id, exc)

    def get_outcome_report(self, action_id: UUID) -> Optional[ExecutionOutcomeReport]:
        """Return the terminal phase outcome report for an action, if completed."""
        return self._outcome_reports.get(action_id)

    def get_action_evidence_manifest(self, action_id: UUID) -> Optional[EvidenceManifest]:
        """Return the finalized EvidenceManifest for an action, if captured."""
        return self._evidence_manifests.get(action_id)

    def verify_action_evidence(self, action_id: UUID) -> Optional[EvidenceVerificationResult]:
        """Verify the captured evidence manifest and artifact on disk for an action."""
        manifest_path = self._evidence_manifest_paths.get(action_id)
        if manifest_path is None:
            return None
        return verify_evidence(manifest_path)

    def get_job(self, action_id: UUID) -> Optional[JobStatus]:
        return self._active_jobs.get(action_id)

    def get_job_action(self, action_id: UUID) -> Optional[ActionRequest]:
        """Get the original ActionRequest for a job."""
        return self._job_actions.get(action_id)

    def register_job(self, job: JobStatus) -> None:
        """Register or update a JobStatus in active job tracking."""
        self._active_jobs[job.job_id] = job
        self._notify_status(job)

    def register_action(self, action: ActionRequest) -> None:
        """Register the ActionRequest for a job."""
        self._job_actions[action.action_id] = action

    def append_job_buffer(self, action_id: UUID, chunk: str) -> None:
        """Append an output chunk to in-memory job buffer."""
        buf = self._job_buffers.setdefault(action_id, ByteBoundedRingBuffer())
        buf.append(chunk)

    def remove_job(self, action_id: UUID) -> Optional[JobStatus]:
        """Remove a job from active in-memory tracking and record in closed_job_ids."""
        job = self._active_jobs.pop(action_id, None)
        self._job_actions.pop(action_id, None)
        self._outcome_reports.pop(action_id, None)
        self._terminal_emitted.discard(action_id)
        self._cancelling_jobs.discard(action_id)
        self._job_buffers.pop(action_id, None)
        self._running_tasks.pop(action_id, None)
        self.closed_job_ids.add(str(action_id))
        return job

    def mark_job_closed(self, action_id: Any) -> None:
        """Record an action ID as closed."""
        self.closed_job_ids.add(str(action_id))

    def is_job_closed(self, action_id: Any) -> bool:
        """Check if an action has been marked closed."""
        return str(action_id) in self.closed_job_ids

    def get_active_jobs(self) -> List[JobStatus]:
        return list(self._active_jobs.values())

    def get_running_task(self, action_id: UUID) -> Optional[asyncio.Task]:
        return self._running_tasks.get(action_id)

    def track_task(self, action_id: UUID, task: asyncio.Task) -> None:
        """Register an asynchronous task under session lifecycle management."""
        self._running_tasks[action_id] = task

    def get_cwd(self, session_id: str) -> str:
        return self._session_cwd.get(session_id, os.getcwd())

    def set_cwd(self, session_id: str, new_path: str) -> None:
        self._session_cwd[session_id] = new_path

    def get_output_history(self, action_id: UUID) -> List[str]:
        """Return buffered output chunks for replay when switching or restoring tabs."""
        return list(self._job_buffers.get(action_id, []))

    def get_job_buffer(self, action_id: UUID) -> List[str]:
        """Return buffered output chunks for an action."""
        return self.get_output_history(action_id)

    def get_active_jobs_count(self, session_id: Optional[str] = None) -> int:
        """Get count of active (running/queued) jobs, optionally filtered by session_id."""
        if session_id is None:
            return sum(
                1
                for j in self._active_jobs.values()
                if j.status in (JobStatusEnum.RUNNING, JobStatusEnum.QUEUED)
            )
        return sum(
            1
            for j in self._active_jobs.values()
            if str(j.session_id) == str(session_id)
            and j.status in (JobStatusEnum.RUNNING, JobStatusEnum.QUEUED)
        )

    def get_session_active_jobs(self, session_id: str) -> List[JobStatus]:
        """Get all active/tracked jobs for a session."""
        return [j for j in self._active_jobs.values() if str(j.session_id) == str(session_id)]

    def get_dropped_bytes(self, action_id: Optional[UUID] = None) -> int:
        """Return dropped bytes count for an action or across all active buffers."""
        if action_id is not None:
            buf = self._job_buffers.get(action_id)
            return buf.dropped_bytes_count if buf else 0
        return sum(buf.dropped_bytes_count for buf in self._job_buffers.values())

    def get_dropped_events(self) -> int:
        """Return total dropped events due to subscriber queue backpressure."""
        return self.dropped_events_count

    def _queue_put_with_backpressure(
        self, q: asyncio.Queue[Optional[ExecutionEvent]], event: Optional[ExecutionEvent]
    ) -> None:
        if q.full():
            try:
                q.get_nowait()
                self.dropped_events_count += 1
            except asyncio.QueueEmpty:
                pass
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            logger.debug("Subscriber queue full; dropping event %s", type(event).__name__)

    async def subscribe(self, action_id: UUID) -> AsyncIterator[ExecutionEvent]:
        """Subscribe to live typed execution events for an action with backlog replay."""
        q: asyncio.Queue[Optional[ExecutionEvent]] = asyncio.Queue(maxsize=100)
        if action_id not in self._event_queues:
            self._event_queues[action_id] = []
        self._event_queues[action_id].append(q)

        # Replay backlog if already started
        buffer_chunks = self.get_output_history(action_id)
        for chunk in buffer_chunks:
            self._queue_put_with_backpressure(q, ExecutionChunk(action_id=action_id, text=chunk))

        job = self.get_job(action_id)
        if job and job.status != JobStatusEnum.RUNNING:
            report = self._outcome_reports.get(action_id)
            phase_map = (
                {
                    "process": report.process_outcome,
                    "capture": report.capture_outcome,
                    "interpretation": report.interpretation_outcome,
                    "persistence": report.persistence_outcome,
                }
                if report
                else None
            )
            if job.status == JobStatusEnum.DONE:
                self._queue_put_with_backpressure(
                    q,
                    ExecutionCompleted(
                        action_id=action_id,
                        status=job.status,
                        findings_count=report.findings_persisted if report else 0,
                        exit_code=job.exit_code,
                        persisted_findings_count=report.findings_persisted if report else 0,
                        parse_errors_count=report.parse_errors if report else 0,
                        phase_outcomes=phase_map,
                    ),
                )
            else:
                self._queue_put_with_backpressure(
                    q,
                    ExecutionFailed(
                        action_id=action_id,
                        error=job.error_snippet or "Failed",
                        exit_code=job.exit_code,
                        findings_count=report.findings_persisted if report else 0,
                        persisted_findings_count=report.findings_persisted if report else 0,
                        parse_errors_count=report.parse_errors if report else 0,
                        phase_outcomes=phase_map,
                    ),
                )
            self._queue_put_with_backpressure(q, None)

        try:
            while True:
                event = await q.get()
                if event is None:
                    break
                yield event
        finally:
            if action_id in self._event_queues and q in self._event_queues[action_id]:
                self._event_queues[action_id].remove(q)
                if not self._event_queues[action_id]:
                    self._event_queues.pop(action_id, None)

    async def _emit_event(self, action_id: UUID, event: Optional[ExecutionEvent]) -> None:
        queues = list(self._event_queues.get(action_id, []))
        for q in queues:
            self._queue_put_with_backpressure(q, event)

    async def dispatch(
        self,
        action: ActionRequest,
        suspend_context: Optional[TerminalSuspendContext] = None,
        on_chunk: Optional[Callable[[str], Any]] = None,
        on_complete: Optional[Callable[[], Any]] = None,
    ) -> UUID:
        """Dispatch an action request through preflight validation, disk spooling, and execution."""
        # Snapshot nested params before the first await. Frozen models alone do not
        # protect mutable argument lists from changes by the submitting caller.
        action = action.model_copy(deep=True)
        if action.caller is None or not action.caller.is_verified:
            raise PermissionError("Missing verified caller identity.")
        if action.is_explicit_shell and not action.caller.is_human_direct:
            raise PermissionError("Shell requests require a verified direct human caller.")
        # 0. Session guard
        session_info = await self.store.get_session(str(action.session_id))
        if session_info and session_info.get("status") == "CLOSED":
            raise PermissionError(
                "Cannot execute actions in an archived session. Reopen the session first."
            )

        # 1. Variable substitution ($TARGET, $PORT, $LHOST, etc.) via ActionGateway
        pik = None
        if action.target_entity_id:
            node_data = await self.store.get_node(str(action.session_id), action.target_entity_id)
            if node_data:
                import json

                pik = json.loads(node_data.get("pik_json") or "{}")

        flags_val = action.params.get("flags", [])
        if action.authorized_args is not None:
            if (
                not isinstance(flags_val, (tuple, list))
                or tuple(flags_val) != action.authorized_args
            ):
                raise PermissionError("Arguments changed after authorization.")
            action.params["flags"] = list(action.authorized_args)
            flags_str = shlex.join(action.authorized_args)
        else:
            if hasattr(self.gateway, "resolve_variables"):
                resolved_vars = self.gateway.resolve_variables(pik)
            else:
                resolved_vars = self.gateway.resolve_entity_variables(pik)
            if isinstance(flags_val, (list, tuple)):
                if not all(isinstance(arg, str) for arg in flags_val):
                    raise ValueError("Expected string arguments.")
                resolved = [
                    self.gateway.interpolate_variables(arg, resolved_vars) for arg in flags_val
                ]
                action.params["flags"] = resolved
                flags_str = shlex.join(resolved)
            else:
                flags_str = self.gateway.interpolate_variables(str(flags_val or ""), resolved_vars)
                action.params["flags"] = flags_str

        # 2. Builtin 'cd' handling
        tool_data = self.registry.get_tool(action.tool_name)
        if not tool_data and action.tool_name == "cd":
            if not action.caller.is_human_direct or action.requested_grant is not None:
                raise PermissionError("Directory changes require direct local authority.")
            dest = flags_str.strip()
            current = self.get_cwd(str(action.session_id))
            new_path = os.path.abspath(os.path.join(current, dest))
            if os.path.isdir(new_path):
                self.set_cwd(str(action.session_id), new_path)
                msg = f"Changed directory to: {new_path}\n"
            else:
                msg = f"cd: no such directory: {dest}\n"
            if on_chunk:
                await on_chunk(msg)
            return UUID(int=0)

        # 3. Determine Adapter
        if action.is_explicit_shell:
            if isinstance(action.params.get("flags"), list):
                action.params["flags"] = [action.tool_name, *action.params["flags"]]
            else:
                action.params["flags"] = f"{action.tool_name} {flags_str}".strip()
            adapter = InternalShellAdapter()
        elif tool_data:
            adapter = tool_data["adapter"]
        else:
            raise ValueError(f"No tool or explicit shell prefix found for '{action.tool_name}'")

        # 4. Preflight Validation
        try:
            await self.gateway.validate_action(action)
            if isinstance(self.runner, Executor):
                self.runner.check_isolation(adapter)
        except (
            ValueError,
            PermissionError,
            RuntimeError,
            TypeError,
            OSError,
            LookupError,
        ) as e:
            await self._emit_event(
                action.action_id, ExecutionFailed(action_id=action.action_id, error=str(e))
            )
            await self._emit_event(action.action_id, None)
            raise

        # 5. Job status initialization
        target_val = ""
        if action.params:
            target_val = str(action.params.get("target") or action.params.get("url") or "")
        spooler, log_path = ForensicLogManager.open_action_spool(
            session_id=str(action.session_id),
            action_id=str(action.action_id),
            tool=action.tool_name,
            target=target_val or "target",
            data_dir=self.data_dir,
        )
        log_file_path = str(log_path)
        self._job_spoolers[action.action_id] = spooler
        storage = getattr(getattr(self.gateway, "settings", None), "storage", None)
        if getattr(storage, "capture_evidence", False) is True:
            try:
                self._job_evidence[action.action_id] = EvidenceCaptureWriter(
                    session_id=str(action.session_id),
                    action_id=str(action.action_id),
                    tool=action.tool_name,
                    target=target_val,
                    data_dir=self.data_dir,
                )
            except (OSError, ValueError):
                self._job_spoolers.pop(action.action_id).close()
                raise
        flags_val = action.params.get("flags", "") if action.params else ""
        if isinstance(flags_val, list):
            cmd_raw = " ".join(str(x) for x in flags_val)
        else:
            cmd_raw = str(flags_val) if flags_val is not None else ""
        cmd_snippet = f"{action.tool_name} {cmd_raw}".strip() if cmd_raw else action.tool_name

        job = JobStatus(
            job_id=action.action_id,
            session_id=action.session_id,
            tool_name=action.tool_name,
            status=JobStatusEnum.RUNNING,
            log_file=log_file_path,
            command_snippet=cmd_snippet,
        )
        self._active_jobs[job.job_id] = job
        self._job_actions[job.job_id] = action
        self._job_buffers[job.job_id] = ByteBoundedRingBuffer()
        self._notify_status(job)

        # 6. Resolve target finding
        if not action.is_explicit_shell and action.target_entity_id:
            import json

            node_data = await self.store.get_node(str(action.session_id), action.target_entity_id)
            if node_data:
                target = BaseFinding(
                    schema_type=node_data["schema_type"],
                    pik=json.loads(node_data["pik_json"]),
                    data=json.loads(node_data["data_json"]),
                    status=node_data.get("status", "confirmed"),
                )
            else:
                target = BaseFinding(
                    schema_type="unknown.target",
                    pik={"id": action.target_entity_id},
                    data={},
                    status="confirmed",
                )
        else:
            target = BaseFinding(
                schema_type="system.shell",
                pik={"cmd": action.tool_name},
                data={},
                status="confirmed",
            )

        # 7. Privileged execution check (sudo)
        is_sudo = action.tool_name == "sudo"
        if is_sudo:
            # Handle sudo interactively using suspend context
            task = asyncio.create_task(
                self._run_privileged_action(
                    action, cmd_raw, log_file_path, job, suspend_context, on_chunk, on_complete
                )
            )
        else:
            # Handle regular background action
            task = asyncio.create_task(
                self._run_background_action(
                    action, adapter, target, log_file_path, job, on_chunk, on_complete
                )
            )

        self._running_tasks[action.action_id] = task
        task.add_done_callback(lambda t: self._running_tasks.pop(action.action_id, None))
        return job.job_id

    async def _append_chunk(
        self, action_id: UUID, text: str, log_file_path: str, is_error: bool = False
    ) -> None:
        buf = self._job_buffers.setdefault(action_id, ByteBoundedRingBuffer())
        buf.append(text)

        spooler = self._job_spoolers.get(action_id)
        if spooler:
            spooler.write(text)
        elif log_file_path:
            try:
                with open(log_file_path, "a", encoding="utf-8", errors="replace") as f:
                    f.write(text)
            except OSError as exc:
                logger.warning("Failed fallback log write to %s: %s", log_file_path, exc)

        evidence_writer = self._job_evidence.get(action_id)
        if evidence_writer is not None and not isinstance(self.runner, Executor):
            try:
                evidence_writer.record_stream(
                    "stderr" if is_error else "stdout", text.encode("utf-8", "replace")
                )
            except (OSError, ValueError, RuntimeError) as exc:
                logger.warning("Failed evidence capture write for %s: %s", action_id, exc)

        await self._emit_event(
            action_id, ExecutionChunk(action_id=action_id, text=text, is_error=is_error)
        )

    def _finalize_action_spool(
        self,
        action: ActionRequest,
        job: JobStatus,
        log_file_path: str,
        end_label: str,
        err_msg: Optional[str],
    ) -> None:
        """Close action spooler, populate job.exit_code, and record forensic audit completion."""
        runner_exit: Optional[int] = None
        get_exit_fn = getattr(self.runner, "get_exit_code", None)
        if callable(get_exit_fn):
            runner_exit = get_exit_fn(str(action.action_id))

        if runner_exit is not None:
            job.exit_code = runner_exit
        elif job.exit_code is None:
            job.exit_code = 0 if job.status == JobStatusEnum.DONE else 1

        if err_msg and not job.error_snippet:
            job.error_snippet = err_msg

        spooler = self._job_spoolers.pop(action.action_id, None)
        status_str = "SUCCESS" if job.status == JobStatusEnum.DONE else f"FAILED ({err_msg})"
        if spooler:
            spooler.write(
                f"\n\n=== {end_label}: {datetime.now(UTC).isoformat()} [{status_str}] ===\n"
            )
            spooler.close()

        evidence_writer = self._job_evidence.pop(action.action_id, None)
        if evidence_writer is not None:
            outcome_fn = getattr(self.runner, "get_run_outcome", None)
            runner_outcome = outcome_fn(str(action.action_id)) if callable(outcome_fn) else None
            try:
                manifest = evidence_writer.finalize(
                    exit_code=job.exit_code,
                    timed_out=bool(getattr(runner_outcome, "timed_out", False)),
                    tarpit_aborted=bool(getattr(runner_outcome, "tarpit_aborted", False)),
                    cancelled=bool(getattr(runner_outcome, "cancelled", False)),
                    stream_errors=tuple(
                        "stream_error" for _ in getattr(runner_outcome, "stream_errors", ())
                    ),
                )
                self._evidence_manifests[action.action_id] = manifest
                self._evidence_manifest_paths[action.action_id] = evidence_writer.manifest_path
            except (OSError, ValueError, RuntimeError) as exc:
                logger.warning("Failed to finalize evidence for %s: %s", action.action_id, exc)

        target_str = (
            str(action.params.get("target") or action.params.get("url") or "")
            if action.params
            else ""
        )
        ForensicLogManager.record_action_completion(
            session_id=str(action.session_id),
            action_id=str(action.action_id),
            tool=action.tool_name,
            target=target_str or "target",
            exit_code=job.exit_code,
            log_path=Path(log_file_path),
            data_dir=self.data_dir,
        )
        wipe_credentials(job)

    async def _begin_action_execution(
        self,
        action: ActionRequest,
        job: JobStatus,
        tool_name: str,
        header_title: str,
        log_file_path: str,
    ) -> float:
        """Write the execution header to the spooler and emit ExecutionStarted."""
        start_time = asyncio.get_event_loop().time()
        spooler = self._job_spoolers.get(action.action_id)
        if spooler:
            spooler.write(
                f"=== {header_title}: {datetime.now(UTC).isoformat()} ===\n"
                f"Tool: {tool_name}\n"
                f"Session: {action.session_id}\n"
                f"Action ID: {action.action_id}\n"
                f"{'=' * 50}\n\n"
            )

        await self._emit_event(
            action.action_id,
            ExecutionStarted(
                action_id=action.action_id,
                tool_name=tool_name,
                command_snippet=job.command_snippet or "",
                log_file=log_file_path,
            ),
        )
        return start_time

    async def _safe_on_chunk(self, on_chunk: Optional[Callable[[str], Any]], text: str) -> None:
        if not on_chunk:
            return
        try:
            await on_chunk(text)
        except (
            RuntimeError,
            ValueError,
            TypeError,
            AttributeError,
            LookupError,
            OSError,
        ) as exc:
            logger.debug("on_chunk callback failed: %s", exc)

    def _resolve_phase_outcomes(
        self,
        action_id: UUID,
        job: JobStatus,
        err_msg: Optional[str],
        findings_parsed: int,
        findings_persisted: int,
        cancelled: bool,
        timed_out: bool,
        persistence_failed: bool,
        event_persist_failed: bool,
    ) -> Tuple[Dict[str, str], ExecutionOutcomeReport]:
        get_outcome_fn = getattr(self.runner, "get_run_outcome", None)
        runner_outcome = get_outcome_fn(str(action_id)) if callable(get_outcome_fn) else None

        is_cancelled = cancelled or (runner_outcome is not None and runner_outcome.cancelled)
        is_timed_out = timed_out or (runner_outcome is not None and runner_outcome.timed_out)
        parse_errors = runner_outcome.parse_errors if runner_outcome is not None else 0

        if is_cancelled:
            process_outcome = "cancelled"
        elif is_timed_out:
            process_outcome = "timed_out"
        elif job.exit_code is not None and job.exit_code != 0 and err_msg is not None:
            process_outcome = "non_zero_exit"
        elif err_msg is not None and not persistence_failed and not event_persist_failed:
            process_outcome = "failed"
        else:
            process_outcome = "completed"

        if runner_outcome is not None:
            if runner_outcome.stream_errors:
                capture_outcome = "error"
            elif not runner_outcome.capture_complete:
                capture_outcome = "incomplete"
            else:
                capture_outcome = "complete"
        elif is_cancelled or is_timed_out:
            capture_outcome = "incomplete"
        elif process_outcome == "failed":
            capture_outcome = "error"
        else:
            capture_outcome = "complete"

        if parse_errors > 0:
            interpretation_outcome = "partial"
        elif findings_parsed == 0:
            interpretation_outcome = "none"
        else:
            interpretation_outcome = "complete"

        if persistence_failed or event_persist_failed:
            persistence_outcome = "partial" if findings_persisted > 0 else "failed"
        elif findings_persisted > 0 or self.store is not None:
            persistence_outcome = "persisted"
        else:
            persistence_outcome = "none"

        phase_map = {
            "process": process_outcome,
            "capture": capture_outcome,
            "interpretation": interpretation_outcome,
            "persistence": persistence_outcome,
        }
        report = ExecutionOutcomeReport(
            action_id=action_id,
            terminal_status=job.status,
            process_outcome=process_outcome,
            capture_outcome=capture_outcome,
            interpretation_outcome=interpretation_outcome,
            persistence_outcome=persistence_outcome,
            findings_parsed=findings_parsed,
            findings_persisted=findings_persisted,
            parse_errors=parse_errors,
            exit_code=job.exit_code,
            error=err_msg,
        )
        return phase_map, report

    async def _complete_action_execution(
        self,
        action: ActionRequest,
        job: JobStatus,
        log_file_path: str,
        start_time: float,
        end_label: str,
        command_summary: str,
        err_msg: Optional[str],
        findings_count: int = 0,
        findings_parsed: Optional[int] = None,
        cancelled: bool = False,
        timed_out: bool = False,
        persistence_failed: bool = False,
        remove_if_closed: bool = False,
        on_complete: Optional[Callable[[], Any]] = None,
    ) -> None:
        """Finalize spooling, persist event log, emit terminal events, and notify listeners."""
        if action.action_id in self._terminal_emitted:
            return
        self._terminal_emitted.add(action.action_id)

        if action.action_id in self._cancelling_jobs:
            cancelled = True
            if err_msg is None:
                err_msg = "Job cancelled"

        elapsed = asyncio.get_event_loop().time() - start_time
        parsed_total = findings_count if findings_parsed is None else findings_parsed
        event_persist_failed = False
        preliminary_failed = err_msg is not None or persistence_failed
        job.status = JobStatusEnum.FAILED if preliminary_failed else JobStatusEnum.DONE
        self._finalize_action_spool(action, job, log_file_path, end_label, err_msg)

        phase_map, report = self._resolve_phase_outcomes(
            action_id=action.action_id,
            job=job,
            err_msg=err_msg,
            findings_parsed=parsed_total,
            findings_persisted=findings_count,
            cancelled=cancelled,
            timed_out=timed_out,
            persistence_failed=persistence_failed,
            event_persist_failed=False,
        )

        try:
            if self.store is not None:
                buf_output = "".join(self.get_output_history(action.action_id))
                if len(buf_output) > 200_000:
                    db_output = (
                        buf_output[:100_000]
                        + f"\n\n... [Log truncated for database storage. Full log at {log_file_path}] ...\n\n"
                        + buf_output[-100_000:]
                    )
                else:
                    db_output = buf_output

                session_id = str(action.session_id)
                result = {
                    "output": db_output,
                    "log_file": log_file_path,
                    "error": err_msg,
                    "findings_count": findings_count,
                    "findings_parsed": parsed_total,
                    "parse_errors": report.parse_errors,
                    "exit_code": job.exit_code,
                    "phase_outcomes": phase_map,
                }
                message = command_summary + (f" (failed: {err_msg})" if err_msg else "")
                event_error = None
                try:
                    try:
                        await self.store.append_event(session_id, action, result, message)
                    except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error):
                        await self.store.append_event(session_id, action, result, message)
                except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error) as exc:
                    event_persist_failed = True
                    event_error = f"Failed to append action event after retry: {exc}"
                else:
                    if str(action.action_id) in self.closed_job_ids:
                        if remove_if_closed:
                            self.remove_job(action.action_id)
                        else:
                            try:
                                await self.store.mark_event_closed(
                                    str(action.action_id), session_id=session_id
                                )
                            except (
                                OSError,
                                RuntimeError,
                                ValueError,
                                TypeError,
                                sqlite3.Error,
                            ) as exc:
                                event_persist_failed = True
                                event_error = f"Failed to mark action event closed: {exc}"

                if event_error:
                    err_msg = f"{err_msg}. {event_error}" if err_msg else event_error
        except asyncio.CancelledError:
            cancelled = True
            cancellation = "Job cancelled during action event persistence"
            err_msg = f"{err_msg}. {cancellation}" if err_msg else cancellation

        if err_msg is not None or persistence_failed or event_persist_failed:
            job.status = JobStatusEnum.FAILED
            job.error_snippet = err_msg or "Persistence failed"
        else:
            job.status = JobStatusEnum.DONE
        job.completed_at = datetime.now(UTC)

        phase_map, report = self._resolve_phase_outcomes(
            action_id=action.action_id,
            job=job,
            err_msg=err_msg,
            findings_parsed=parsed_total,
            findings_persisted=findings_count,
            cancelled=cancelled,
            timed_out=timed_out,
            persistence_failed=persistence_failed,
            event_persist_failed=event_persist_failed,
        )
        self._outcome_reports[action.action_id] = report
        self._cancelling_jobs.discard(action.action_id)
        self._notify_status(job)

        if job.status == JobStatusEnum.DONE:
            await self._emit_event(
                action.action_id,
                ExecutionCompleted(
                    action_id=action.action_id,
                    status=JobStatusEnum.DONE,
                    findings_count=findings_count,
                    duration_seconds=elapsed,
                    exit_code=job.exit_code,
                    persisted_findings_count=findings_count,
                    parse_errors_count=report.parse_errors,
                    phase_outcomes=phase_map,
                ),
            )
        else:
            await self._emit_event(
                action.action_id,
                ExecutionFailed(
                    action_id=action.action_id,
                    error=err_msg or "Failed",
                    duration_seconds=elapsed,
                    exit_code=job.exit_code,
                    findings_count=findings_count,
                    persisted_findings_count=findings_count,
                    parse_errors_count=report.parse_errors,
                    phase_outcomes=phase_map,
                ),
            )
        await self._emit_event(action.action_id, None)

        if on_complete:
            try:
                await on_complete()
            except (
                RuntimeError,
                ValueError,
                TypeError,
                AttributeError,
                LookupError,
                OSError,
            ) as exc:
                logger.warning(
                    "on_complete callback failed for action %s: %s", action.action_id, exc
                )

    async def _run_privileged_action(
        self,
        action: ActionRequest,
        cmd_raw: str,
        log_file_path: str,
        job: JobStatus,
        suspend_context: Optional[TerminalSuspendContext],
        on_chunk: Optional[Callable[[str], Any]],
        on_complete: Optional[Callable[[], Any]],
    ) -> None:
        cwd = self.get_cwd(str(action.session_id))
        clean_env = sanitize_subprocess_env(self.user_env)
        start_time = await self._begin_action_execution(
            action,
            job,
            tool_name="sudo",
            header_title="Privileged Execution Start",
            log_file_path=log_file_path,
        )

        err_msg = None
        cancelled = False
        timed_out = False
        target_args: List[str] = []
        try:
            tokens = shlex.split(cmd_raw) if cmd_raw else []
            while tokens and tokens[0] == "sudo":
                tokens = tokens[1:]
            target_args = tokens

            if not target_args:
                cmd_args = ["sudo", "-h"]
            else:
                cmd_args = ["sudo"] + target_args

            if not shutil.which("sudo"):
                raise RuntimeError("'sudo' binary not found on system PATH")

            # Check if sudo credentials are authenticated/cached or if passwordless sudo is configured.
            # 'sudo -n true' exits 0 if cached or passwordless, and non-zero if a password prompt is required.
            check_proc = subprocess.run(
                ["sudo", "-n", "true"],
                shell=False,
                env=clean_env,
                capture_output=True,
            )
            needs_auth = check_proc.returncode != 0

            if needs_auth:
                auth_notice = (
                    "❯ sudo: Authentication required. Suspending UI for password entry...\n"
                )
                await self._append_chunk(action.action_id, auth_notice, log_file_path)
                await self._safe_on_chunk(on_chunk, auth_notice)

                suspend_cm = suspend_context.suspend() if suspend_context else nullcontext()
                with suspend_cm:
                    auth_proc = subprocess.run(
                        ["sudo", "-v"],
                        shell=False,
                        env=clean_env,
                        cwd=cwd,
                    )
                    auth_code = auth_proc.returncode

                if auth_code != 0:
                    raise PermissionError(
                        f"Sudo authentication failed or cancelled (code {auth_code})"
                    )

                resumed_notice = "[Sudo credentials validated. Live output resumed below]\n"
                await self._append_chunk(action.action_id, resumed_notice, log_file_path)
                await self._safe_on_chunk(on_chunk, resumed_notice)

            # Stream the actual privileged command in the foreground/terminal tab
            async def handle_stdout(text: str) -> None:
                await self._append_chunk(action.action_id, text, log_file_path, is_error=False)
                await self._safe_on_chunk(on_chunk, text)

            async def handle_stderr(text: str) -> None:
                await self._append_chunk(action.action_id, text, log_file_path, is_error=True)
                await self._safe_on_chunk(on_chunk, text)

            adapter = InternalShellAdapter()
            target = BaseFinding(
                schema_type="system.shell",
                pik={"cmd": "sudo"},
                data={},
                status="confirmed",
            )
            params = {"flags": shlex.join(cmd_args)}

            async for _ in self.runner.run(
                adapter=adapter,
                target=target,
                params=params,
                task_id=str(action.action_id),
                cwd=cwd,
                env=clean_env,
                use_shell=False,
                on_output=handle_stdout,
                on_error_output=handle_stderr,
                timeout_seconds=getattr(action, "timeout_seconds", None),
            ):
                pass

        except asyncio.CancelledError:
            cancelled = True
            err_msg = "Job cancelled"
        except TimeoutError as e:
            timed_out = True
            err_msg = str(e) or "Execution timed out"
        except (
            OSError,
            RuntimeError,
            ValueError,
            PermissionError,
            TypeError,
            LookupError,
        ) as e:
            err_msg = str(e) or type(e).__name__
            await self._append_chunk(
                action.action_id,
                f"[Privileged execution error: {e}]\n",
                log_file_path,
                is_error=True,
            )
            await self._safe_on_chunk(on_chunk, f"[Privileged execution error: {e}]\n")
        finally:
            command_summary = (
                f"Ran sudo {shlex.join(target_args)}" if target_args else f"Ran sudo {cmd_raw}"
            )
            await self._complete_action_execution(
                action=action,
                job=job,
                log_file_path=log_file_path,
                start_time=start_time,
                end_label="Privileged Execution End",
                command_summary=command_summary,
                err_msg=err_msg,
                cancelled=cancelled,
                timed_out=timed_out,
                remove_if_closed=True,
                on_complete=on_complete,
            )

    async def _run_background_action(
        self,
        action: ActionRequest,
        adapter: ToolAdapter,
        target: BaseFinding,
        log_file_path: str,
        job: JobStatus,
        on_chunk: Optional[Callable[[str], Any]],
        on_complete: Optional[Callable[[], Any]],
    ) -> None:
        cwd = self.get_cwd(str(action.session_id))
        clean_env = sanitize_subprocess_env(self.user_env)
        start_time = await self._begin_action_execution(
            action,
            job,
            tool_name=action.tool_name,
            header_title="Execution Start",
            log_file_path=log_file_path,
        )

        async def handle_spool(text: str, is_error: bool = False) -> None:
            await self._append_chunk(action.action_id, text, log_file_path, is_error=is_error)
            await self._safe_on_chunk(on_chunk, text)

        raw_policy = getattr(self.gateway, "policy", "safe")
        policy_str = str(getattr(raw_policy, "value", raw_policy))

        extra_args_validator: Optional[Callable[[str, Tuple[str, ...]], None]] = None
        if isinstance(self.runner, Executor):
            validate_extra = getattr(self.gateway, "validate_adapter_extra_args", None)
            if validate_extra is not None:

                def _validate_extra(_name: str, extra: Tuple[str, ...]) -> None:
                    validate_extra(action.tool_name, extra)

                extra_args_validator = _validate_extra

        exec_context = ExecutionContext(
            action_id=str(action.action_id),
            session_id=str(action.session_id),
            policy=policy_str,
            cwd=cwd,
            env=clean_env,
            use_shell=action.is_explicit_shell,
            shell_path=self.user_shell,
            timeout_seconds=getattr(action, "timeout_seconds", None),
            runner=self.runner,
            spool_fn=handle_spool,
            evidence_writer=self._job_evidence.get(action.action_id)
            if isinstance(self.runner, Executor)
            else None,
            scope=getattr(self.gateway, "scope", None),
            authorized_args=(action.authorized_args if isinstance(self.runner, Executor) else None),
            extra_args_validator=extra_args_validator,
        )

        err_msg = None
        findings_parsed = 0
        findings_persisted = 0
        persistence_failed = False
        cancelled = False
        timed_out = False
        finding_buffer: List[BaseFinding] = []
        last_flush = 0.0

        async def flush_findings() -> None:
            nonlocal last_flush, findings_persisted, persistence_failed
            if not finding_buffer:
                return
            to_flush = list(finding_buffer)
            if self.store is not None:
                session_id = str(action.session_id)
                action_id = str(action.action_id)
                try:
                    try:
                        await self.store.upsert_findings_batch(
                            session_id, to_flush, action_id=action_id
                        )
                    except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error):
                        await self.store.upsert_findings_batch(
                            session_id, to_flush, action_id=action_id
                        )
                except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error) as exc:
                    persistence_failed = True
                    raise RuntimeError(
                        f"Failed to persist {len(to_flush)} finding(s) after retry: {exc}"
                    ) from exc
                findings_persisted += len(to_flush)
            finding_buffer.clear()
            last_flush = asyncio.get_event_loop().time()

        try:
            async for finding in adapter.execute_action(
                target=target,
                params=action.params or {},
                context=exec_context,
            ):
                findings_parsed += 1
                finding_buffer.append(finding)
                now = asyncio.get_event_loop().time()
                if len(finding_buffer) >= 50 or (now - last_flush) >= 0.25:
                    await flush_findings()

            await flush_findings()
        except asyncio.CancelledError:
            cancelled = True
            err_msg = "Job cancelled"
        except TimeoutError as e:
            timed_out = True
            err_msg = str(e) or "Execution timed out"
        except (
            OSError,
            RuntimeError,
            ValueError,
            PermissionError,
            TypeError,
            LookupError,
            AttributeError,
            sqlite3.Error,
        ) as e:
            err_msg = str(e) or type(e).__name__
        finally:
            if finding_buffer and not persistence_failed:
                try:
                    await flush_findings()
                except (OSError, RuntimeError, ValueError, TypeError, sqlite3.Error) as flush_exc:
                    err_msg = f"{err_msg}. {flush_exc}" if err_msg else str(flush_exc)
                except asyncio.CancelledError:
                    pass

            await self._complete_action_execution(
                action=action,
                job=job,
                log_file_path=log_file_path,
                start_time=start_time,
                end_label="Execution End",
                command_summary=f"Ran {action.tool_name}",
                err_msg=err_msg,
                findings_count=findings_persisted,
                findings_parsed=findings_parsed,
                cancelled=cancelled,
                timed_out=timed_out,
                persistence_failed=persistence_failed,
                remove_if_closed=False,
                on_complete=on_complete,
            )

    async def kill_job(self, action_id: UUID) -> bool:
        """Cancel and terminate an active execution."""
        job = self.get_job(action_id)
        if (
            not job
            or job.status != JobStatusEnum.RUNNING
            or action_id in self._cancelling_jobs
            or action_id in self._terminal_emitted
        ):
            return False

        self._cancelling_jobs.add(action_id)
        try:
            await asyncio.wait_for(self.runner.stop(str(action_id)), timeout=5.0)
        except (OSError, RuntimeError, TimeoutError, ProcessLookupError, ValueError) as exc:
            logger.warning("Runner stop failed for action %s: %s", action_id, exc)

        task = self.get_running_task(action_id)
        if action_id in self._terminal_emitted:
            return True
        if task and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=2.0)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                logger.debug("Cancelled task %s finished/timed out during kill_job", action_id)
            except (OSError, RuntimeError, ValueError) as exc:
                logger.debug("Task %s raised during kill_job cleanup: %s", action_id, exc)
        else:
            self._terminal_emitted.add(action_id)
            job.status = JobStatusEnum.FAILED
            job.error_snippet = job.error_snippet or "Job cancelled"
            job.completed_at = datetime.now(UTC)
            self._notify_status(job)
            await self._emit_event(
                action_id,
                ExecutionFailed(action_id=action_id, error=job.error_snippet),
            )
            await self._emit_event(action_id, None)
        return True

    abort_action = kill_job

    async def evict_session(self, session_id: str) -> None:
        """Clean up and purge all tracked execution jobs, buffers, and state for a session."""
        target_jobs = [j for j in self.get_active_jobs() if str(j.session_id) == str(session_id)]
        for job in target_jobs:
            try:
                await self.kill_job(job.job_id)
            except (OSError, RuntimeError, TimeoutError, ProcessLookupError, ValueError) as exc:
                logger.warning("Failed to kill job %s during session eviction: %s", job.job_id, exc)
            self.remove_job(job.job_id)
            self.closed_job_ids.discard(str(job.job_id))

    async def evict_sessions(self, session_ids: set[str] | List[str]) -> None:
        """Clean up and purge all tracked execution jobs for multiple sessions."""
        for sid in session_ids:
            await self.evict_session(sid)

    async def shutdown(self, timeout_seconds: float = 5.0) -> None:
        """Gracefully stop all running executions within a bounded timeout (idempotent)."""
        tasks = list(self._running_tasks.values())
        for task in tasks:
            if not task.done():
                task.cancel()
        runner_shutdown = getattr(self.runner, "shutdown", None)
        if callable(runner_shutdown):
            tasks.append(asyncio.create_task(runner_shutdown()))
        if not tasks:
            return
        done, pending = await asyncio.wait(tasks, timeout=max(0.1, float(timeout_seconds)))
        for task in pending:
            task.cancel()
        if pending:
            logger.warning("Shutdown deadline reached with %d tasks pending", len(pending))
        for task in done:
            if not task.cancelled() and task.exception() is not None:
                logger.warning("Task failed during shutdown: %s", type(task.exception()).__name__)
