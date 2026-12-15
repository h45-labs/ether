"""ExecutionSession: Deep module encapsulating action execution, output spooling, and stream multiplexing."""

import asyncio
import os
import shlex
import shutil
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
    runtime_checkable,
)
from uuid import UUID

from ether.common.context import ExecutionContext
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


@dataclass(frozen=True)
class ExecutionFailed(ExecutionEvent):
    error: str = ""
    duration_seconds: float = 0.0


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
            except Exception:
                pass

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
        except Exception:
            pass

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
            if job.status == JobStatusEnum.DONE:
                self._queue_put_with_backpressure(
                    q, ExecutionCompleted(action_id=action_id, status=job.status)
                )
            else:
                self._queue_put_with_backpressure(
                    q,
                    ExecutionFailed(
                        action_id=action_id,
                        error=job.error_snippet or "Failed",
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

        resolved_vars = self.gateway.resolve_entity_variables(pik)
        if action.params is None:
            action.params = {}
        flags_val = action.params.get("flags", [])
        if isinstance(flags_val, list):
            flags_str = " ".join(str(x) for x in flags_val)
        elif flags_val is not None:
            flags_str = str(flags_val)
        else:
            flags_str = ""

        flags_str = self.gateway.interpolate_variables(flags_str, resolved_vars)
        if isinstance(action.params.get("flags"), list):
            import shlex

            action.params["flags"] = shlex.split(flags_str) if flags_str.strip() else []
        else:
            action.params["flags"] = flags_str

        # 2. Builtin 'cd' handling
        tool_data = self.registry.get_tool(action.tool_name)
        if not tool_data and action.tool_name == "cd":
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
        except Exception as e:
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
            except Exception:
                pass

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
        remove_if_closed: bool = False,
        on_complete: Optional[Callable[[], Any]] = None,
    ) -> None:
        """Finalize spooling, persist event log, emit terminal events, and notify listeners."""
        elapsed = asyncio.get_event_loop().time() - start_time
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
                result = {"output": db_output, "log_file": log_file_path, "error": err_msg}
                message = command_summary + (f" (failed: {err_msg})" if err_msg else "")
                event_error = None
                try:
                    try:
                        await self.store.append_event(session_id, action, result, message)
                    except Exception:
                        await self.store.append_event(session_id, action, result, message)
                except Exception as exc:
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
                            except Exception as exc:
                                event_error = f"Failed to mark action event closed: {exc}"

                if event_error:
                    err_msg = f"{err_msg}. {event_error}" if err_msg else event_error
        except asyncio.CancelledError:
            cancellation = "Job cancelled during action event persistence"
            err_msg = f"{err_msg}. {cancellation}" if err_msg else cancellation

        if err_msg is not None:
            job.status = JobStatusEnum.FAILED
            job.error_snippet = err_msg
        elif job.status == JobStatusEnum.RUNNING:
            job.status = JobStatusEnum.DONE
        job.completed_at = datetime.now(UTC)
        self._finalize_action_spool(action, job, log_file_path, end_label, err_msg)
        self._notify_status(job)

        if job.status == JobStatusEnum.DONE:
            await self._emit_event(
                action.action_id,
                ExecutionCompleted(
                    action_id=action.action_id,
                    status=JobStatusEnum.DONE,
                    findings_count=findings_count,
                    duration_seconds=elapsed,
                ),
            )
        else:
            await self._emit_event(
                action.action_id,
                ExecutionFailed(
                    action_id=action.action_id,
                    error=err_msg or "Failed",
                    duration_seconds=elapsed,
                ),
            )
        await self._emit_event(action.action_id, None)

        if on_complete:
            try:
                await on_complete()
            except Exception:
                pass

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
                if on_chunk:
                    try:
                        await on_chunk(auth_notice)
                    except Exception:
                        pass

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
                if on_chunk:
                    try:
                        await on_chunk(resumed_notice)
                    except Exception:
                        pass

            # Stream the actual privileged command in the foreground/terminal tab
            async def handle_stdout(text: str) -> None:
                await self._append_chunk(action.action_id, text, log_file_path, is_error=False)
                if on_chunk:
                    try:
                        await on_chunk(text)
                    except Exception:
                        pass

            async def handle_stderr(text: str) -> None:
                await self._append_chunk(action.action_id, text, log_file_path, is_error=True)
                if on_chunk:
                    try:
                        await on_chunk(text)
                    except Exception:
                        pass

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
            err_msg = "Job cancelled"
        except Exception as e:
            err_msg = str(e) or type(e).__name__
            await self._append_chunk(
                action.action_id,
                f"[Privileged execution error: {e}]\n",
                log_file_path,
                is_error=True,
            )
            if on_chunk:
                try:
                    await on_chunk(f"[Privileged execution error: {e}]\n")
                except Exception:
                    pass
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
            if on_chunk:
                try:
                    await on_chunk(text)
                except Exception:
                    pass

        raw_policy = getattr(self.gateway, "policy", "safe")
        policy_str = str(getattr(raw_policy, "value", raw_policy))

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
            scope=getattr(self.gateway, "scope", None),
        )

        err_msg = None
        findings_count = 0
        finding_buffer: List[BaseFinding] = []
        last_flush = asyncio.get_event_loop().time()

        async def flush_findings():
            nonlocal last_flush
            if not finding_buffer:
                return
            if self.store is not None:
                to_flush = list(finding_buffer)
                session_id = str(action.session_id)
                action_id = str(action.action_id)
                try:
                    await self.store.upsert_findings_batch(
                        session_id, to_flush, action_id=action_id
                    )
                except Exception:
                    try:
                        await self.store.upsert_findings_batch(
                            session_id, to_flush, action_id=action_id
                        )
                    except Exception as exc:
                        raise RuntimeError(
                            f"Failed to persist {len(to_flush)} finding(s) after retry: {exc}"
                        ) from exc
            finding_buffer.clear()
            last_flush = asyncio.get_event_loop().time()

        try:
            async for finding in adapter.execute_action(
                target=target,
                params=action.params or {},
                context=exec_context,
            ):
                findings_count += 1
                finding_buffer.append(finding)
                now = asyncio.get_event_loop().time()
                if len(finding_buffer) >= 50 or (now - last_flush) >= 0.25:
                    await flush_findings()

            await flush_findings()
        except asyncio.CancelledError:
            err_msg = "Job cancelled"
        except Exception as e:
            err_msg = str(e) or type(e).__name__
        finally:
            await self._complete_action_execution(
                action=action,
                job=job,
                log_file_path=log_file_path,
                start_time=start_time,
                end_label="Execution End",
                command_summary=f"Ran {action.tool_name}",
                err_msg=err_msg,
                findings_count=findings_count,
                remove_if_closed=False,
                on_complete=on_complete,
            )

    async def kill_job(self, action_id: UUID) -> bool:
        """Cancel and terminate an active execution."""
        job = self.get_job(action_id)
        if not job or job.status != JobStatusEnum.RUNNING:
            return False

        try:
            await self.runner.stop(str(action_id))
        except Exception:
            pass
        task = self.get_running_task(action_id)
        if task and not task.done():
            task.cancel()

        job.status = JobStatusEnum.FAILED
        self._notify_status(job)
        return True

    abort_action = kill_job

    async def evict_session(self, session_id: str) -> None:
        """Clean up and purge all tracked execution jobs, buffers, and state for a session."""
        target_jobs = [j for j in self.get_active_jobs() if str(j.session_id) == str(session_id)]
        for job in target_jobs:
            try:
                await self.kill_job(job.job_id)
            except Exception:
                pass
            self._active_jobs.pop(job.job_id, None)
            self._job_actions.pop(job.job_id, None)
            self._job_buffers.pop(job.job_id, None)
            self._running_tasks.pop(job.job_id, None)
            self.closed_job_ids.discard(str(job.job_id))

    async def evict_sessions(self, session_ids: set[str] | List[str]) -> None:
        """Clean up and purge all tracked execution jobs for multiple sessions."""
        for sid in session_ids:
            await self.evict_session(sid)

    async def shutdown(self) -> None:
        """Gracefully stop all running executions."""
        tasks = list(self._running_tasks.values())
        if tasks:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
