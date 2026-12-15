"""Focused lifecycle tests for #76 (bounded termination), #156 (phase outcomes), and #47 (abort/cancel/timeout)."""

import asyncio
import os
import sqlite3
import sys
from types import SimpleNamespace
from typing import Any, AsyncIterator, Dict, List, Optional
from uuid import UUID, uuid4

import pytest

from ether.core.executor import Executor
from ether.core.session import (
    ExecutionCompleted,
    ExecutionEvent,
    ExecutionFailed,
    ExecutionSession,
)
from ether.gateway.gate import ActionGateway
from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.registry.adapter import ToolAdapter
from ether.registry.registry import ToolRegistry
from ether.schemas.base import BaseFinding
from ether.schemas.network import NetworkHost
from ether.schemas.power import (
    ActionRequest,
    ActionSource,
    CallerIdentity,
    JobStatus,
    JobStatusEnum,
)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class _SyntheticSubprocessAdapter(ToolAdapter):
    """Synthetic subprocess adapter using python3 -c for hermetic process tests."""

    def __init__(self, script: str, name: str = "synthetic"):
        self._script = script
        self.name = name

    def validate_install(self) -> bool:
        return True

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
        return [sys.executable, "-c", self._script]

    async def parse_output(
        self,
        raw_stdout: str,
        target: BaseFinding,
        context: Optional[Dict[str, Any]] = None,
    ) -> AsyncIterator[BaseFinding]:
        line = raw_stdout.strip()
        if line.startswith("VALID:"):
            ip = line.split(":", 1)[1]
            yield NetworkHost.create(ip=ip)
        elif line.startswith("MALFORMED"):
            raise ValueError(f"Malformed record: {line}")


def _fast_executor(grace_sec: float = 0.2) -> Executor:
    settings = SimpleNamespace(execution=SimpleNamespace(stop_grace_sec=grace_sec))
    return Executor(settings=settings)


async def _make_session(
    executor: Optional[Executor] = None,
    adapter: Optional[ToolAdapter] = None,
    tool_name: str = "synthetic",
) -> tuple[GraphStore, str, ExecutionSession]:
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")
    registry = ToolRegistry()
    if adapter is not None:
        registry.tools[tool_name] = {
            "manifest": None,
            "adapter": adapter,
            "execution_tier": "subprocess",
        }
    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=executor or _fast_executor(),
    )
    return store, sess_id, session


# --- #76: Bounded process termination & shutdown ---


@pytest.mark.asyncio
async def test_stop_task_kills_sigterm_trapping_child_within_bound():
    script = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print(f'PID:{os.getpid()}', flush=True)\n"
        "time.sleep(30)\n"
    )
    executor = _fast_executor(grace_sec=0.15)
    adapter = _SyntheticSubprocessAdapter(script)
    target = NetworkHost.create(ip="127.0.0.1")

    pid_ready = asyncio.Event()
    child_pid: Optional[int] = None

    async def on_out(text: str) -> None:
        nonlocal child_pid
        for line in text.splitlines():
            if line.startswith("PID:"):
                child_pid = int(line.split(":", 1)[1])
                pid_ready.set()

    async def _consume() -> None:
        async for _ in executor.run(
            adapter, target, {}, task_id="trap-task", cwd=".", on_output=on_out
        ):
            pass

    runner_task = asyncio.create_task(_consume())
    await asyncio.wait_for(pid_ready.wait(), timeout=3.0)
    assert child_pid is not None
    assert _pid_alive(child_pid)

    loop = asyncio.get_running_loop()
    t0 = loop.time()
    await asyncio.wait_for(executor.stop_task("trap-task"), timeout=2.0)
    elapsed = loop.time() - t0

    assert elapsed < 1.5
    assert "trap-task" not in executor._active_processes
    exit_code = executor.get_exit_code("trap-task")
    assert exit_code is not None and exit_code < 0
    assert not _pid_alive(child_pid)

    await asyncio.gather(runner_task, return_exceptions=True)


@pytest.mark.asyncio
async def test_executor_shutdown_is_bounded_and_idempotent():
    script = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print(f'PID:{os.getpid()}', flush=True)\n"
        "time.sleep(30)\n"
    )
    executor = _fast_executor(grace_sec=0.15)
    adapter = _SyntheticSubprocessAdapter(script)
    target = NetworkHost.create(ip="127.0.0.1")

    pids: List[int] = []
    both_ready = asyncio.Event()

    async def on_out(text: str) -> None:
        for line in text.splitlines():
            if line.startswith("PID:"):
                pids.append(int(line.split(":", 1)[1]))
                if len(pids) == 2:
                    both_ready.set()

    async def _consume(tid: str) -> None:
        async for _ in executor.run(adapter, target, {}, task_id=tid, cwd=".", on_output=on_out):
            pass

    t1 = asyncio.create_task(_consume("t-1"))
    t2 = asyncio.create_task(_consume("t-2"))
    await asyncio.wait_for(both_ready.wait(), timeout=3.0)

    await asyncio.wait_for(executor.shutdown(), timeout=2.0)
    assert executor._active_processes == {}
    assert executor.get_exit_code("t-1") is not None
    assert executor.get_exit_code("t-2") is not None
    for pid in pids:
        assert not _pid_alive(pid)

    # Idempotent second call returns immediately
    await asyncio.wait_for(executor.shutdown(), timeout=0.5)
    await asyncio.gather(t1, t2, return_exceptions=True)


# --- #156 & #47: Phase outcomes, single terminal status, partial diffs, no orphans ---


@pytest.mark.asyncio
async def test_clean_exit_phase_outcomes_and_single_terminal_event():
    script = "print('VALID:10.0.0.1', flush=True)\nprint('VALID:10.0.0.2', flush=True)\n"
    adapter = _SyntheticSubprocessAdapter(script)
    store, sess_id, session = await _make_session(adapter=adapter)

    statuses: List[JobStatusEnum] = []
    session.add_status_listener(lambda j: statuses.append(j.status))

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action)
    events: List[ExecutionEvent] = [ev async for ev in session.subscribe(job_id)]

    terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
    assert len(terminal) == 1
    assert isinstance(terminal[0], ExecutionCompleted)
    assert terminal[0].persisted_findings_count == 2
    assert terminal[0].parse_errors_count == 0
    assert terminal[0].exit_code == 0
    assert terminal[0].phase_outcomes == {
        "process": "completed",
        "capture": "complete",
        "interpretation": "complete",
        "persistence": "persisted",
    }

    assert statuses == [JobStatusEnum.RUNNING, JobStatusEnum.DONE]
    report = session.get_outcome_report(job_id)
    assert report is not None
    assert report.findings_persisted == 2
    nodes = await store.get_all_nodes(sess_id)
    assert len(nodes) == 2
    await store.close()


@pytest.mark.asyncio
async def test_malformed_records_preserve_valid_findings_with_partial_interpretation():
    script = (
        "import sys\n"
        "sys.stdout.write('VALID:10.0.1.1\\n')\n"
        "sys.stdout.write('MALFORMED_LINE\\n')\n"
        "sys.stdout.write('VALID:10.0.1.2\\n')\n"
        "sys.stdout.write('MALFORMED_EOF')\n"
        "sys.stdout.flush()\n"
    )
    adapter = _SyntheticSubprocessAdapter(script)
    store, sess_id, session = await _make_session(adapter=adapter)

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action)
    events = [ev async for ev in session.subscribe(job_id)]

    terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
    assert len(terminal) == 1
    assert isinstance(terminal[0], ExecutionCompleted)
    assert terminal[0].persisted_findings_count == 2
    assert terminal[0].parse_errors_count == 2
    assert terminal[0].phase_outcomes == {
        "process": "completed",
        "capture": "complete",
        "interpretation": "partial",
        "persistence": "persisted",
    }
    nodes = await store.get_all_nodes(sess_id)
    assert len(nodes) == 2
    await store.close()


@pytest.mark.asyncio
async def test_timeout_emits_partial_diff_and_leaves_no_orphan():
    script = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print(f'PID:{os.getpid()}', flush=True)\n"
        "print('VALID:10.0.2.1', flush=True)\n"
        "time.sleep(30)\n"
    )
    adapter = _SyntheticSubprocessAdapter(script)
    executor = _fast_executor(grace_sec=0.15)
    store, sess_id, session = await _make_session(executor=executor, adapter=adapter)

    pids: List[int] = []
    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        timeout_seconds=0.3,
        triggered_by=ActionSource.USER,
    )

    async def on_chunk(text: str) -> None:
        for line in text.splitlines():
            if line.startswith("PID:"):
                pids.append(int(line.split(":", 1)[1]))

    job_id = await session.dispatch(action, on_chunk=on_chunk)
    events = [ev async for ev in session.subscribe(job_id)]

    terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
    assert len(terminal) == 1
    assert isinstance(terminal[0], ExecutionFailed)
    assert terminal[0].persisted_findings_count == 1
    assert terminal[0].phase_outcomes is not None
    assert terminal[0].phase_outcomes["process"] == "timed_out"
    assert terminal[0].phase_outcomes["capture"] == "incomplete"
    assert terminal[0].phase_outcomes["persistence"] == "persisted"

    assert pids and not _pid_alive(pids[0])

    compiler = GraphTelemetryCompiler(store, sess_id, execution_session=session)
    diff = await compiler.compute_graph_diff(action_id=str(job_id))
    assert diff["total_delta_count"] == 1
    await store.close()


@pytest.mark.asyncio
async def test_abort_kill_job_emits_single_terminal_status_partial_diff_and_no_orphan():
    script = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print(f'PID:{os.getpid()}', flush=True)\n"
        "print('VALID:10.0.3.1', flush=True)\n"
        "time.sleep(30)\n"
    )
    adapter = _SyntheticSubprocessAdapter(script)
    executor = _fast_executor(grace_sec=0.15)
    store, sess_id, session = await _make_session(executor=executor, adapter=adapter)

    statuses: List[JobStatus] = []
    session.add_status_listener(lambda j: statuses.append(j.model_copy()))

    pid_ready = asyncio.Event()
    finding_ready = asyncio.Event()
    pids: List[int] = []

    async def on_chunk(text: str) -> None:
        for line in text.splitlines():
            if line.startswith("PID:"):
                pids.append(int(line.split(":", 1)[1]))
                pid_ready.set()
            elif line.startswith("VALID:"):
                finding_ready.set()

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action, on_chunk=on_chunk)
    await asyncio.wait_for(pid_ready.wait(), timeout=3.0)
    await asyncio.wait_for(finding_ready.wait(), timeout=3.0)
    await asyncio.sleep(0.05)

    assert await session.kill_job(job_id) is True
    assert await session.kill_job(job_id) is False  # Idempotent: cannot kill twice

    events = [ev async for ev in session.subscribe(job_id)]
    terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
    assert len(terminal) == 1
    assert isinstance(terminal[0], ExecutionFailed)
    assert terminal[0].persisted_findings_count == 1
    assert terminal[0].phase_outcomes is not None
    assert terminal[0].phase_outcomes["process"] == "cancelled"

    # Exactly one RUNNING and one terminal FAILED status notification
    assert [s.status for s in statuses] == [JobStatusEnum.RUNNING, JobStatusEnum.FAILED]
    assert pids and not _pid_alive(pids[0])

    compiler = GraphTelemetryCompiler(store, sess_id, execution_session=session)
    diff = await compiler.compute_graph_diff(action_id=str(job_id))
    assert diff["total_delta_count"] == 1
    await store.close()


@pytest.mark.asyncio
async def test_reader_error_records_capture_error_outcome():
    script = "print('VALID:10.0.4.1', flush=True)\n"
    adapter = _SyntheticSubprocessAdapter(script)
    executor = _fast_executor()
    target = NetworkHost.create(ip="127.0.0.1")

    async def failing_sink(_text: str) -> None:
        raise OSError("synthetic reader sink error")

    with pytest.raises(OSError, match="synthetic reader sink error"):
        async for _ in executor.run_tool(
            adapter, target, {}, task_id="reader-err", cwd=".", on_output=failing_sink
        ):
            pass

    outcome = executor.get_run_outcome("reader-err")
    assert outcome is not None
    assert outcome.capture_complete is False
    assert any("synthetic reader sink error" in e for e in outcome.stream_errors)


@pytest.mark.asyncio
async def test_failed_findings_write_reports_zero_persisted_counts():
    script = "print('VALID:10.0.5.1', flush=True)\n"
    adapter = _SyntheticSubprocessAdapter(script)
    store, sess_id, session = await _make_session(adapter=adapter)

    async def fail_upsert(*args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("simulated db write failure")

    store.upsert_findings_batch = fail_upsert  # type: ignore[method-assign]

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action)
    events = [ev async for ev in session.subscribe(job_id)]

    terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
    assert len(terminal) == 1
    assert isinstance(terminal[0], ExecutionFailed)
    assert terminal[0].persisted_findings_count == 0
    assert terminal[0].findings_count == 0
    assert terminal[0].phase_outcomes is not None
    assert terminal[0].phase_outcomes["persistence"] == "failed"

    report = session.get_outcome_report(job_id)
    assert report is not None
    assert report.findings_parsed == 1
    assert report.findings_persisted == 0
    assert report.persistence_outcome == "failed"
    await store.close()


@pytest.mark.asyncio
async def test_failed_event_append_reports_partial_persistence_when_findings_saved():
    script = "print('VALID:10.0.6.1', flush=True)\n"
    adapter = _SyntheticSubprocessAdapter(script)
    store, sess_id, session = await _make_session(adapter=adapter)

    async def fail_append(*args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("simulated event log write failure")

    store.append_event = fail_append  # type: ignore[method-assign]

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action)
    events = [ev async for ev in session.subscribe(job_id)]

    terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
    assert len(terminal) == 1
    assert isinstance(terminal[0], ExecutionFailed)
    assert terminal[0].persisted_findings_count == 1
    assert terminal[0].phase_outcomes is not None
    assert terminal[0].phase_outcomes["persistence"] == "partial"
    await store.close()


@pytest.mark.asyncio
async def test_session_shutdown_cancels_running_tasks_and_cleans_up():
    script = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print(f'PID:{os.getpid()}', flush=True)\n"
        "time.sleep(30)\n"
    )
    adapter = _SyntheticSubprocessAdapter(script)
    executor = _fast_executor(grace_sec=0.15)
    store, sess_id, session = await _make_session(executor=executor, adapter=adapter)

    pid_ready = asyncio.Event()
    pids: List[int] = []

    async def on_chunk(text: str) -> None:
        for line in text.splitlines():
            if line.startswith("PID:"):
                pids.append(int(line.split(":", 1)[1]))
                pid_ready.set()

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="synthetic",
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action, on_chunk=on_chunk)
    await asyncio.wait_for(pid_ready.wait(), timeout=3.0)

    await asyncio.wait_for(session.shutdown(timeout_seconds=2.0), timeout=3.0)
    await asyncio.wait_for(session.shutdown(timeout_seconds=1.0), timeout=1.5)  # Idempotent

    job = session.get_job(job_id)
    assert job is not None
    assert job.status == JobStatusEnum.FAILED
    assert pids and not _pid_alive(pids[0])
    await store.close()
