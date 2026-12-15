from typing import Any, AsyncIterator, Callable, Dict, List, Optional
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import pytest

from ether.core.session import (
    ExecutionChunk,
    ExecutionCompleted,
    ExecutionSession,
)
from ether.gateway.gate import ActionGateway, ActionValidationError, GatePolicy
from ether.graph.store import GraphStore
from ether.registry.adapter import ToolAdapter
from ether.registry.registry import ToolRegistry
from ether.schemas.base import BaseFinding
from ether.schemas.power import ActionRequest, ActionSource, CallerIdentity, JobStatusEnum


class FakeInMemoryRunner:
    """In-memory CommandRunner for hermetic testing without OS processes."""

    def __init__(self, output_chunks: Optional[List[str]] = None, fail_with: Optional[str] = None):
        self.output_chunks = output_chunks or ["Discovered host 10.0.0.1\n", "Port 80 OPEN\n"]
        self.fail_with = fail_with
        self.stopped_tasks: List[str] = []
        self.executed_calls: List[Dict[str, Any]] = []

    async def run(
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
    ) -> AsyncIterator[BaseFinding]:
        self.executed_calls.append(
            {
                "adapter": adapter,
                "target": target,
                "params": params,
                "task_id": task_id,
                "use_shell": use_shell,
            }
        )
        if self.fail_with:
            if on_error_output:
                await on_error_output(self.fail_with)
            raise RuntimeError(self.fail_with)

        for chunk in self.output_chunks:
            if on_output:
                await on_output(chunk)

        # Emit finding
        yield BaseFinding(
            schema_type="network.host",
            pik={"ip": "10.0.0.1"},
            data={"status": "up"},
            status="confirmed",
        )

    async def stop(self, task_id: str) -> None:
        self.stopped_tasks.append(task_id)


class RecordingSuspendContext:
    def __init__(self):
        self.suspended = False
        self.resumed = False

    from contextlib import contextmanager

    @contextmanager
    def suspend(self):
        self.suspended = True
        try:
            yield
        finally:
            self.resumed = True


@pytest.mark.asyncio
async def test_execution_session_dispatch_and_events():
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner()
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)

    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="nmap",
        params={"flags": "-p 80 10.0.0.1"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    chunks_received = []
    completed_called = False

    async def on_chunk(text: str):
        chunks_received.append(text)

    async def on_complete():
        nonlocal completed_called
        completed_called = True

    # Dispatch action
    job_id = await session.dispatch(
        action,
        on_chunk=on_chunk,
        on_complete=on_complete,
    )
    assert job_id == action.action_id

    # Wait for completion
    task = session.get_running_task(job_id)
    if task:
        await task

    assert completed_called is True
    assert len(chunks_received) == 2
    assert "Discovered host 10.0.0.1\n" in chunks_received

    # Verify history buffer
    history = session.get_output_history(job_id)
    assert len(history) == 2

    # Verify job status
    job = session.get_job(job_id)
    assert job is not None
    assert job.status == JobStatusEnum.DONE

    await store.close()


@pytest.mark.asyncio
async def test_execution_session_typed_subscription():
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner(output_chunks=["Line 1\n", "Line 2\n"])
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)

    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="whois",
        params={"flags": "example.com"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    await session.dispatch(action)

    # Subscribe to typed events
    events = []
    async for ev in session.subscribe(action.action_id):
        events.append(ev)

    types = [type(e) for e in events]
    assert ExecutionChunk in types
    assert ExecutionCompleted in types

    await store.close()


@pytest.mark.asyncio
async def test_execution_session_kill_job():
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner()
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)

    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="nmap",
        params={"flags": "-sV 10.0.0.1"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    job_id = await session.dispatch(action)
    killed = await session.kill_job(job_id)
    assert killed is True
    assert str(job_id) in runner.stopped_tasks

    await store.close()


@pytest.mark.asyncio
async def test_execution_session_cancel_coroutine():
    """Verify that abort_action / kill_job cancels an in-process native coroutine task."""
    import asyncio

    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    class SlowCoroutineAdapter(ToolAdapter):
        execution_tier = "coroutine"

        def validate_install(self) -> bool:
            return True

        def build_command(self, target, params):
            return ["slow_tool"]

        async def parse_output(self, raw_stdout, target, context=None):
            return
            yield

        async def execute_action(self, target, params, context):
            await context.spool_line("Slow task started")
            await asyncio.sleep(60.0)
            yield target

    adapter = SlowCoroutineAdapter()
    registry = ToolRegistry()
    registry.tools["slow_tool"] = {
        "manifest": None,
        "adapter": adapter,
        "execution_tier": "coroutine",
    }

    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=FakeInMemoryRunner(),
    )

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="slow_tool",
        params={},
        triggered_by=ActionSource.USER,
        is_explicit_shell=False,
    )

    job_id = await session.dispatch(action)
    await asyncio.sleep(0.02)  # Give coroutine a moment to start

    # Check task is running
    task = session.get_running_task(job_id)
    assert task is not None
    assert not task.done()

    # Abort action
    aborted = await session.abort_action(job_id)
    assert aborted is True

    # Allow cancellation and cleanup to propagate
    await asyncio.sleep(0.1)
    assert task.done()
    job = session.get_job(job_id)
    assert job.status == JobStatusEnum.FAILED

    await store.close()


@pytest.mark.asyncio
async def test_privileged_action_cached_credentials_no_suspend():
    """When sudo credentials are authenticated (sudo -n true succeeds), TUI is not suspended."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner(output_chunks=["uid=0(root) gid=0(root)\n"])
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )
    suspend_ctx = RecordingSuspendContext()

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="sudo",
        params={"flags": "whoami"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    chunks_received = []

    async def on_chunk(t: str):
        chunks_received.append(t)

    with (
        patch("shutil.which", return_value="/usr/bin/sudo"),
        patch("subprocess.run") as mock_subproc,
    ):
        mock_subproc.return_value = MagicMock(returncode=0)

        job_id = await session.dispatch(action, suspend_context=suspend_ctx, on_chunk=on_chunk)
        task = session.get_running_task(job_id)
        if task:
            await task

    # TUI was NOT suspended because credentials were already cached
    assert suspend_ctx.suspended is False
    assert len(runner.executed_calls) == 1
    call_params = runner.executed_calls[0]["params"]["flags"]
    assert call_params == "sudo whoami"
    assert any("uid=0(root)" in c for c in chunks_received)

    job = session.get_job(job_id)
    assert job.status == JobStatusEnum.DONE
    await store.close()


@pytest.mark.asyncio
async def test_privileged_action_prompt_and_resume_stream():
    """When sudo credentials are expired (sudo -n true fails), TUI suspends for sudo -v, then resumes and streams."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner(output_chunks=["Nmap scan report for 10.0.0.1\n", "Port 22 OPEN\n"])
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )
    suspend_ctx = RecordingSuspendContext()

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="sudo",
        params={"flags": "nmap -sS 10.0.0.1"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    chunks_received = []

    async def on_chunk(t: str):
        chunks_received.append(t)

    def fake_subprocess_run(cmd, **kwargs):
        if cmd == ["sudo", "-n", "true"]:
            return MagicMock(returncode=1)  # Needs auth!
        elif cmd == ["sudo", "-v"]:
            return MagicMock(returncode=0)  # Sudo -v authenticated successfully
        return MagicMock(returncode=0)

    with (
        patch("shutil.which", return_value="/usr/bin/sudo"),
        patch("subprocess.run", side_effect=fake_subprocess_run),
    ):
        job_id = await session.dispatch(action, suspend_context=suspend_ctx, on_chunk=on_chunk)
        task = session.get_running_task(job_id)
        if task:
            await task

    # TUI was suspended for authentication, then resumed
    assert suspend_ctx.suspended is True
    assert suspend_ctx.resumed is True

    # Output chunks were streamed into on_chunk!
    assert any("Authentication required" in c for c in chunks_received)
    assert any("Sudo credentials validated" in c for c in chunks_received)
    assert any("Nmap scan report" in c for c in chunks_received)

    assert len(runner.executed_calls) == 1
    assert runner.executed_calls[0]["params"]["flags"] == "sudo nmap -sS 10.0.0.1"

    job = session.get_job(job_id)
    assert job.status == JobStatusEnum.DONE
    await store.close()


@pytest.mark.asyncio
async def test_privileged_action_auth_failure():
    """When sudo password prompt fails or is cancelled, execution stops and job fails."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner()
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )
    suspend_ctx = RecordingSuspendContext()

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="sudo",
        params={"flags": "whoami"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    chunks_received = []

    async def on_chunk(t: str):
        chunks_received.append(t)

    def fake_subprocess_run(cmd, **kwargs):
        if cmd == ["sudo", "-n", "true"]:
            return MagicMock(returncode=1)
        elif cmd == ["sudo", "-v"]:
            return MagicMock(returncode=1)  # Auth cancelled or incorrect password
        return MagicMock(returncode=0)

    with (
        patch("shutil.which", return_value="/usr/bin/sudo"),
        patch("subprocess.run", side_effect=fake_subprocess_run),
    ):
        job_id = await session.dispatch(action, suspend_context=suspend_ctx, on_chunk=on_chunk)
        task = session.get_running_task(job_id)
        if task:
            await task

    assert suspend_ctx.suspended is True
    # Command was NEVER executed via runner
    assert len(runner.executed_calls) == 0

    job = session.get_job(job_id)
    assert job.status == JobStatusEnum.FAILED
    assert any("Sudo authentication failed" in c for c in chunks_received)
    await store.close()


@pytest.mark.asyncio
async def test_privileged_action_deduplicates_sudo_flags():
    """Redundant sudo prefixes (!sudo sudo whoami) are safely deduplicated to a single sudo invocation."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner(output_chunks=["root\n"])
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="sudo",
        params={"flags": "sudo whoami"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    with (
        patch("shutil.which", return_value="/usr/bin/sudo"),
        patch("subprocess.run", return_value=MagicMock(returncode=0)),
    ):
        job_id = await session.dispatch(action)
        task = session.get_running_task(job_id)
        if task:
            await task

    assert len(runner.executed_calls) == 1
    assert runner.executed_calls[0]["params"]["flags"] == "sudo whoami"
    await store.close()


@pytest.mark.asyncio
async def test_privileged_action_missing_sudo_binary():
    """When sudo is not installed on PATH, job cleanly fails."""
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    runner = FakeInMemoryRunner()
    registry = ToolRegistry()
    gateway = ActionGateway(registry, store)
    session = ExecutionSession(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=runner,
    )

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="sudo",
        params={"flags": "whoami"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )

    chunks_received = []

    async def on_chunk(t: str):
        chunks_received.append(t)

    with patch("shutil.which", return_value=None):
        job_id = await session.dispatch(action, on_chunk=on_chunk)
        task = session.get_running_task(job_id)
        if task:
            await task

    job = session.get_job(job_id)
    assert job.status == JobStatusEnum.FAILED
    assert any("'sudo' binary not found" in c for c in chunks_received)
    await store.close()


@pytest.mark.asyncio
async def test_execution_session_create_factory():
    store = GraphStore(":memory:")
    await store.initialize()

    # 1. Zero-boilerplate factory
    session = ExecutionSession.create(store)
    assert session.store is store
    assert session.gateway is not None
    assert session.registry is not None
    assert session.runner is not None

    # 2. ActionGateway factory
    gateway = ActionGateway(registry=session.registry, store=store)
    gateway_session = gateway.create_session()
    assert gateway_session.gateway is gateway
    assert gateway_session.store is store

    await store.close()


@pytest.mark.asyncio
async def test_execution_session_uses_executor_directly_and_no_subprocess_runner():
    import ether.core.session as session_mod
    from ether.core.executor import Executor

    assert not hasattr(session_mod, "SubprocessCommandRunner")

    store = GraphStore(":memory:")
    await store.initialize()
    session = ExecutionSession.create(store)
    assert isinstance(session.runner, Executor)
    await store.close()


@pytest.mark.asyncio
async def test_execution_session_normalizes_flags_param_before_validation():
    from ether.schemas.network import NetworkHost

    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    host = NetworkHost.create(ip="10.10.10.5")
    host_id = await store.upsert_finding(sess_id, host)

    seen_params = {}

    class InspectingAdapter(ToolAdapter):
        name = "inspect_tool"
        execution_tier = "coroutine"

        def validate_install(self):
            return True

        def build_command(self, target, params):
            return ["inspect"]

        async def parse_output(self, raw_stdout, target, context=None):
            if False:
                yield target

        async def execute_action(self, target, params, context):
            seen_params.update(params)
            if False:
                yield target

    registry = ToolRegistry()
    registry.tools["inspect_tool"] = {
        "manifest": None,
        "adapter": InspectingAdapter(),
        "execution_tier": "coroutine",
    }

    validated_flags = []

    class RecordingGateway(ActionGateway):
        async def validate_action(self, action):
            validated_flags.append(action.params.get("flags"))
            return await super().validate_action(action)

    gateway = RecordingGateway(registry, store)
    session = ExecutionSession.create(store, gateway=gateway, registry=registry)

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="inspect_tool",
        target_entity_id=host_id,
        params={"flags": ["-sV", "$TARGET"]},
        triggered_by=ActionSource.USER,
    )
    job_id = await session.dispatch(action)
    task = session.get_running_task(job_id)
    if task:
        await task

    assert validated_flags == [["-sV", "10.10.10.5"]]
    assert seen_params["flags"] == ["-sV", "10.10.10.5"]
    assert action.params["flags"] == ["-sV", "$TARGET"]
    vector = ("", "a b", "重复", "a b", "--", "trailing ")
    protected = action.model_copy(
        update={"action_id": uuid4(), "authorized_args": vector, "params": {"flags": list(vector)}}
    )
    with pytest.raises(ActionValidationError):
        await session.dispatch(protected)
    assert seen_params["flags"] == ["-sV", "10.10.10.5"]
    gateway = RecordingGateway(registry, store, policy=GatePolicy.UNRESTRICTED)
    session = ExecutionSession.create(store, gateway=gateway, registry=registry)
    task_id = await session.dispatch(protected)
    pending = session.get_running_task(task_id)
    if pending:
        await pending
    assert validated_flags[-1] == seen_params["flags"] == list(vector)
    altered = protected.model_copy(update={"params": {"flags": ["different"]}})
    with pytest.raises(PermissionError, match="changed after authorization"):
        await session.dispatch(altered)

    await store.close()


@pytest.mark.asyncio
async def test_execution_session_single_spool_deque_and_audit_record(tmp_path):
    from ether.common.forensic_log import ForensicLogManager, LogSpooler

    db_path = str(tmp_path / "ether.db")
    store = GraphStore(db_path)
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")

    class EmitAdapter(ToolAdapter):
        name = "emit_tool"
        execution_tier = "coroutine"

        def validate_install(self):
            return True

        def build_command(self, target, params):
            return ["emit"]

        async def parse_output(self, raw_stdout, target, context=None):
            if False:
                yield target

        async def execute_action(self, target, params, context):
            await context.spool_line("hello-spool\n")
            if False:
                yield target

    registry = ToolRegistry()
    registry.tools["emit_tool"] = {
        "manifest": None,
        "adapter": EmitAdapter(),
        "execution_tier": "coroutine",
    }
    session = ExecutionSession.create(store, registry=registry)

    spooler_init_calls = []
    orig_init = LogSpooler.__init__

    def spy_init(self_spool, *args, **kwargs):
        spooler_init_calls.append(args)
        return orig_init(self_spool, *args, **kwargs)

    action = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        action_id=uuid4(),
        session_id=UUID(sess_id),
        tool_name="emit_tool",
        params={"target": "10.0.0.1"},
        triggered_by=ActionSource.USER,
    )

    with patch.object(LogSpooler, "__init__", spy_init):
        from ether.core.session import ByteBoundedRingBuffer

        job_id = await session.dispatch(action)
        assert isinstance(session._job_buffers[job_id], ByteBoundedRingBuffer)
        assert session._job_buffers[job_id].max_chunks == 5000
        task = session.get_running_task(job_id)
        if task:
            await task

    assert len(spooler_init_calls) == 1
    job = session.get_job(job_id)
    assert job.status == JobStatusEnum.DONE
    assert job.exit_code == 0

    log_content = ForensicLogManager.read_action_log(
        str(action.action_id), session_id=sess_id, data_dir=str(tmp_path)
    )
    assert log_content is not None
    assert "hello-spool" in log_content

    is_valid, records = ForensicLogManager.verify_session_audit(sess_id, data_dir=str(tmp_path))
    assert is_valid
    assert len(records) == 1
    assert records[0]["action_id"] == str(action.action_id)

    await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "recover"),
    [("finding", False), ("finding", True), ("event", False), ("event", True), ("cancel", False)],
)
async def test_execution_session_retries_and_reports_persistence_failures(
    tmp_path, monkeypatch, failure, recover
):
    import asyncio
    from unittest.mock import AsyncMock

    from ether.core.session import ExecutionFailed

    store = GraphStore(":memory:")
    try:
        await store.initialize()
        workspace_id = await store.create_workspace("TestWS")
        session_id = await store.create_session(workspace_id, "TestSess")
        registry = ToolRegistry()
        session = ExecutionSession(
            store=store,
            gateway=ActionGateway(registry, store),
            registry=registry,
            command_runner=FakeInMemoryRunner(),
            data_dir=str(tmp_path),
        )
        action = ActionRequest(
            caller=CallerIdentity.local_cli("fixture"),
            session_id=UUID(session_id),
            tool_name="nmap",
            params={"flags": "-p 80 10.0.0.1"},
            triggered_by=ActionSource.USER,
            is_explicit_shell=True,
        )
        method = "upsert_findings_batch" if failure == "finding" else "append_event"
        original = getattr(store, method)

        async def persist(*args, **kwargs):
            if failure == "cancel":
                raise asyncio.CancelledError
            if recover and write.await_count == 2:
                return await original(*args, **kwargs)
            raise RuntimeError("disk unavailable")

        write = AsyncMock(side_effect=persist)
        monkeypatch.setattr(store, method, write)

        job_id = await session.dispatch(action)
        events = [event async for event in session.subscribe(job_id)]
        job = session.get_job(job_id)
        assert job is not None
        if failure == "cancel":
            assert write.await_count == 1
            assert job.status == JobStatusEnum.FAILED
            assert isinstance(events[-1], ExecutionFailed)
            assert "cancelled during action event persistence" in events[-1].error
            return

        assert write.await_count == 2
        first, second = write.await_args_list
        assert first == second
        if failure == "finding":
            assert len(first.args[1]) == 1
        if recover:
            assert job.status == JobStatusEnum.DONE
            assert isinstance(events[-1], ExecutionCompleted)
        else:
            assert job.status == JobStatusEnum.FAILED
            assert isinstance(events[-1], ExecutionFailed)
            assert job.error_snippet == events[-1].error
            assert failure in events[-1].error.lower()
            assert "disk unavailable" in events[-1].error
    finally:
        await store.close()
