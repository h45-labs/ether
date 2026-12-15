"""Asynchronous tool execution engine."""

import asyncio
import codecs
import logging
import os
import shlex
import shutil
import sqlite3
from collections import deque
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable, Coroutine, Dict, Optional, Sequence, Tuple

from ether.common import strip_ansi
from ether.common.evidence import EvidenceCaptureWriter
from ether.common.forensic_log import LogSpooler
from ether.core.container import ContainerizedToolRunner
from ether.graph.store import GraphStore
from ether.registry.adapter import ToolAdapter
from ether.schemas.base import BaseFinding

logger = logging.getLogger(__name__)


def sanitize_subprocess_env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Sanitize environment variables passed to child subprocesses to prevent secret leakage."""
    base_env = env if env is not None else os.environ.copy()
    sensitive_prefixes = (
        "ETHER_",
        "OPENAI_",
        "GROQ_",
        "ANTHROPIC_",
        "OPENROUTER_",
        "GEMINI_",
        "GROK_",
        "MISTRAL_",
        "COHERE_",
        "DEEPSEEK_",
        "PERPLEXITY_",
        "PPLX_",
        "HUGGINGFACE_",
        "HF_",
        "GITHUB_",
        "AWS_",
        "AZURE_",
        "GOOGLE_",
        "SSH_",
        "DOCKER_",
        "NPM_",
    )
    sensitive_suffixes = (
        "_KEY",
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_PASS",
        "_AUTH",
    )
    sensitive_exact = {
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SESSION_TOKEN",
        "AWS_SECURITY_TOKEN",
        "AWS_PROFILE",
        "AZURE_CLIENT_SECRET",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "API_KEY",
        "SECRET_KEY",
        "PRIVATE_KEY",
        "VAULT_TOKEN",
        "SSH_PRIVATE_KEY",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "DATABASE_URL",
        "DOCKER_PASSWORD",
        "NPM_TOKEN",
    }
    return {
        k: v
        for k, v in base_env.items()
        if not any(k.upper().startswith(p) for p in sensitive_prefixes)
        and not any(k.upper().endswith(s) for s in sensitive_suffixes)
        and k.upper() not in sensitive_exact
    }


class StreamTarpitGuard:
    """Detects delay-tarpits (sub-byte trickle) and infinite banner loops."""

    def __init__(self, window_seconds: float = 15.0, min_bytes_per_sec: float = 10.0):
        self.window_seconds = window_seconds
        self.min_bytes_per_sec = min_bytes_per_sec
        self._chunks: deque[Tuple[float, int, int]] = deque()
        self._first_chunk_time: Optional[float] = None
        self._last_finding_time: Optional[float] = None

    def record_finding(self, current_time: float) -> None:
        self._last_finding_time = current_time

    def check_chunk(
        self, chunk_len: int, chunk_bytes: bytes, current_time: float
    ) -> Tuple[bool, str]:
        """Evaluate incoming stream chunk. Returns (is_tarpit, reason)."""
        if self._first_chunk_time is None:
            self._first_chunk_time = current_time
            self._last_finding_time = current_time

        chunk_hash = hash(chunk_bytes[:256])
        self._chunks.append((current_time, chunk_len, chunk_hash))

        while self._chunks and (current_time - self._chunks[0][0]) > self.window_seconds:
            self._chunks.popleft()

        elapsed = current_time - self._first_chunk_time
        if elapsed < self.window_seconds:
            return False, ""

        total_window_bytes = sum(c[1] for c in self._chunks)
        effective_window = max(1.0, current_time - self._chunks[0][0])
        throughput = total_window_bytes / effective_window
        if throughput < self.min_bytes_per_sec and len(self._chunks) >= 3:
            return (
                True,
                f"Delay-tarpit detected: stream throughput {throughput:.1f} B/s over {effective_window:.1f}s",
            )

        if len(self._chunks) >= 5:
            hashes = [c[2] for c in self._chunks]
            if len(set(hashes)) == 1:
                no_finding_elapsed = current_time - (
                    self._last_finding_time or self._first_chunk_time
                )
                if no_finding_elapsed >= self.window_seconds:
                    return (
                        True,
                        f"Banner loop detected: identical chunk repeating for {no_finding_elapsed:.1f}s with 0 findings",
                    )

        return False, ""


@dataclass(frozen=True)
class ExecutorRunOutcome:
    """Per-task process, capture, and interpretation diagnostics from Executor."""

    exit_code: Optional[int] = None
    parse_errors: int = 0
    stream_errors: Tuple[str, ...] = ()
    timed_out: bool = False
    tarpit_aborted: bool = False
    cancelled: bool = False
    capture_complete: bool = True


_MACRO_TOKENS = ("{target}", "{domain}", "{url}", "{ip}", "{port}", "{wordlist")


def _expand_authorized_macros(
    adapter: ToolAdapter,
    target: BaseFinding,
    authorized_args: Tuple[str, ...],
    data_dir: Optional[str] = None,
) -> Tuple[str, ...]:
    """Deterministically expand authorized macro tokens against the verified target."""
    if not any(any(m in tok for m in _MACRO_TOKENS) for tok in authorized_args):
        return authorized_args
    tokens = list(authorized_args)
    if any("{port}" in tok for tok in tokens):
        port_val = adapter.extract_port(target)
        port_str = str(port_val) if port_val else ""
        resolved: list[str] = []
        skip_next = False
        for idx, tok in enumerate(tokens):
            if skip_next:
                skip_next = False
                continue
            if tok == "-p" and idx + 1 < len(tokens) and tokens[idx + 1] == "{port}":
                if port_str:
                    resolved.extend(["-p", port_str])
                skip_next = True
                continue
            updated = tok.replace("{port}", port_str)
            if updated:
                resolved.append(updated)
        tokens = resolved
    return tuple(adapter.expand_flag_macros(tokens, target, data_dir=data_dir))


def _verify_post_transform_command(
    adapter: ToolAdapter,
    command: Sequence[Any],
    authorized_args: Tuple[str, ...],
    *,
    use_shell: bool = False,
    extra_args_validator: Optional[Callable[[str, Tuple[str, ...]], None]] = None,
    target: Optional[BaseFinding] = None,
    data_dir: Optional[str] = None,
) -> Tuple[str, ...]:
    """Verify post-transformation command preserves exact authorized_args boundaries."""
    if use_shell:
        raise PermissionError("Shell execution is disallowed when authorized_args is enforced.")
    if not isinstance(command, (list, tuple)) or len(command) < 1:
        raise PermissionError("Adapter produced an empty or invalid command vector.")

    validated_cmd: list[str] = []
    for idx, item in enumerate(command):
        if not isinstance(item, str):
            raise PermissionError(
                f"Post-transformation command element {idx} must be a string, got {type(item).__name__}."
            )
        if "\x00" in item or "\r" in item or "\n" in item:
            raise PermissionError(
                f"Post-transformation command element {idx} contains disallowed control characters."
            )
        validated_cmd.append(item)

    if not validated_cmd[0]:
        raise PermissionError("Post-transformation command executable cannot be empty.")

    accepted_vectors: list[Tuple[str, ...]] = [authorized_args]
    if target is not None:
        expanded = _expand_authorized_macros(adapter, target, authorized_args, data_dir=data_dir)
        if expanded != authorized_args:
            accepted_vectors.append(expanded)

    cmd_args = tuple(validated_cmd[1:])
    if cmd_args in accepted_vectors:
        return tuple(validated_cmd)

    extra_candidates: list[Tuple[str, ...]] = []
    for candidate_args in accepted_vectors:
        n = len(candidate_args)
        if n == 0:
            extra_candidates.append(cmd_args)
        else:
            for start in range(len(cmd_args) - n + 1):
                if cmd_args[start : start + n] == candidate_args:
                    extra_candidates.append(cmd_args[:start] + cmd_args[start + n :])
    if not extra_candidates:
        raise PermissionError(
            "Post-transformation command arguments do not preserve authorized_args."
        )

    tool_name = getattr(adapter, "name", "") or adapter.__class__.__name__
    if extra_args_validator is None:
        raise PermissionError(
            f"Adapter '{tool_name}' introduced unauthorized arguments beyond authorized_args."
        )

    last_err: Optional[Exception] = None
    for extra in extra_candidates:
        if not extra:
            return tuple(validated_cmd)
        try:
            extra_args_validator(tool_name, extra)
            return tuple(validated_cmd)
        except PermissionError as exc:
            last_err = exc
    if last_err is not None:
        raise last_err
    raise PermissionError(
        f"Adapter '{tool_name}' introduced unauthorized arguments beyond authorized_args."
    )


class Executor:
    """Executes tools and manages their lifecycle and output persistence."""

    def __init__(self, store: Optional[GraphStore] = None, settings: Optional[Any] = None):
        self.store = store
        self._settings = settings
        exec_cfg = getattr(settings, "execution", None)
        self._loop_yield_sec: float = float(getattr(exec_cfg, "loop_yield_sec", 0.01))
        self._stream_chunk_bytes: int = int(getattr(exec_cfg, "stream_chunk_bytes", 65536))
        self._tarpit_window_sec: float = float(getattr(exec_cfg, "tarpit_window_sec", 15.0))
        self._tarpit_min_bps: float = float(getattr(exec_cfg, "tarpit_min_bps", 10.0))
        self._stop_grace_sec: float = float(getattr(exec_cfg, "stop_grace_sec", 1.5))
        self._privilege_drop_caps: bool = bool(getattr(exec_cfg, "privilege_drop_caps", False))
        self._privilege_use_netns: bool = bool(getattr(exec_cfg, "privilege_use_netns", False))
        self._netns_cidrs = tuple(getattr(exec_cfg, "privilege_netns_allowed_cidrs", ()))
        self._privilege_uds_path: Optional[str] = getattr(exec_cfg, "privilege_uds_path", None)
        self._active_processes: Dict[str, asyncio.subprocess.Process] = {}
        self._last_exit_codes: Dict[str, int] = {}
        self._last_run_outcomes: Dict[str, ExecutorRunOutcome] = {}

    def check_isolation(self, adapter: ToolAdapter) -> None:
        """In-process adapter overrides cannot execute inside a subprocess namespace."""
        if (
            self._privilege_use_netns
            and type(adapter).execute_action is not ToolAdapter.execute_action
        ):
            raise PermissionError("Network isolation requires a subprocess-only adapter")

    def get_exit_code(self, task_id: str) -> Optional[int]:
        """Return the last recorded process exit code for a task ID, if available."""
        return self._last_exit_codes.get(task_id)

    def get_run_outcome(self, task_id: str) -> Optional[ExecutorRunOutcome]:
        """Return the last recorded phase diagnostics for a task ID, if available."""
        return self._last_run_outcomes.get(task_id)

    async def _terminate_process(
        self, process: Any, grace_seconds: Optional[float] = None
    ) -> Optional[int]:
        """Terminate a subprocess with bounded SIGTERM grace followed by bounded SIGKILL."""
        if getattr(process, "returncode", None) is not None:
            return process.returncode

        grace = self._stop_grace_sec if grace_seconds is None else max(0.01, float(grace_seconds))
        kill_wait = min(grace, 1.0)
        try:
            with suppress(ProcessLookupError, OSError):
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=grace)
                return getattr(process, "returncode", None)
            except (asyncio.TimeoutError, TimeoutError):
                pass

            if getattr(process, "returncode", None) is None:
                with suppress(ProcessLookupError, OSError):
                    process.kill()
                try:
                    await asyncio.wait_for(process.wait(), timeout=kill_wait)
                except (asyncio.TimeoutError, TimeoutError):
                    logger.warning(
                        "Process %s did not exit within kill bound", getattr(process, "pid", "?")
                    )
        except asyncio.CancelledError:
            if getattr(process, "returncode", None) is None:
                with suppress(ProcessLookupError, OSError):
                    process.kill()
            raise
        return getattr(process, "returncode", None)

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
        evidence_writer: Optional[EvidenceCaptureWriter] = None,
        authorized_args: Optional[Tuple[str, ...]] = None,
        extra_args_validator: Optional[Callable[[str, Tuple[str, ...]], None]] = None,
    ) -> AsyncIterator[BaseFinding]:
        """Execute a tool adapter via CommandRunner protocol."""
        async for finding in self.run_tool(
            adapter=adapter,
            target=target,
            params=params,
            session_id=None,
            task_id=task_id,
            cwd=cwd,
            env=env,
            use_shell=use_shell,
            shell_path=shell_path,
            on_output=on_output,
            on_error_output=on_error_output,
            timeout_seconds=timeout_seconds,
            evidence_writer=evidence_writer,
            authorized_args=authorized_args,
            extra_args_validator=extra_args_validator,
        ):
            yield finding

    async def stop(self, task_id: str) -> None:
        """Terminate a running task via CommandRunner protocol."""
        await self.stop_task(task_id)

    async def stop_task(self, task_id: str) -> None:
        """Forcefully terminate a specific running task within a bounded grace period."""
        process = self._active_processes.pop(task_id, None)
        if not process:
            return
        try:
            returncode = await self._terminate_process(process)
            if returncode is not None:
                self._last_exit_codes[task_id] = returncode
            logger.info(f"Terminated process for task {task_id} (code={returncode})")
        except (OSError, RuntimeError, ValueError) as e:
            logger.error(f"Error terminating process for task {task_id}: {e}")

    async def shutdown(self) -> None:
        """Forcefully terminate all active tool processes within bounded time (idempotent)."""
        tasks = list(self._active_processes.keys())
        if not tasks:
            return
        await asyncio.gather(
            *(self.stop_task(task_id) for task_id in tasks), return_exceptions=True
        )

    async def run_tool(
        self,
        adapter: ToolAdapter,
        target: BaseFinding,
        params: Dict[str, Any],
        session_id: Optional[str] = None,
        task_id: Optional[str] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        use_shell: bool = False,
        shell_path: Optional[str] = None,
        on_output: Optional[Callable[[str], Coroutine]] = None,
        on_error_output: Optional[Callable[[str], Coroutine]] = None,
        timeout_seconds: Optional[int] = None,
        log_file_path: Optional[str] = None,
        evidence_writer: Optional[EvidenceCaptureWriter] = None,
        authorized_args: Optional[Tuple[str, ...]] = None,
        extra_args_validator: Optional[Callable[[str, Tuple[str, ...]], None]] = None,
    ) -> AsyncIterator[BaseFinding]:
        """
        Execute a tool adapter against a target finding and yield findings.
        """
        command = adapter.build_command(target, params)
        if authorized_args is not None:
            data_dir = getattr(getattr(self._settings, "paths", None), "data_dir", None)
            command = list(
                _verify_post_transform_command(
                    adapter,
                    command,
                    authorized_args,
                    use_shell=use_shell,
                    extra_args_validator=extra_args_validator,
                    target=target,
                    data_dir=data_dir,
                )
            )
        use_container = ContainerizedToolRunner.should_use_container(
            command[0] if command else "", getattr(adapter, "execution_tier", None)
        )
        if not adapter.validate_install() and not use_container:
            raise RuntimeError(f"Tool binary for {adapter.__class__.__name__} not found on system.")

        tracking_id = task_id or session_id
        start_time = asyncio.get_event_loop().time()
        clean_env = sanitize_subprocess_env(env)

        if self._privilege_use_netns and (use_shell or use_container):
            raise PermissionError("This execution path cannot guarantee network isolation")
        if use_shell:
            default_shell = shell_path or shutil.which("bash") or os.environ.get("SHELL", "/bin/sh")
            flags_val = params.get("flags") if params else None
            if isinstance(flags_val, list):
                cmd_str = " ".join(str(x) for x in flags_val).strip() or shlex.join(command)
            elif isinstance(flags_val, str) and flags_val.strip():
                cmd_str = flags_val.strip()
            else:
                cmd_str = shlex.join(command)
            final_cmd = [default_shell, "-c", cmd_str]
            process = await asyncio.create_subprocess_exec(
                *final_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,
                cwd=cwd,
                env=clean_env,
            )
        elif use_container:
            container_cmd = ContainerizedToolRunner.build_container_command(
                command, cwd=cwd or ".", env=clean_env
            )
            process = await asyncio.create_subprocess_exec(
                *container_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,
                cwd=cwd,
                env=clean_env,
            )
        else:
            exec_cmd = command
            if self._privilege_drop_caps:
                from ether.core.privilege import PrivilegeGovernor

                PrivilegeGovernor.drop_supervisor_capabilities()
            if self._privilege_uds_path or self._privilege_use_netns:
                from pathlib import Path as _Path

                from ether.core.privilege import PrivilegeGovernor

                exec_cmd = PrivilegeGovernor.build_isolated_worker_command(
                    command,
                    uds_path=_Path(self._privilege_uds_path) if self._privilege_uds_path else None,
                    use_netns=self._privilege_use_netns,
                    allowed_cidrs=self._netns_cidrs,
                )
            process = await asyncio.create_subprocess_exec(
                *exec_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,
                cwd=cwd,
                env=clean_env,
            )

        if tracking_id:
            self._active_processes[tracking_id] = process

        # Internal queue to bridge stream readers and findings generator
        finding_queue: asyncio.Queue[BaseFinding] = asyncio.Queue()
        parsing_context = {"params": params}  # Shared context for the duration of this tool run
        spooler = LogSpooler(log_file_path) if (log_file_path and not on_output) else None
        tarpit_guard = StreamTarpitGuard(window_seconds=15.0)
        tarpit_flag = [False]
        timed_out_flag = [False]
        cancelled_flag = [False]
        parse_errors = [0]
        stream_errors: list[Exception] = []

        async def _parse_collapsed_line(collapsed: str) -> None:
            try:
                async for finding in adapter.parse_output(
                    collapsed, target, context=parsing_context
                ):
                    tarpit_guard.record_finding(asyncio.get_event_loop().time())
                    await finding_queue.put(finding)
            except (
                ValueError,
                TypeError,
                LookupError,
                AttributeError,
                UnicodeError,
                ArithmeticError,
                RuntimeError,
            ) as parse_e:
                parse_errors[0] += 1
                logger.error(f"Error parsing line '{collapsed}': {parse_e}")

        async def _drain_stream(stream, callback, is_stdout=True):
            buffer = ""
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            try:
                while True:
                    # 64KB read chunks for high-throughput stream draining without event loop starvation
                    chunk = await stream.read(65536)
                    if chunk and evidence_writer is not None:
                        try:
                            evidence_writer.record_stream(
                                "stdout" if is_stdout else "stderr", chunk
                            )
                        except (OSError, ValueError, RuntimeError) as cap_exc:
                            stream_errors.append(cap_exc)
                            logger.warning("Evidence capture error: %s", cap_exc)
                    raw_text = decoder.decode(chunk, final=not chunk)
                    if not chunk:
                        if raw_text:
                            if spooler:
                                spooler.write(raw_text)
                            if callback:
                                await callback(raw_text)
                            if is_stdout:
                                buffer += raw_text
                        # Process any remaining text in the buffer as a final line
                        if buffer and is_stdout:
                            final_line = buffer.split("\r")[-1].strip()
                            if final_line:
                                await _parse_collapsed_line(final_line)
                        break

                    # Inline tarpit anomaly detection (slow drip or infinite banner loops)
                    if is_stdout:
                        is_tarpit, tarpit_reason = tarpit_guard.check_chunk(
                            len(chunk), chunk, asyncio.get_event_loop().time()
                        )
                        if is_tarpit:
                            tarpit_flag[0] = True
                            msg = f"\n[TARPIT DETECTED] {tarpit_reason}. Aborting execution...\n"
                            logger.warning(msg.strip())
                            if spooler:
                                spooler.write(msg)
                            if callback:
                                await callback(msg)
                            elif on_output:
                                await on_output(msg)
                            await self._terminate_process(process, grace_seconds=2.0)
                            break

                    if not raw_text:
                        await asyncio.sleep(self._loop_yield_sec)
                        continue
                    if spooler:
                        spooler.write(raw_text)

                    if callback:
                        await callback(raw_text)
                    elif on_output:
                        await on_output(raw_text)

                    # Tool parsing only on stdout
                    if is_stdout:
                        cleaned = strip_ansi(raw_text).replace("\r\n", "\n")
                        buffer += cleaned

                        # In-stream carriage return defense: if buffer has \r without \n and exceeds 4KB,
                        # collapse intermediate overwrites so memory stays strictly bounded
                        if "\r" in buffer and "\n" not in buffer and len(buffer) > 4096:
                            buffer = buffer.split("\r")[-1]

                        if "\n" in buffer:
                            lines = buffer.split("\n")
                            buffer = lines.pop()
                            for line in lines:
                                # Collapse in-place \r overwrite within the completed line
                                collapsed = line.split("\r")[-1].strip()
                                if not collapsed:
                                    continue
                                await _parse_collapsed_line(collapsed)

                    # Explicitly yield control to the asyncio event loop in tight streaming loops
                    await asyncio.sleep(self._loop_yield_sec)
            except (
                OSError,
                RuntimeError,
                ValueError,
                TypeError,
                AttributeError,
                UnicodeError,
                LookupError,
                ArithmeticError,
            ) as e:
                stream_errors.append(e)
                # A failed sink leaves a writer blocked on a full pipe. Stop it and
                # release buffered output without re-entering the failed callback.
                if process.returncode is None:
                    with suppress(ProcessLookupError):
                        process.kill()
                with suppress(OSError):
                    while True:
                        if not await stream.read(65536):
                            break
                        await asyncio.sleep(0)

        # Start drain tasks
        stdout_task = asyncio.create_task(_drain_stream(process.stdout, on_output, is_stdout=True))
        stderr_task = asyncio.create_task(
            _drain_stream(process.stderr, on_error_output or on_output, is_stdout=False)
        )

        try:
            # Wait for process and stream tasks to finish
            # We don't use gather directly because we want to yield as findings arrive
            while not (
                stdout_task.done() and stderr_task.done() and process.returncode is not None
            ):
                # Check for execution timeout
                if (
                    timeout_seconds is not None
                    and (asyncio.get_event_loop().time() - start_time) > timeout_seconds
                ):
                    timed_out_flag[0] = True
                    if on_output:
                        await on_output(
                            f"\n[TIMEOUT] Tool execution exceeded {timeout_seconds} seconds. Terminating process...\n"
                        )
                    await self._terminate_process(process, grace_seconds=1.0)
                    while not finding_queue.empty():
                        yield finding_queue.get_nowait()
                    raise TimeoutError(f"Tool execution timed out after {timeout_seconds} seconds.")

                try:
                    # Wait for finding or a small timeout to check process state
                    finding = await asyncio.wait_for(finding_queue.get(), timeout=0.1)
                    yield finding
                except asyncio.TimeoutError:
                    # Just checking if process finished
                    if process.returncode is None:
                        # Check if process actually finished while we were waiting
                        # but it might still have data in pipes
                        pass

                # Check process return code
                if process.returncode is None:
                    try:
                        # Non-blocking wait
                        await asyncio.wait_for(process.wait(), timeout=0.01)
                    except asyncio.TimeoutError:
                        pass

            # Final check of the queue for any remaining findings
            while not finding_queue.empty():
                finding = finding_queue.get_nowait()
                yield finding

        except asyncio.CancelledError:
            cancelled_flag[0] = True
            raise
        finally:
            if tracking_id:
                self._active_processes.pop(tracking_id, None)

            # Ensure readers are cleaned up
            stdout_task.cancel()
            stderr_task.cancel()

            await self._terminate_process(process)

            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            if spooler:
                spooler.close()
            if evidence_writer is not None:
                try:
                    evidence_writer.finalize(
                        exit_code=process.returncode,
                        timed_out=timed_out_flag[0],
                        tarpit_aborted=tarpit_flag[0],
                        cancelled=cancelled_flag[0],
                        stream_errors=tuple(type(err).__name__ for err in stream_errors),
                    )
                except (OSError, ValueError, RuntimeError) as cap_exc:
                    stream_errors.append(cap_exc)
                    logger.warning("Evidence finalize error: %s", cap_exc)

            if tracking_id:
                if process.returncode is not None:
                    self._last_exit_codes[tracking_id] = process.returncode
                self._last_run_outcomes[tracking_id] = ExecutorRunOutcome(
                    exit_code=process.returncode,
                    parse_errors=parse_errors[0],
                    stream_errors=tuple(str(err) for err in stream_errors),
                    timed_out=timed_out_flag[0],
                    tarpit_aborted=tarpit_flag[0],
                    cancelled=cancelled_flag[0],
                    capture_complete=(
                        not stream_errors
                        and not timed_out_flag[0]
                        and not tarpit_flag[0]
                        and not cancelled_flag[0]
                    ),
                )

            if tarpit_flag[0] and self.store and hasattr(self.store, "upsert_node_belief"):
                try:
                    target_id = getattr(target, "id", None) or "unknown"
                    await self.store.upsert_node_belief(
                        node_id=target_id,
                        session_id=session_id or "default",
                        confidence=0.1,
                        is_tarpit=1,
                        indicators=["inline_stream_tarpit"],
                    )
                except (
                    OSError,
                    RuntimeError,
                    ValueError,
                    TypeError,
                    KeyError,
                    sqlite3.Error,
                ) as store_e:
                    logger.error(f"Failed to record tarpit belief: {store_e}")

        if stream_errors:
            raise stream_errors[0]

        if process.returncode is not None and process.returncode != 0:
            logger.error(f"Command failed with exit code {process.returncode}")
            if process.returncode == 127:
                raise RuntimeError(f"Tool not found: {command[0]}")
            non_fatal = getattr(adapter, "non_fatal_exit_codes", ())
            if process.returncode not in non_fatal:
                raise RuntimeError(
                    f"Command '{command[0]}' failed with exit code {process.returncode}"
                )
