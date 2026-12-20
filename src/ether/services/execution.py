"""Deep domain service coordinating tool execution, graph diffing, and output sanitization."""

from __future__ import annotations

import asyncio
import shlex
from functools import wraps
from typing import (
    TYPE_CHECKING,
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Optional,
    ParamSpec,
    Tuple,
    Union,
)
from uuid import UUID

from ether.common import sanitize_untrusted_output
from ether.common.diagnostics import failure, from_exception
from ether.common.exceptions import ExecutionErrorCategory
from ether.core.executor import Executor
from ether.core.pipeline import PipelineEngine, PipelineParser, PipelineStage
from ether.core.session import (
    ExecutionChunk,
    ExecutionCompleted,
    ExecutionFailed,
    ExecutionSession,
    ExecutionStarted,
)
from ether.gateway.gate import ActionValidationError, validate_argument_vector
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.power import (
    ActionRequest,
    ActionSource,
    CallerIdentity,
    Capability,
    ExecutionConstraints,
    ImmutableExecutionRequest,
    JobStatusEnum,
    OutputPreference,
    PermissionGrant,
)

if TYPE_CHECKING:
    from ether.gateway.gate import ActionGateway
    from ether.gateway.preflight import PreflightReport
    from ether.graph.store import GraphStore
    from ether.schemas.base import BaseFinding


class _PipelinePreflightRejected(Exception):
    def __init__(self, report: PreflightReport, message: str):
        super().__init__(message)
        self.report = report


_P = ParamSpec("_P")


def _public_result(
    operation: Callable[_P, Awaitable[Dict[str, Any]]],
) -> Callable[_P, Awaitable[Dict[str, Any]]]:
    """Keep process output and exception details out of public failures."""

    @wraps(operation)
    async def invoke(*args: _P.args, **kwargs: _P.kwargs) -> Dict[str, Any]:
        try:
            result = await operation(*args, **kwargs)
        except ActionValidationError:
            return failure("SCOPE_BLOCKED")
        except Exception as exc:
            return from_exception(exc)
        if not result.get("is_error"):
            return result
        if (
            result.get("code")
            and result.get("phase")
            and result.get("correlation_id")
            and result.get("next_step")
        ):
            return result
        code = result.get("error_category", "")
        if result.get("error") == "AuthorizationRejected":
            code = "SCOPE_BLOCKED"
        public = failure(
            code, error=result.get("error") or "", exit_code=result.get("exit_code", 1)
        )
        for key in (
            "action_id",
            "session_id",
            "status",
            "findings_count",
            "phase_outcomes",
            "diff",
            "status_breakdown",
            "timeout_type",
            "cancelled",
        ):
            if key in result:
                public[key] = result[key]
        return public

    return invoke


class SupervisedExecutionService:
    """Unified application facade executing security actions with automatic state diffing,

    prompt injection neutralization, and forensic audit recording.
    Used symmetrically by both the Headless CLI ('ether run') and native MCP ('execute_tool').
    """

    def __init__(
        self,
        gateway: ActionGateway,
        store: GraphStore,
        execution_session: Optional[ExecutionSession] = None,
        default_caller: Optional[CallerIdentity] = None,
    ):
        self.gateway = gateway
        self.store = store
        self.exec_sess = execution_session or gateway.create_session()
        self.default_caller = default_caller

    @staticmethod
    def _normalize_flags(flags_input: Any) -> Tuple[str, ...]:
        if flags_input is None:
            return ()
        if isinstance(flags_input, (list, tuple)):
            return validate_argument_vector(flags_input)
        if isinstance(flags_input, str):
            stripped = flags_input.strip()
            if not stripped:
                return ()
            try:
                parsed = shlex.split(stripped)
            except ValueError as exc:
                raise ActionValidationError(f"Ambiguous or malformed flag string: {exc}") from exc
            return validate_argument_vector(parsed)
        raise ActionValidationError(
            f"Unsupported flags type '{type(flags_input).__name__}'; expected list, tuple, or string."
        )

    def _resolve_caller(self, caller: Optional[CallerIdentity]) -> CallerIdentity:
        resolved = caller or self.default_caller
        if resolved is None:
            raise ActionValidationError("Missing verified caller identity.")
        if not resolved.is_verified:
            if resolved.is_remote:
                raise ActionValidationError(
                    "Unauthenticated or local-trust remote request rejected."
                )
            raise ActionValidationError("Unverified or unauthenticated caller identity.")
        return resolved

    @_public_result
    async def execute_tool(
        self,
        tool_name: str,
        target: str,
        arguments: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
        timeout_seconds: Union[int, float] = 120,
        include_raw: bool = False,
        chunk_callback: Optional[Callable[[str], None]] = None,
        profile: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        requested_grant: Optional[PermissionGrant] = None,
        session_grant: Optional[PermissionGrant] = None,
        wait_timeout_seconds: Optional[Union[int, float]] = None,
    ) -> Dict[str, Any]:
        """Execute a security tool under process supervision, preflight verification, and telemetry diffing."""
        # 0. Verify caller identity and validate input boundaries before any store writes or dispatch
        try:
            effective_caller = self._resolve_caller(caller)
        except ActionValidationError:
            return failure(
                ExecutionErrorCategory.SCOPE_BLOCKED.value,
                error="AuthorizationRejected",
            )
        try:
            validate_argument_vector([tool_name, target])
        except ActionValidationError:
            return failure("INVALID_ARGUMENT", exit_code=2)

        # 2. Verify tool registration
        registry = self.gateway.registry
        tool_entry = registry.get_tool(tool_name)
        if not tool_entry:
            return failure(
                ExecutionErrorCategory.BINARY_MISSING.value,
                error="ToolNotFound",
                exit_code=127,
            )

        # 3. Resolve profile + normalize flags (preserving exact boundaries)
        if arguments is not None and not isinstance(arguments, dict):
            return failure("INVALID_ARGUMENT", exit_code=2)
        args_dict = dict(arguments or {})
        if args_dict.keys() - {"flags", "profile"} or (
            profile and args_dict.get("profile") not in (None, profile)
        ):
            return failure("INVALID_ARGUMENT", exit_code=2)
        resolved_profile = profile or args_dict.get("profile")
        profile_flags: Tuple[str, ...] = ()
        if resolved_profile:
            manifest = tool_entry.get("manifest")
            profiles = getattr(manifest, "profiles", None) or {}
            tier = getattr(getattr(manifest, "meta", None), "execution_tier", "subprocess")
            if resolved_profile in profiles:
                profile_flags = validate_argument_vector(
                    [str(f) for f in profiles[resolved_profile]]
                )
            elif tier == "coroutine" or not profiles:
                profile_flags = ()
            else:
                return failure("INVALID_ARGUMENT", error="UnknownProfile", exit_code=2)

        try:
            explicit_flags = self._normalize_flags(args_dict.get("flags"))
        except ActionValidationError:
            return failure("INVALID_ARGUMENT", error="InvalidArguments", exit_code=2)

        flags_tuple: Tuple[str, ...] = profile_flags + explicit_flags
        flags_str = shlex.join(flags_tuple) if flags_tuple else ""

        # 4. Preflight verification gate
        report = self.gateway.preflight_verify(tool_name=tool_name, target=target, flags=flags_str)
        if not report.is_valid:
            return self._format_preflight_rejection(
                report=report,
                message=f"Execution of '{tool_name}' against '{target}' rejected by policy {self.gateway.policy.value}.",
            )

        warnings_list = [
            {"category": w.category, "title": w.title, "description": w.description}
            for w in report.warnings
        ]

        # 1. Resolve investigation session
        if not session_id:
            _, sess_id = await self.store.get_or_create_default_session()
            session_id = sess_id

        # 5. Build immutable request and authorize BEFORE any store writes or process creation
        target_finding = self.gateway.infer_target_finding(target)
        imm_request = ImmutableExecutionRequest(
            operation=Capability.EXECUTE,
            caller=effective_caller,
            session_id=UUID(session_id),
            tool_name=tool_name,
            target=target,
            args=flags_tuple,
            profile=resolved_profile,
            constraints=ExecutionConstraints(
                timeout_seconds=float(timeout_seconds) if timeout_seconds is not None else None,
                allow_shell=False,
                requested_grant=requested_grant,
            ),
            output_preference=OutputPreference(include_raw=include_raw),
        )
        active_jobs_fn = getattr(self.exec_sess, "get_active_jobs_count", None)
        active_jobs_count = active_jobs_fn(session_id) if callable(active_jobs_fn) else None
        try:
            await self.gateway.authorize_request(
                imm_request,
                session_grant=session_grant,
                target_finding=target_finding,
                active_jobs_count=active_jobs_count,
            )
        except (ActionValidationError, PermissionError):
            return failure(
                ExecutionErrorCategory.SCOPE_BLOCKED.value,
                error="AuthorizationRejected",
            )
        target_node_id = await self.store.upsert_finding(session_id, target_finding)

        action = ActionRequest(
            action_id=imm_request.request_id,
            session_id=imm_request.session_id,
            tool_name=imm_request.tool_name,
            target_entity_id=target_node_id,
            params={"target": target, "flags": list(imm_request.args)},
            triggered_by=(
                ActionSource.USER
                if (effective_caller is not None and effective_caller.is_human_direct)
                else ActionSource.AGENT
            ),
            is_explicit_shell=False,
            timeout_seconds=imm_request.constraints.timeout_seconds,
            caller=effective_caller,
            authorized_args=imm_request.args,
            correlation_id=effective_caller.correlation_id if effective_caller else None,
            operation=imm_request.operation,
            requested_grant=requested_grant,
            output_preference=imm_request.output_preference,
        )

        try:
            action_id = await self.exec_sess.dispatch(action)
        except (ActionValidationError, PermissionError):
            return failure(
                ExecutionErrorCategory.SCOPE_BLOCKED.value,
                error="AuthorizationRejected",
            )
        except FileNotFoundError:
            return failure(ExecutionErrorCategory.BINARY_MISSING.value, exit_code=127)
        except Exception as exc:
            return from_exception(exc)

        # 6. Stream and await execution events (zero-copy: ExecutionSession owns the bounded ring buffer)
        async def _await_events() -> tuple[int, Optional[str], Optional[float]]:
            exit_code = 0
            err_msg = None
            duration_sec: Optional[float] = None
            async for event in self.exec_sess.subscribe(action_id):
                if isinstance(event, ExecutionStarted):
                    pass
                elif isinstance(event, ExecutionChunk):
                    if chunk_callback is not None:
                        try:
                            chunk_callback(event.text)
                        except Exception:
                            pass
                elif isinstance(event, ExecutionCompleted):
                    duration_sec = getattr(event, "duration_seconds", duration_sec)
                    ev_exit = getattr(event, "exit_code", None)
                    if ev_exit is not None and ev_exit != 0:
                        exit_code = ev_exit
                        err_msg = err_msg or f"Process exited with code {ev_exit}"
                    elif (
                        getattr(event, "status", None) == JobStatusEnum.FAILED
                        or getattr(getattr(event, "status", None), "value", None) == "failed"
                    ):
                        exit_code = 1
                        err_msg = err_msg or "Execution failed with status FAILED"
                    else:
                        exit_code = 0
                elif isinstance(event, ExecutionFailed):
                    duration_sec = getattr(event, "duration_seconds", duration_sec)
                    exit_code = getattr(event, "exit_code", None) or 1
                    err_msg = event.error or f"Process exited with code {exit_code}"
            return exit_code, err_msg, duration_sec

        runner_obj = getattr(self.exec_sess, "runner", None)
        if wait_timeout_seconds is not None:
            wait_deadline: Optional[float] = float(wait_timeout_seconds)
        elif timeout_seconds is not None and isinstance(runner_obj, Executor):
            grace = float(getattr(runner_obj, "_stop_grace_sec", 2.0))
            wait_deadline = float(timeout_seconds) + grace + 3.0
        else:
            wait_deadline = float(timeout_seconds) if timeout_seconds is not None else None

        try:
            exit_code, err_msg, duration_sec = await asyncio.wait_for(
                _await_events(), timeout=wait_deadline
            )
            compiler = GraphTelemetryCompiler(
                self.store, session_id, execution_session=self.exec_sess
            )
            diff = await compiler.compute_graph_diff(action_id=str(action_id))
            raw_text = "".join(self.exec_sess.get_output_history(action_id))
            is_err = (exit_code != 0) or (err_msg is not None)

            result: Dict[str, Any] = {
                "status": "completed" if not is_err else "failed",
                "action_id": str(action_id),
                "session_id": session_id,
                "tool_name": tool_name,
                "exit_code": exit_code,
                "error": err_msg,
                "diff": diff,
                "findings_count": diff.get("total_delta_count", 0),
                "status_breakdown": diff.get("status_breakdown", {}),
                "warnings": warnings_list,
                "duration_seconds": round(duration_sec, 3) if duration_sec is not None else None,
                "summary": f"Execution of {tool_name} completed with {diff['total_delta_count']} new or updated findings.",
            }

            get_report = getattr(self.exec_sess, "get_outcome_report", None)
            report_outcome = get_report(action_id) if callable(get_report) else None
            if report_outcome is not None:
                phases = {
                    "process": report_outcome.process_outcome,
                    "capture": report_outcome.capture_outcome,
                    "interpretation": report_outcome.interpretation_outcome,
                    "persistence": report_outcome.persistence_outcome,
                }
                result["phase_outcomes"] = phases
                result["findings_count"] = report_outcome.findings_persisted
                for phase, code in (
                    ("persistence", "PERSISTENCE_FAILED"),
                    ("interpretation", "INTERPRETATION_FAILED"),
                    ("capture", "CAPTURE_FAILED"),
                ):
                    if phases[phase] in ("partial", "failed", "error"):
                        result.update(is_error=True, error_category=code)
                        return result

            if is_err:
                result["is_error"] = True
                phases_map = result.get("phase_outcomes") or {}
                combined = f"{err_msg or ''} {raw_text}".lower()
                if phases_map.get("process") == "timed_out" or any(
                    x in combined
                    for x in ("timed out", "timeout", "deadline exceeded", "command timed out")
                ):
                    cat = ExecutionErrorCategory.COMMAND_TIMEOUT.value
                    result["timeout_type"] = "execution_timeout"
                    result["phase"] = "execution"
                elif phases_map.get("process") == "cancelled":
                    cat = ExecutionErrorCategory.NON_ZERO_EXIT.value
                    result["cancelled"] = True
                    result["phase"] = "execution"
                elif any(
                    x in combined
                    for x in (
                        "connection refused",
                        "no route to host",
                        "host unreachable",
                        "network unreachable",
                        "name or service not known",
                        "could not resolve host",
                        "target unreachable",
                    )
                ):
                    cat = ExecutionErrorCategory.TARGET_UNREACHABLE.value
                elif any(
                    x in combined
                    for x in (
                        "command not found",
                        "not found",
                        "no such file or directory",
                        "cannot find binary",
                    )
                ):
                    cat = ExecutionErrorCategory.BINARY_MISSING.value
                elif any(
                    x in combined
                    for x in (
                        "scope blocked",
                        "policy violation",
                        "ssrf blocked",
                        "permission denied",
                    )
                ):
                    cat = ExecutionErrorCategory.SCOPE_BLOCKED.value
                else:
                    cat = ExecutionErrorCategory.NON_ZERO_EXIT.value

                result["error_category"] = cat
                snippet = err_msg or (
                    raw_text[-500:].strip()
                    if raw_text
                    else "Execution failed with non-zero exit code."
                )
                result["stderr_snippet"] = snippet
            else:
                result["is_error"] = False

            if include_raw:
                result["raw_stdout"] = raw_text
                result["untrusted_output"] = sanitize_untrusted_output(raw_text)

            return result

        except asyncio.CancelledError:
            await self.exec_sess.kill_job(action_id)
            raise

        except asyncio.TimeoutError:
            compiler = GraphTelemetryCompiler(
                self.store, session_id, execution_session=self.exec_sess
            )
            partial_diff = await compiler.compute_graph_diff(action_id=str(action_id))
            return {
                "status": "running",
                "action_id": str(action_id),
                "session_id": session_id,
                "tool_name": tool_name,
                "is_error": False,
                "timeout_type": "wait_timeout",
                "diff": partial_diff,
                "findings_count": partial_diff.get("total_delta_count", 0),
                "status_breakdown": partial_diff.get("status_breakdown", {}),
                "message": (
                    f"Execution exceeded {wait_deadline}s deadline and is continuing in background. "
                    f"Use get_diff(action_id='{action_id}') to inspect findings."
                ),
            }

    def _format_preflight_rejection(self, report: Any, message: str) -> Dict[str, Any]:
        """Format a failed PreflightReport into a machine-actionable public failure."""
        return failure(
            ExecutionErrorCategory.SCOPE_BLOCKED.value,
            error="PreflightGateRejected",
            exit_code=1,
        )

    @_public_result
    async def execute_pipeline(
        self,
        expression: str,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        requested_grant: Optional[PermissionGrant] = None,
        session_grant: Optional[PermissionGrant] = None,
        wait_timeout_seconds: Optional[Union[int, float]] = None,
    ) -> Dict[str, Any]:
        """Parse, preflight-verify, and execute a declarative tool pipeline expression."""
        try:
            effective_caller = self._resolve_caller(caller)
        except ActionValidationError:
            return failure(
                ExecutionErrorCategory.SCOPE_BLOCKED.value,
                error="AuthorizationRejected",
            )

        try:
            stages = PipelineParser.parse(expression, self.gateway.registry)
        except ValueError:
            return failure("INVALID_ARGUMENT", error="InvalidPipeline", exit_code=2)

        if not stages:
            return failure("INVALID_ARGUMENT", error="EmptyPipeline", exit_code=2)

        if not session_id:
            _, sess_id = await self.store.get_or_create_default_session()
            session_id = sess_id

        pipeline_session_id = session_id

        async def validate_stage(stage: PipelineStage, target: BaseFinding) -> None:
            stage_flags = self._normalize_flags(stage.params.get("flags"))
            stage_params = dict(stage.params)
            if "flags" in stage_params:
                stage_params["flags"] = list(stage_flags)
                stage.params = stage_params
            action = ActionRequest(
                session_id=UUID(pipeline_session_id),
                tool_name=stage.tool_name,
                params=stage_params,
                triggered_by=(
                    ActionSource.USER
                    if (effective_caller is not None and effective_caller.is_human_direct)
                    else ActionSource.AGENT
                ),
                caller=effective_caller,
                authorized_args=stage_flags if stage_flags else None,
                correlation_id=effective_caller.correlation_id if effective_caller else None,
                operation=Capability.EXECUTE,
                requested_grant=requested_grant,
            )
            report = await self.gateway.verify_action(
                action, target_finding=target, session_grant=session_grant
            )
            if not report.is_valid:
                raise _PipelinePreflightRejected(
                    report,
                    f"Pipeline stage '{stage.tool_name}' against '{report.target}' "
                    f"rejected by policy {self.gateway.policy.value}.",
                )

        engine = PipelineEngine(
            self.gateway.registry,
            store=self.store,
            command_runner=self.exec_sess.runner,
            validate_stage=validate_stage,
            scope=self.gateway.scope,
        )
        collected: List[Dict[str, Any]] = []
        try:
            async for finding in engine.execute_pipeline(
                expression=expression,
                session_id=session_id,
                policy=self.gateway.policy.value,
            ):
                collected.append(
                    {
                        "schema_type": finding.schema_type,
                        "pik": finding.pik,
                        "data": finding.data,
                    }
                )
        except _PipelinePreflightRejected as error:
            return self._format_preflight_rejection(error.report, str(error))
        except ActionValidationError:
            return failure(ExecutionErrorCategory.SCOPE_BLOCKED.value)
        except FileNotFoundError:
            return failure(ExecutionErrorCategory.BINARY_MISSING.value, exit_code=127)
        except Exception as exc:
            return from_exception(exc)

        return {
            "is_error": False,
            "session_id": session_id,
            "expression": expression,
            "stages": [s.tool_name for s in stages],
            "total_findings": len(collected),
            "findings": collected,
        }
