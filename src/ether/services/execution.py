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
        code = result.get("error_category", "")
        if result.get("error") == "AuthorizationRejected":
            code = "SCOPE_BLOCKED"
        public = failure(
            code, error=result.get("error") or "", exit_code=result.get("exit_code", 1)
        )
        for key in ("action_id", "session_id", "status", "findings_count", "phase_outcomes"):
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
    ) -> Dict[str, Any]:
        """Execute a security tool under process supervision, preflight verification, and telemetry diffing."""
        # 0. Verify caller identity and validate input boundaries before any store writes or dispatch
        try:
            effective_caller = self._resolve_caller(caller)
            validate_argument_vector([tool_name, target])
        except ActionValidationError as exc:
            return {
                "is_error": True,
                "error_category": ExecutionErrorCategory.SCOPE_BLOCKED.value,
                "exit_code": 1,
                "stderr_snippet": str(exc),
                "error": "AuthorizationRejected",
                "message": str(exc),
                "remediation": "Provide a verified caller identity and valid non-ambiguous inputs.",
            }

        # 2. Verify tool registration
        registry = self.gateway.registry
        tool_entry = registry.get_tool(tool_name)
        if not tool_entry:
            return {
                "is_error": True,
                "error_category": ExecutionErrorCategory.BINARY_MISSING.value,
                "exit_code": 127,
                "stderr_snippet": f"Tool '{tool_name}' is not registered in Ether arsenal.",
                "error": "ToolNotFound",
                "message": f"Tool '{tool_name}' is not registered in Ether arsenal.",
                "remediation": "Check registered tools via 'ether tool search' or 'ether tool list'.",
            }

        # 3. Resolve profile + normalize flags (preserving exact boundaries)
        if arguments is not None and not isinstance(arguments, dict):
            return failure("INVALID_ARGUMENT")
        args_dict = dict(arguments or {})
        if args_dict.keys() - {"flags", "profile"} or (
            profile and args_dict.get("profile") not in (None, profile)
        ):
            return failure("INVALID_ARGUMENT")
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
                avail = ", ".join(sorted(profiles.keys()))
                return {
                    "is_error": True,
                    "error_category": "invalid_argument",
                    "exit_code": 2,
                    "stderr_snippet": f"Unknown profile '{resolved_profile}' for '{tool_name}'. Available: {avail}",
                    "error": "UnknownProfile",
                    "message": f"Unknown profile '{resolved_profile}' for '{tool_name}'. Available: {avail}",
                    "remediation": f"Use one of: {avail}",
                }

        try:
            explicit_flags = self._normalize_flags(args_dict.get("flags"))
        except ActionValidationError as exc:
            return {
                "is_error": True,
                "error_category": "invalid_argument",
                "exit_code": 2,
                "stderr_snippet": str(exc),
                "error": "InvalidArguments",
                "message": str(exc),
                "remediation": "Provide well-formed argument strings or an explicit string list.",
            }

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
        try:
            await self.gateway.authorize_request(
                imm_request,
                session_grant=session_grant,
                target_finding=target_finding,
            )
        except ActionValidationError as exc:
            return {
                "is_error": True,
                "error_category": ExecutionErrorCategory.SCOPE_BLOCKED.value,
                "exit_code": 1,
                "stderr_snippet": str(exc),
                "error": "AuthorizationRejected",
                "message": str(exc),
                "remediation": "Verify caller authorization, policy ceilings, and target scope.",
            }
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
            return failure("SCOPE_BLOCKED")
        except Exception as e:
            cat = (
                ExecutionErrorCategory.BINARY_MISSING.value
                if isinstance(e, FileNotFoundError)
                else ExecutionErrorCategory.NON_ZERO_EXIT.value
            )
            return {
                "is_error": True,
                "error_category": cat,
                "exit_code": 127 if isinstance(e, FileNotFoundError) else 1,
                "stderr_snippet": str(e),
                "error": type(e).__name__,
                "message": str(e),
                "remediation": "Verify tool arguments and input schema requirements.",
            }

        # 6. Stream and await execution events (zero-copy: ExecutionSession owns the bounded ring buffer)
        async def _await_events() -> tuple[int, Optional[str]]:
            exit_code = 0
            err_msg = None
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
                    exit_code = getattr(event, "exit_code", None) or 1
                    err_msg = event.error or f"Process exited with code {exit_code}"
            return exit_code, err_msg

        try:
            exit_code, err_msg = await asyncio.wait_for(_await_events(), timeout=timeout_seconds)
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
                combined = f"{err_msg or ''} {raw_text}".lower()
                if any(
                    x in combined
                    for x in ("timed out", "timeout", "deadline exceeded", "command timed out")
                ):
                    cat = ExecutionErrorCategory.COMMAND_TIMEOUT.value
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

        except asyncio.TimeoutError:
            return {
                "status": "running",
                "action_id": str(action_id),
                "session_id": session_id,
                "tool_name": tool_name,
                "is_error": False,
                "message": f"Execution exceeded {timeout_seconds}s deadline and is continuing in background. Use get_diff(action_id='{action_id}') to inspect findings.",
                "tokens_consumed": 0,
            }

    def _format_preflight_rejection(self, report: Any, message: str) -> Dict[str, Any]:
        """Format a failed PreflightReport into a structured error dictionary."""
        error_list = [
            {
                "title": e.title,
                "description": e.description,
                "remediation": e.remediation_hint,
                "category": e.category,
            }
            for e in report.errors
        ]
        return {
            "is_error": True,
            "error_category": ExecutionErrorCategory.SCOPE_BLOCKED.value,
            "exit_code": 1,
            "stderr_snippet": "; ".join(e["description"] for e in error_list),
            "error": "PreflightGateRejected",
            "message": message,
            "errors": error_list,
            "warnings": [
                {"category": w.category, "title": w.title, "description": w.description}
                for w in report.warnings
            ],
            "remediation": error_list[0]["remediation"]
            if error_list
            else "Adjust target scope or policy.",
        }

    @_public_result
    async def execute_pipeline(
        self,
        expression: str,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        requested_grant: Optional[PermissionGrant] = None,
        session_grant: Optional[PermissionGrant] = None,
    ) -> Dict[str, Any]:
        """Parse, preflight-verify, and execute a declarative tool pipeline expression."""
        try:
            effective_caller = self._resolve_caller(caller)
        except ActionValidationError as exc:
            return {"is_error": True, "error": "AuthorizationRejected", "message": str(exc)}

        try:
            stages = PipelineParser.parse(expression, self.gateway.registry)
        except ValueError as e:
            return {"is_error": True, "error": "InvalidPipeline", "message": str(e)}

        if not stages:
            return {
                "is_error": True,
                "error": "EmptyPipeline",
                "message": "No pipeline stages found.",
            }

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
            if session_grant is not None:
                await self.gateway.validate_action(
                    action, target_finding=target, session_grant=session_grant
                )
            report = await self.gateway.verify_action(action, target_finding=target)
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
        except Exception as e:
            return {
                "is_error": True,
                "error": type(e).__name__,
                "message": f"Pipeline execution failed: {e}",
            }

        return {
            "is_error": False,
            "session_id": session_id,
            "expression": expression,
            "stages": [s.tool_name for s in stages],
            "total_findings": len(collected),
            "findings": collected,
        }
