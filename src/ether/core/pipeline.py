"""Reactive Pipeline DAG Engine for Ether.

Enables declarative Unix pipe execution for security tools (e.g. "subfinder | dnspython | http_probe")
with bounded memory queues, backpressure concurrency throttling, and graph-driven semantic routing.
"""

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional
from uuid import uuid4

from ether.common.context import ExecutionContext
from ether.common.exceptions import PolicyViolationError
from ether.common.scope import EngagementScope
from ether.core.executor import Executor
from ether.core.session import CommandRunner
from ether.graph.store import GraphStore
from ether.registry.adapter import ToolAdapter
from ether.registry.manifest import Manifest
from ether.registry.registry import ToolRegistry
from ether.registry.target_inference import infer_target_finding
from ether.schemas.base import BaseFinding

_STAGE_PATTERN = re.compile(r"^([a-zA-Z0-9_-]+)(?:\((.*)\))?$")


@dataclass
class PipelineStage:
    """Represents a discrete tool execution stage in the pipeline DAG."""

    tool_name: str
    params: Dict[str, Any] = field(default_factory=dict)
    adapter: Optional[ToolAdapter] = None
    manifest: Optional[Manifest] = None


@dataclass
class PipelineExecutionStats:
    """Telemetry metrics for a pipeline execution run."""

    stages_executed: int = 0
    findings_produced: int = 0
    peak_concurrency: int = 0
    errors_encountered: int = 0


class PipelineParser:
    """Parse pipeline stages. Manifests declare adapter-specific keys in input.pipeline_params."""

    @classmethod
    def parse(cls, expression: str, registry: ToolRegistry) -> List[PipelineStage]:
        """Parse pipe string (e.g. 'subfinder(target=example.com) | dnspython | http_probe') into PipelineStages."""
        raw_stages = [s.strip() for s in expression.split("|") if s.strip()]
        stages: List[PipelineStage] = []

        for raw_stage in raw_stages:
            m = _STAGE_PATTERN.match(raw_stage)
            if not m:
                raise ValueError(f"Invalid pipeline stage syntax: '{raw_stage}'")

            tool_name = m.group(1).strip()
            raw_params = m.group(2) or ""

            params: Dict[str, Any] = {}
            if raw_params:
                # Parse key=val pairs or raw string
                # e.g. target=example.com, port=80 or raw target
                parts = [p.strip() for p in raw_params.split(",") if p.strip()]
                for part in parts:
                    if "=" in part:
                        k, v = part.split("=", 1)
                        params[k.strip()] = v.strip().strip("\"'")
                    else:
                        params["target"] = part.strip().strip("\"'")

            tool_data = registry.get_tool(tool_name)
            if not tool_data:
                raise ValueError(f"Unknown tool '{tool_name}' in pipeline stage.")

            manifest = tool_data.get("manifest")
            declared = manifest.input.get("pipeline_params", []) if manifest else []
            unknown = params.keys() - {"target", "flags", *declared}
            if unknown:
                raise ValueError(
                    f"Undeclared pipeline parameters for '{tool_name}': {', '.join(sorted(unknown))}."
                )

            stages.append(
                PipelineStage(
                    tool_name=tool_name,
                    params=params,
                    adapter=tool_data.get("adapter"),
                    manifest=manifest,
                )
            )

        return stages


class PipelineEngine:
    """Stream chained stages. SAFE execution requires a stage validator from the caller."""

    def __init__(
        self,
        registry: ToolRegistry,
        store: Optional[GraphStore] = None,
        max_concurrent: int = 50,
        queue_size: int = 500,
        command_runner: Optional[CommandRunner] = None,
        validate_stage: Optional[Callable[[PipelineStage, BaseFinding], Awaitable[None]]] = None,
        scope: Optional[EngagementScope] = None,
    ):
        self.registry = registry
        self.store = store
        self.max_concurrent = max_concurrent
        self.queue_size = queue_size
        self.command_runner: CommandRunner = (
            command_runner if command_runner is not None else Executor()
        )
        self.validate_stage = validate_stage
        self.scope = scope
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def execute_pipeline(
        self,
        expression: str,
        initial_target: Optional[BaseFinding] = None,
        session_id: Optional[str] = None,
        policy: Any = "safe",
    ) -> AsyncIterator[BaseFinding]:
        """Execute a reactive tool pipeline yielding findings as they arrive from downstream stages."""
        stages = PipelineParser.parse(expression, self.registry)
        if not stages:
            return
        if self.validate_stage is None and policy != "unrestricted":
            raise PolicyViolationError("SAFE pipeline execution requires a stage validator.")

        if isinstance(self.command_runner, Executor):
            for stage in stages:
                if stage.adapter is not None:
                    self.command_runner.check_isolation(stage.adapter)

        # Single stage or multi-stage pipeline
        # Build stage queues: stage_queues[i] feeds stages[i]
        num_stages = len(stages)
        stage_queues: List[asyncio.Queue[Optional[BaseFinding]]] = [
            asyncio.Queue(maxsize=self.queue_size) for _ in range(num_stages)
        ]
        output_queue: asyncio.Queue[BaseFinding | Exception | None] = asyncio.Queue(
            maxsize=self.queue_size
        )

        # 1. Feed initial target into stage 0
        first_stage = stages[0]
        seed_target = initial_target
        if not seed_target:
            raw_target = first_stage.params.get("target") or "127.0.0.1"
            seed_target = infer_target_finding(raw_target)

        await stage_queues[0].put(seed_target)

        # 2. Worker runner for a stage
        async def _run_stage(stage_idx: int):
            in_q = stage_queues[stage_idx]
            out_q = stage_queues[stage_idx + 1] if stage_idx + 1 < num_stages else None
            stage = stages[stage_idx]
            adapter = stage.adapter

            while True:
                target_finding = await in_q.get()
                in_q.task_done()
                if target_finding is None:
                    break

                context = ExecutionContext(
                    action_id=str(uuid4()),
                    session_id=session_id or "pipeline-session",
                    policy=policy,
                    runner=self.command_runner,
                    scope=self.scope,
                )
                try:
                    async with self._semaphore:
                        if self.validate_stage is not None:
                            await self.validate_stage(stage, target_finding)
                        if adapter is not None:
                            async for finding in adapter.execute_action(
                                target_finding, stage.params, context
                            ):
                                if self.store and session_id:
                                    await self.store.upsert_finding(session_id, finding)
                                if out_q is None:
                                    await output_queue.put(finding)
                                else:
                                    await out_q.put(finding)
                except Exception as error:
                    await output_queue.put(error)
                    return

                if stage_idx == 0:
                    break  # Stage zero receives exactly one seed.

            if out_q is None:
                await output_queue.put(None)
            else:
                await out_q.put(None)

        tasks = [asyncio.create_task(_run_stage(i)) for i in range(num_stages)]
        try:
            while True:
                result = await output_queue.get()
                output_queue.task_done()
                if result is None:
                    break
                if isinstance(result, Exception):
                    raise result
                yield result
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
