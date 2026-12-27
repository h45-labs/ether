"""High-level asynchronous Python SDK facade for Ether."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Union
from uuid import UUID

from ether import paths
from ether.common.evidence import EvidenceManifest, recover_evidence_manifest
from ether.config import EtherSettings
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.graph.query import (
    RAW_NODE_COLUMNS,
    compute_blast_radius_ids,
    query_nodes_paginated,
)
from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.registry.registry import ToolRegistry
from ether.schemas.power import CallerIdentity, Capability, PermissionGrant
from ether.services.execution import SupervisedExecutionService


class Ether:
    """Ergonomic, high-velocity Python SDK facade over Ether's engine, gateway, and graph."""

    def __init__(
        self,
        store: GraphStore,
        registry: ToolRegistry,
        gateway: ActionGateway,
        settings: EtherSettings,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
    ) -> None:
        self.store = store
        self.registry = registry
        self.gateway = gateway
        self.settings = settings
        self.session_id = session_id
        self._opened_session_id = session_id
        self.caller = caller or CallerIdentity.local_sdk()
        self.exec_session = gateway.create_session()
        self._service = SupervisedExecutionService(
            gateway=gateway,
            store=store,
            execution_session=self.exec_session,
            default_caller=self.caller,
        )

    @classmethod
    @asynccontextmanager
    async def open(
        cls,
        db_path: Optional[str] = None,
        policy: Optional[Union[str, GatePolicy]] = None,
        data_dir: Optional[str] = None,
        tools_dir: Optional[str] = None,
        session_id: Optional[str] = None,
        settings: Optional[EtherSettings] = None,
        caller: Optional[CallerIdentity] = None,
        embedding_engine: Optional[Any] = None,
        lhost_resolver: Optional[Any] = None,
    ) -> AsyncIterator["Ether"]:
        """Open an initialized Ether SDK session with automatic resource cleanup."""
        cfg = settings or EtherSettings.load(data_dir=data_dir)
        resolved_data_dir = data_dir or cfg.paths.data_dir or paths.get_default_data_dir()
        resolved_db = db_path or cfg.paths.db_path or paths.get_default_db_path(resolved_data_dir)
        resolved_tools = tools_dir or cfg.paths.tools_dir

        if isinstance(policy, GatePolicy):
            gate_policy = policy
        elif isinstance(policy, str):
            gate_policy = (
                GatePolicy.UNRESTRICTED if policy.lower() == "unrestricted" else GatePolicy.SAFE
            )
        else:
            gate_policy = (
                GatePolicy.UNRESTRICTED if cfg.gateway.policy == "unrestricted" else GatePolicy.SAFE
            )

        reg = ToolRegistry(tools_dir=resolved_tools, settings=cfg)
        reg.load_tools()

        store = GraphStore(resolved_db, settings=cfg, embedding_engine=embedding_engine)
        await store.initialize()
        instance: Optional[Ether] = None
        try:
            if session_id is None:
                _, session_id = await store.get_or_create_default_session()
            gw = ActionGateway(
                registry=reg,
                store=store,
                policy=gate_policy,
                settings=cfg,
                lhost_resolver=lhost_resolver,
            )
            instance = cls(
                store=store,
                registry=reg,
                gateway=gw,
                settings=cfg,
                session_id=session_id,
                caller=caller,
            )
            yield instance
        finally:
            if instance is not None:
                await instance.exec_session.shutdown()
            await store.close()

    def search_tools(
        self,
        query: Optional[str] = None,
        accepts: Optional[str] = None,
        produces: Optional[str] = None,
        include_profiles: bool = True,
    ) -> List[Dict[str, Any]]:
        """Search registered tools by keyword or input/output schema."""
        return self.registry.search_tools(
            query=query,
            accepts=accepts,
            produces=produces,
            include_profiles=include_profiles,
        )

    async def run(
        self,
        tool_name: str,
        target: str,
        profile: Optional[str] = None,
        flags: Optional[Sequence[str]] = None,
        timeout_seconds: Optional[float] = None,
        wait_timeout_seconds: Optional[float] = None,
        include_raw: bool = False,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
    ) -> Dict[str, Any]:
        """Execute a tool under supervision with optional profile and explicit flags."""
        timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self.settings.execution.default_timeout_sec
        )
        arguments = {"flags": list(flags)} if flags else None
        return await self._service.execute_tool(
            tool_name=tool_name,
            target=target,
            arguments=arguments,
            session_id=session_id or self.session_id,
            timeout_seconds=timeout,
            wait_timeout_seconds=wait_timeout_seconds,
            include_raw=include_raw,
            profile=profile,
            caller=caller or self.caller,
        )

    async def abort(
        self,
        action_id: str,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Abort an active execution by action ID and return any partial graph diff."""
        try:
            act_uuid = UUID(action_id)
        except ValueError:
            return {
                "action_id": action_id,
                "aborted": False,
                "is_error": True,
                "error": "InvalidActionId",
                "message": f"Invalid action UUID: '{action_id}'",
            }
        success = await self.exec_session.kill_job(act_uuid)
        sid = session_id or self.session_id or ""
        diff = await self.diff(action_id=action_id, session_id=sid) if sid else {}
        return {
            "action_id": action_id,
            "session_id": sid,
            "aborted": success,
            "diff": diff,
            "findings_count": diff.get("total_delta_count", 0) if diff else 0,
        }

    kill = abort

    async def close(self) -> None:
        """Shutdown active executions and close the underlying graph store."""
        await self.exec_session.shutdown()
        await self.store.close()

    async def pipeline(
        self,
        expression: str,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
    ) -> Dict[str, Any]:
        """Execute a multi-stage chained pipeline expression."""
        return await self._service.execute_pipeline(
            expression=expression,
            session_id=session_id or self.session_id,
            caller=caller or self.caller,
        )

    async def recover_action_evidence(
        self,
        action_id: str,
        *,
        session_id: str,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> Optional[EvidenceManifest]:
        """Verify retained evidence for the opened session, even after restart.

        Missing or expired evidence returns None. Invalid evidence raises ValueError.
        Check manifest.completeness.complete separately before relying on the capture.
        """
        if not session_id or session_id != self._opened_session_id:
            raise PermissionError("Evidence access requires the opened session")
        await self.gateway.authorize_operation(
            caller=caller or self.caller,
            operation=Capability.READ,
            session_id=session_id,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        if await self.store.get_session(session_id) is None:
            return None
        return await asyncio.to_thread(
            recover_evidence_manifest, session_id, action_id, self.exec_session.data_dir
        )

    async def query(
        self,
        schema_type: Optional[str] = None,
        limit: Optional[int] = None,
        include_stale: bool = False,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> List[Dict[str, Any]]:
        """Query normalized findings from the session graph."""
        sid = session_id or self.session_id or ""
        await self.gateway.authorize_operation(
            caller=caller or self.caller,
            operation=Capability.READ,
            session_id=sid or None,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        max_rows = limit if limit is not None else self.settings.telemetry.default_query_limit
        if max_rows <= 0:
            return []
        if not sid:
            if not schema_type:
                return []
            rows = await self.store.query(schema_type, session_id=None, include_stale=include_stale)
            return rows[:max_rows]
        where = {"schema_type": schema_type} if schema_type else None
        async with self.store.read_snapshot() as db:
            return await query_nodes_paginated(
                db,
                session_id=sid,
                where=where,
                projection=RAW_NODE_COLUMNS + ("pik", "data"),
                include_stale=include_stale,
                decode_data=self.store.decode_node_data,
                max_rows=max_rows,
            )

    async def graph(
        self,
        include_stale: bool = False,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> Dict[str, Any]:
        """Return the full entity graph (nodes and edges) for the session."""
        sid = session_id or self.session_id or ""
        await self.gateway.authorize_operation(
            caller=caller or self.caller,
            operation=Capability.READ,
            session_id=sid or None,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        # ether-allow-full-load: cold-path full session graph export
        nodes, edges = await self.store.get_graph(sid, include_stale=include_stale)
        return {
            "session_id": sid,
            "nodes": nodes,
            "edges": edges,
            "total_nodes": len(nodes),
            "total_edges": len(edges),
        }

    async def diff(
        self,
        action_id: Optional[str] = None,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> Dict[str, Any]:
        """Compute set-theoretic graph delta."""
        sid = session_id or self.session_id or ""
        await self.gateway.authorize_operation(
            caller=caller or self.caller,
            operation=Capability.READ,
            session_id=sid or None,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        compiler = GraphTelemetryCompiler(self.store, sid, execution_session=self.exec_session)
        return await compiler.compute_graph_diff(action_id=action_id)

    async def snapshot(
        self,
        token_budget: Optional[int] = None,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> Dict[str, Any]:
        """Compile a token-budgeted telemetry snapshot of the session graph."""
        sid = session_id or self.session_id or ""
        await self.gateway.authorize_operation(
            caller=caller or self.caller,
            operation=Capability.READ,
            session_id=sid or None,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        compiler = GraphTelemetryCompiler(
            self.store,
            sid,
            execution_session=self.exec_session,
            settings=self.settings.telemetry,
        )
        return await compiler.compile_telemetry_snapshot(max_tokens=token_budget)

    async def blast_radius(
        self,
        entity_id: str,
        max_depth: int = 10,
        session_id: Optional[str] = None,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> Dict[str, Any]:
        """Compute reachable blast radius from a starting entity ID."""
        sid = session_id or self.session_id or ""
        await self.gateway.authorize_operation(
            caller=caller or self.caller,
            operation=Capability.READ,
            session_id=sid or None,
            session_grant=session_grant,
            request_grant=request_grant,
        )
        if not sid:
            return {
                "session_id": sid,
                "entity_id": entity_id,
                "reachable_ids": [],
                "count": 0,
            }
        async with self.store.read_snapshot() as db:
            reachable_ids = await compute_blast_radius_ids(
                db,
                session_id=sid,
                entity_id=entity_id,
                max_depth=max_depth,
            )
        return {
            "session_id": sid,
            "entity_id": entity_id,
            "reachable_ids": reachable_ids,
            "count": len(reachable_ids),
        }

    async def close_session(
        self,
        session_id: Optional[str] = None,
        *,
        private_key: Optional[bytes] = None,
        caller: Optional[CallerIdentity] = None,
        session_grant: Optional[PermissionGrant] = None,
        request_grant: Optional[PermissionGrant] = None,
    ) -> None:
        """Close and forensically seal a session under gateway Capability.SEAL authorization."""
        sid = session_id or self.session_id or ""
        await self.store.close_session(
            sid,
            private_key=private_key,
            gateway=self.gateway,
            caller=caller or self.caller,
            session_grant=session_grant,
            request_grant=request_grant,
        )
