"""Hermetic clean exit-0 execution tests for NiktoAdapter, ExecutionSession, and SupervisedExecutionService."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from ether.core.executor import Executor
from ether.core.session import (
    ExecutionCompleted,
    ExecutionEvent,
    ExecutionFailed,
    ExecutionSession,
)
from ether.gateway.gate import ActionGateway, GatePolicy
from ether.graph.store import GraphStore
from ether.registry.adapter import clear_binary_cache
from ether.registry.registry import ToolRegistry
from ether.schemas.power import ActionRequest, ActionSource, CallerIdentity, JobStatusEnum
from ether.services.execution import SupervisedExecutionService


def _install_synthetic_nikto(bin_dir: Path) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    nikto_bin = bin_dir / "nikto"
    nikto_bin.write_text(
        """#!/usr/bin/env python3
import sys

sys.stderr.write("---------------------------------------------------------------------------\\n")
sys.stderr.write("+ Target IP:          127.0.0.1\\n")
print("- Nikto v2.5.0")
print("---------------------------------------------------------------------------")
print("+ Target IP:          127.0.0.1")
print("+ Target Hostname:    127.0.0.1")
print("+ Target Port:        8000")
print("+ Start Time:         2026-12-16 03:00:00 (GMT0)")
print("---------------------------------------------------------------------------")
print("+ Server: Werkzeug/3.0.1 Python/3.12.0")
print("+ GET /: The anti-clickjacking X-Frame-Options header is not present.")
print("+ GET /: The X-Content-Type-Options header is not set.")
print("+ GET /admin/: Directory indexing found.")
print("+ OPTIONS /: Allowed HTTP Methods: GET, HEAD, POST, OPTIONS .")
print("+ 7864 requests: 0 error(s) and 5 item(s) reported on remote host")
print("+ End Time:           2026-12-16 03:00:02 (GMT0) (2 seconds)")
print("---------------------------------------------------------------------------")
print("+ 1 host(s) tested")
sys.exit(0)
""",
        encoding="utf-8",
    )
    nikto_bin.chmod(nikto_bin.stat().st_mode | stat.S_IEXEC)
    return nikto_bin


@pytest.mark.asyncio
async def test_nikto_clean_exit_0_execution_session(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    _install_synthetic_nikto(bin_dir)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    clear_binary_cache()

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("NiktoTestWS")
        sess_id = await store.create_session(ws_id, "NiktoTestSess")

        registry = ToolRegistry()
        registry.load_tools()
        gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.UNRESTRICTED)
        executor = Executor()
        session = ExecutionSession(
            store=store,
            gateway=gateway,
            registry=registry,
            command_runner=executor,
            data_dir=str(tmp_path / "ether-data"),
        )

        target_finding = gateway.infer_target_finding("http://127.0.0.1:8000")
        target_node_id = await store.upsert_finding(sess_id, target_finding)

        statuses: list[JobStatusEnum] = []
        session.add_status_listener(lambda j: statuses.append(j.status))

        action = ActionRequest(
            caller=CallerIdentity.local_cli("nikto-test"),
            action_id=uuid4(),
            session_id=UUID(sess_id),
            tool_name="nikto",
            target_entity_id=target_node_id,
            params={"target": "http://127.0.0.1:8000", "flags": ["-h", "{target}"]},
            authorized_args=("-h", "{target}"),
            triggered_by=ActionSource.USER,
        )
        job_id = await session.dispatch(action)
        events: list[ExecutionEvent] = [ev async for ev in session.subscribe(job_id)]

        terminal = [ev for ev in events if isinstance(ev, (ExecutionCompleted, ExecutionFailed))]
        assert len(terminal) == 1
        assert isinstance(terminal[0], ExecutionCompleted)
        assert terminal[0].exit_code == 0
        assert terminal[0].persisted_findings_count == 5
        assert terminal[0].parse_errors_count == 0
        assert terminal[0].phase_outcomes == {
            "process": "completed",
            "capture": "complete",
            "interpretation": "complete",
            "persistence": "persisted",
        }
        assert statuses == [JobStatusEnum.RUNNING, JobStatusEnum.DONE]

        report = session.get_outcome_report(job_id)
        assert report is not None
        assert report.findings_persisted == 5
    finally:
        clear_binary_cache()
        await store.close()


@pytest.mark.asyncio
async def test_nikto_clean_exit_0_supervised_execution_service(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    _install_synthetic_nikto(bin_dir)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    clear_binary_cache()

    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("NiktoServiceWS")
        sess_id = await store.create_session(ws_id, "NiktoServiceSess")

        registry = ToolRegistry()
        registry.load_tools()
        gateway = ActionGateway(registry=registry, store=store, policy=GatePolicy.UNRESTRICTED)
        session = ExecutionSession.create(
            store=store,
            gateway=gateway,
            registry=registry,
            data_dir=str(tmp_path / "ether-data"),
        )
        service = SupervisedExecutionService(
            gateway=gateway,
            store=store,
            execution_session=session,
        )

        result = await service.execute_tool(
            tool_name="nikto",
            target="http://127.0.0.1:8000",
            profile="fast",
            session_id=sess_id,
            caller=CallerIdentity.local_cli("nikto-test"),
        )

        assert result["is_error"] is False
        assert result["status"] == "completed"
        assert result["exit_code"] == 0
        assert result["findings_count"] == 5
        assert result["diff"] is not None
        assert result["diff"]["total_delta_count"] > 0
        assert result["phase_outcomes"] == {
            "process": "completed",
            "capture": "complete",
            "interpretation": "complete",
            "persistence": "persisted",
        }
    finally:
        clear_binary_cache()
        await store.close()
