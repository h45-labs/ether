"""Exercise the embedding contract through the real registry and a process double (#204)."""

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest

from ether import Ether, EtherSettings, GatePolicy, SupervisedExecutionService
from ether.schemas.power import CallerIdentity, InterfaceType

pytestmark = [pytest.mark.fast, pytest.mark.asyncio]
TARGET = "192.0.2.10"


@pytest.fixture
def formatter(tmp_path: Path, monkeypatch):
    """Install only a local fixture. Keep production plugin trust unchanged."""
    root = tmp_path / "tools"
    tool = root / "formatter"
    tool.mkdir(parents=True)
    (tool / "manifest.toml").write_text(
        """[meta]
name = "formatter"
description = "Plain text formatter"
binary = "formatter"
[input]
accepts = ["network.host"]
[output]
produces = []
[flags]
allowed = ["--label"]
[flags.value_types]
"--label" = "string"
"""
    )
    (tool / "adapter.py").write_text(
        """from ether import ToolAdapter

class Formatter(ToolAdapter):
    name = "formatter"

    def validate_install(self):
        return True

    def build_command(self, target, params):
        return [self.name, *self.normalize_flags(params)]

    async def parse_output(self, raw_stdout, target, context=None):
        if raw_stdout == "invalid":
            raise ValueError("fixture format error")
        # A valid output line produces no typed finding.
        for finding in ():
            yield finding
"""
    )
    (root / "unregistered").mkdir()
    (root / "unregistered" / "manifest.toml").write_text(
        (tool / "manifest.toml").read_text().replace("formatter", "unregistered")
    )
    settings = EtherSettings.load(data_dir=str(tmp_path))
    settings.registry.trust_mode = "dev"
    settings.storage.capture_evidence = True
    process = Mock(returncode=0)
    process.wait = AsyncMock(return_value=0)
    process.stdout.read = AsyncMock(side_effect=[b"plain text\n", b""])
    process.stderr.read = AsyncMock(return_value=b"")
    launch = AsyncMock(return_value=process)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
    return Ether.open(
        settings=settings,
        db_path=str(tmp_path / "store.db"),
        tools_dir=str(root),
        policy=GatePolicy.SAFE,
    ), launch


async def test_discovery_and_denial_before_launch(formatter):
    context, launch = formatter
    async with context as sdk:
        assert [tool["name"] for tool in sdk.search_tools()] == ["formatter"]
        assert sdk.gateway.preflight_verify("formatter", TARGET).is_valid
        unknown = await sdk.run("unregistered", TARGET)
        assert unknown["code"] == "BINARY_MISSING"
        untrusted = CallerIdentity.unverified("fixture", interface=InterfaceType.SDK)
        denied = await sdk.run("formatter", TARGET, caller=untrusted)
        assert denied["code"] == "SCOPE_BLOCKED"
        service = SupervisedExecutionService(sdk.gateway, sdk.store, sdk.exec_session, sdk.caller)
        legacy = await service.execute_tool(
            "formatter", TARGET, arguments={"raw_flags": "--label x"}, session_id=sdk.session_id
        )
        assert legacy["code"] == "INVALID_ARGUMENT"
        for result in (unknown, denied, legacy):
            assert result["is_error"] and result["correlation_id"] and result["next_step"]
        assert await sdk.query() == []
        launch.assert_not_called()


async def test_registered_zero_findings_preserve_arguments_and_evidence(formatter):
    context, launch = formatter
    async with context as sdk:
        flags = ["--label", "two  words", "--label", "café"]
        result = await sdk.run("formatter", TARGET, flags=flags, include_raw=True)
        assert not result["is_error"], result
        assert launch.await_args.args == ("formatter", *flags)
        assert result["findings_count"] == 0
        assert result["phase_outcomes"] == {
            "process": "completed",
            "capture": "complete",
            "interpretation": "none",
            "persistence": "persisted",
        }
        assert "plain text" in result["raw_stdout"]
        action = UUID(result["action_id"])
        assert sdk.exec_session.get_action_evidence_manifest(action).completeness.complete
        assert sdk.exec_session.verify_action_evidence(action).valid
        launch.assert_awaited_once()


async def test_reopen_recovers_timeline_and_notes_but_not_live_jobs(formatter, tmp_path):
    context, _ = formatter
    async with context as sdk:
        workspace = await sdk.store.create_workspace("Practice")
        session = await sdk.store.create_session(workspace, "Attempt")
        await sdk.store.save_notes("learning", session, "fixture notes")
        result = await sdk.run("formatter", TARGET, session_id=session)
        assert not result["is_error"], result
        action = result["action_id"]
        other = sdk.session_id

    async with Ether.open(
        db_path=str(tmp_path / "store.db"),
        data_dir=str(tmp_path),
        session_id=session,
        tools_dir=str(tmp_path / "tools"),
    ) as reopened:
        assert await reopened.store.get_notes("learning", session) == "fixture notes"
        events = await reopened.store.get_event_log(session)
        assert any(json.loads(row["action_payload"]).get("action_id") == action for row in events)
        assert all(
            json.loads(row["action_payload"]).get("action_id") != action
            for row in await reopened.store.get_event_log(other)
        )
        assert reopened.exec_session.get_job(UUID(action)) is None
        assert reopened.exec_session.get_action_evidence_manifest(UUID(action)) is None


@pytest.mark.parametrize("failure", ["capture", "interpretation"])
async def test_zero_findings_does_not_hide_a_failed_phase(formatter, failure):
    context, launch = formatter
    if failure == "capture":
        launch.return_value.stdout.read.side_effect = [OSError("fixture read failure"), b""]
    else:
        launch.return_value.stdout.read.side_effect = [b"invalid\n", b""]
    async with context as sdk:
        result = await sdk.run("formatter", TARGET, include_raw=True)
        assert result["is_error"], result
        assert result["code"] == failure.upper() + "_FAILED"
        assert result["phase_outcomes"][failure] in {"error", "partial"}
        assert result["findings_count"] == 0
        assert "raw_stdout" not in result


@pytest.mark.parametrize("explicit_abort", [True, False], ids=["abort", "context_exit"])
async def test_stream_wait_timeout_and_teardown(formatter, explicit_abort):
    context, launch = formatter
    chunks = []
    process = launch.return_value
    process.returncode = None
    stopped = asyncio.Event()

    async def wait():
        await stopped.wait()
        return process.returncode

    def terminate():
        process.returncode = -15
        stopped.set()

    process.wait.side_effect = wait
    process.terminate.side_effect = terminate
    async with context as sdk:
        service = SupervisedExecutionService(
            sdk.gateway, sdk.store, execution_session=sdk.exec_session, default_caller=sdk.caller
        )
        result = await service.execute_tool(
            "formatter",
            TARGET,
            session_id=sdk.session_id,
            chunk_callback=chunks.append,
            wait_timeout_seconds=0.1,
        )
        assert result["status"] == "running", result
        assert result["timeout_type"] == "wait_timeout"
        assert "plain text" in "".join(chunks)
        action = result["action_id"]
        if explicit_abort:
            assert (await sdk.abort(action))["aborted"]
            assert not (await sdk.abort(action))["aborted"]
    assert stopped.is_set()
    report = sdk.exec_session.get_outcome_report(UUID(action))
    assert report.process_outcome == "cancelled"
    assert report.capture_outcome == "incomplete"
    assert not sdk.exec_session.get_action_evidence_manifest(UUID(action)).completeness.complete
    assert sdk.exec_session.get_active_jobs_count() == 0
