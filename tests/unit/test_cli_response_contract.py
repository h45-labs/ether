"""Tests for #163: CLI response contract across human, quiet, and JSON modes."""

from __future__ import annotations

import json
import sys
from unittest.mock import AsyncMock, patch

import pytest

from ether.cli.context import (
    EXIT_MISSING_DEP,
    EXIT_RUNTIME_ERROR,
    EXIT_SUCCESS,
    EXIT_USAGE_ERROR,
)
from ether.cli.router import main
from ether.registry.adapter import clear_binary_cache


def _install_stub_nuclei(tmp_path, monkeypatch, request):
    binary = tmp_path / "nuclei"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        'sys.stdout.write("<fixture>inert output</fixture>\\n")\n'
        'sys.stderr.write("fixture diagnostics\\n")\n',
        encoding="utf-8",
    )
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    clear_binary_cache()
    request.addfinalizer(clear_binary_cache)


@pytest.mark.fast
def test_cli_response_success_human_quiet_json(tmp_path, monkeypatch, request, capsys):
    _install_stub_nuclei(tmp_path, monkeypatch, request)
    opts = ["--data-dir", str(tmp_path), "--db", ":memory:"]
    cmd = ["run", "nuclei", "http://192.0.2.1/"]

    # 1. Human mode
    assert main([*opts, *cmd]) == EXIT_SUCCESS
    human = capsys.readouterr()
    assert "[*] Dispatching nuclei" in human.out
    assert "<fixture>inert output</fixture>" in human.out
    assert "[*] Execution finished" in human.out

    # 2. Quiet mode
    assert main([*opts, "-q", *cmd]) == EXIT_SUCCESS
    quiet = capsys.readouterr()
    assert quiet.out == ""
    assert quiet.err == ""

    # 3. JSON mode (one object on stdout, diagnostics on stderr)
    assert main([*opts, "-j", *cmd]) == EXIT_SUCCESS
    js = capsys.readouterr()
    payload = json.loads(js.out)
    assert payload["is_error"] is False
    assert payload["status"] == "completed"
    assert payload["exit_code"] == EXIT_SUCCESS
    assert payload["tool_name"] == "nuclei"
    assert "Dispatching nuclei" in js.err
    assert "<fixture>inert output</fixture>" in js.err

    # 4. JSON + Quiet mode (one object on stdout, quiet stderr)
    assert main([*opts, "-j", "--quiet", *cmd]) == EXIT_SUCCESS
    jq = capsys.readouterr()
    payload_jq = json.loads(jq.out)
    assert payload_jq["is_error"] is False
    assert payload_jq["status"] == "completed"
    assert jq.err == ""


@pytest.mark.fast
@pytest.mark.parametrize(
    "argv",
    [
        ["-j", "unknown_op"],
        ["--json", "run"],
        ["-j", "drift"],
        ["-j", "session", "list", "-s", "sess-a", "--session-id", "sess-b"],
    ],
)
def test_cli_response_early_parse_and_usage_errors_emit_single_json_object(tmp_path, capsys, argv):
    code = main(["--data-dir", str(tmp_path), "--db", ":memory:", *argv])
    assert code == EXIT_USAGE_ERROR
    streams = capsys.readouterr()
    payload = json.loads(streams.out)
    assert payload["is_error"] is True
    assert payload["status"] == "error"
    assert payload["code"] == "INVALID_ARGUMENT"
    assert payload["error_category"] == "INVALID_ARGUMENT"
    assert payload["phase"] == "input"
    assert payload["exit_code"] == EXIT_USAGE_ERROR
    assert payload["next_step"]


@pytest.mark.fast
def test_cli_response_unregistered_tool_modes(tmp_path, capsys):
    opts = ["--data-dir", str(tmp_path), "--db", ":memory:"]
    cmd = ["run", "nonexistent_tool_xyz", "192.0.2.1"]

    # Human mode
    assert main([*opts, *cmd]) == EXIT_MISSING_DEP
    human = capsys.readouterr()
    assert human.out == ""
    assert "not registered" in human.err
    assert "Remedy:" in human.err

    # Quiet mode
    assert main([*opts, "-q", *cmd]) == EXIT_MISSING_DEP
    quiet = capsys.readouterr()
    assert quiet.out == ""
    assert "not registered" in quiet.err
    assert "Remedy:" not in quiet.err

    # JSON mode
    assert main([*opts, "-j", *cmd]) == EXIT_MISSING_DEP
    js = capsys.readouterr()
    payload = json.loads(js.out)
    assert payload["is_error"] is True
    assert payload["status"] == "error"
    assert payload["code"] == "BINARY_MISSING"
    assert payload["error"] == "ToolNotFound"
    assert payload["phase"] == "input"
    assert payload["exit_code"] == EXIT_MISSING_DEP
    assert payload["tool_name"] == "nonexistent_tool_xyz"


@pytest.mark.fast
def test_cli_response_policy_rejection_modes(tmp_path, capsys):
    opts = ["--data-dir", str(tmp_path), "--db", ":memory:"]
    cmd = ["run", "nmap", "169.254.169.254"]

    # JSON mode
    assert main([*opts, "-j", *cmd]) == EXIT_RUNTIME_ERROR
    js = capsys.readouterr()
    payload = json.loads(js.out)
    assert payload["is_error"] is True
    assert payload["status"] == "error"
    assert payload["error_category"] == "SCOPE_BLOCKED"
    assert payload["phase"] == "authorization"
    assert payload["exit_code"] == EXIT_RUNTIME_ERROR
    assert payload["next_step"]
    assert "169.254.169.254" not in payload["message"]

    # Quiet mode
    assert main([*opts, "-q", *cmd]) == EXIT_RUNTIME_ERROR
    quiet = capsys.readouterr()
    assert quiet.out == ""
    assert "Remedy:" not in quiet.err


@pytest.mark.fast
def test_cli_response_timeout_and_partial_output_contracts(tmp_path, capsys):
    opts = ["--data-dir", str(tmp_path), "--db", ":memory:"]
    cmd = ["run", "nmap", "192.0.2.1"]

    # 1. Backgrounded wait timeout (status == running)
    bg_result = {
        "status": "running",
        "action_id": "act-bg-1",
        "session_id": "sess-1",
        "tool_name": "nmap",
        "is_error": False,
        "message": "Execution exceeded 1.0s deadline and is continuing in background.",
        "tokens_consumed": 0,
    }
    with patch(
        "ether.cli.commands.run.SupervisedExecutionService.execute_tool",
        new=AsyncMock(return_value=bg_result),
    ):
        assert main([*opts, "-j", "-q", *cmd]) == EXIT_SUCCESS
        streams = capsys.readouterr()
        payload = json.loads(streams.out)
        assert payload["is_error"] is False
        assert payload["status"] == "running"
        assert payload["action_id"] == "act-bg-1"
        assert payload["exit_code"] == EXIT_SUCCESS
        assert streams.err == ""

    # 2. Subprocess timeout (COMMAND_TIMEOUT)
    timeout_result = {
        "is_error": True,
        "code": "COMMAND_TIMEOUT",
        "error_category": "COMMAND_TIMEOUT",
        "error": "COMMAND_TIMEOUT",
        "phase": "execution",
        "message": "Execution timed out.",
        "next_step": "Check the action status before retrying.",
        "remediation": "Check the action status before retrying.",
        "exit_code": 1,
        "action_id": "act-to-1",
        "session_id": "sess-1",
    }
    with patch(
        "ether.cli.commands.run.SupervisedExecutionService.execute_tool",
        new=AsyncMock(return_value=timeout_result),
    ):
        assert main([*opts, "-j", "-q", *cmd]) == EXIT_RUNTIME_ERROR
        payload = json.loads(capsys.readouterr().out)
        assert payload["is_error"] is True
        assert payload["status"] == "error"
        assert payload["error_category"] == "COMMAND_TIMEOUT"
        assert payload["phase"] == "execution"
        assert payload["exit_code"] == EXIT_RUNTIME_ERROR

    # 3. Partial output / phase failure (INTERPRETATION_FAILED)
    partial_result = {
        "is_error": True,
        "code": "INTERPRETATION_FAILED",
        "error_category": "INTERPRETATION_FAILED",
        "error": "INTERPRETATION_FAILED",
        "phase": "interpretation",
        "message": "Interpretation failed.",
        "next_step": "Check the evidence format and parser version.",
        "remediation": "Check the evidence format and parser version.",
        "exit_code": 1,
        "action_id": "act-part-1",
        "session_id": "sess-1",
        "findings_count": 1,
        "phase_outcomes": {
            "process": "completed",
            "capture": "completed",
            "interpretation": "partial",
            "persistence": "skipped",
        },
    }
    with patch(
        "ether.cli.commands.run.SupervisedExecutionService.execute_tool",
        new=AsyncMock(return_value=partial_result),
    ):
        assert main([*opts, "-j", "-q", *cmd]) == EXIT_RUNTIME_ERROR
        payload = json.loads(capsys.readouterr().out)
        assert payload["is_error"] is True
        assert payload["error_category"] == "INTERPRETATION_FAILED"
        assert payload["phase"] == "interpretation"
        assert payload["phase_outcomes"]["interpretation"] == "partial"
        assert payload["findings_count"] == 1


@pytest.mark.fast
def test_cli_pipeline_error_contracts(tmp_path, capsys):
    from uuid import UUID

    opts = ["--data-dir", str(tmp_path), "--db", ":memory:"]

    # 1. Missing pipeline expression emits single JSON object with input phase
    assert main([*opts, "-j", "-q", "pipeline"]) == EXIT_USAGE_ERROR
    missing = capsys.readouterr()
    payload = json.loads(missing.out)
    assert payload["is_error"] is True
    assert payload["status"] == "error"
    assert payload["code"] == "INVALID_ARGUMENT"
    assert payload["phase"] == "input"
    assert UUID(payload["correlation_id"])
    assert payload["next_step"]

    # 2. InvalidPipeline expression emits single JSON object with input phase
    assert main([*opts, "-j", "-q", "pipeline", "unknown_pipeline_tool"]) == EXIT_USAGE_ERROR
    invalid = capsys.readouterr()
    inv_payload = json.loads(invalid.out)
    assert inv_payload["is_error"] is True
    assert inv_payload["status"] == "error"
    assert inv_payload["code"] == "INVALID_ARGUMENT"
    assert inv_payload["error"] == "InvalidPipeline"
    assert inv_payload["phase"] == "input"
    assert UUID(inv_payload["correlation_id"]) != UUID(payload["correlation_id"])
    assert inv_payload["next_step"]

    # 3. AuthorizationRejected from pipeline service emits redacted SCOPE_BLOCKED JSON
    auth_err = {
        "is_error": True,
        "code": "SCOPE_BLOCKED",
        "error_category": "SCOPE_BLOCKED",
        "error": "SCOPE_BLOCKED",
        "phase": "authorization",
        "correlation_id": "11111111-1111-4111-8111-111111111111",
        "message": "Request rejected by policy.",
        "next_step": "Check caller grants and session scope.",
        "remediation": "Check caller grants and session scope.",
        "exit_code": 1,
    }
    with patch(
        "ether.cli.commands.pipeline.SupervisedExecutionService.execute_pipeline",
        new=AsyncMock(return_value=auth_err),
    ):
        assert main([*opts, "-j", "-q", "pipeline", "nmap(target=169.254.169.254)"]) == (
            EXIT_RUNTIME_ERROR
        )
        auth_out = capsys.readouterr()
        auth_payload = json.loads(auth_out.out)
        assert auth_payload["is_error"] is True
        assert auth_payload["status"] == "error"
        assert auth_payload["code"] == "SCOPE_BLOCKED"
        assert auth_payload["phase"] == "authorization"
        assert auth_payload["correlation_id"] == "11111111-1111-4111-8111-111111111111"
        assert auth_payload["next_step"]
        assert auth_out.err == ""
