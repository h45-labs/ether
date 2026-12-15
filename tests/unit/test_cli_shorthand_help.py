"""Tests for #162 passive NAME --help routing and #161 defensive ambiguity checks."""

from __future__ import annotations

import hashlib
import json
from unittest.mock import Mock

import pytest

from ether.cli.context import EXIT_SUCCESS, EXIT_USAGE_ERROR
from ether.cli.router import main
from ether.registry import discovery

pytestmark = pytest.mark.fast


@pytest.fixture
def synthetic_bundle(tmp_path, monkeypatch):
    root = tmp_path / "bundle"
    for name in ("fixture", "status"):
        folder = root / name
        folder.mkdir(parents=True)
        manifest = folder / "manifest.toml"
        manifest.write_text(
            f"""
[meta]
name = "{name}"
description = "Offline {name} description"
one_line_summary = "Offline {name} summary"
binary = "missing-binary-{name}"
[input]
accepts = ["fixture.input"]
[output]
produces = ["fixture.output"]
[profiles]
secret = ["never-disclose"]
""",
            encoding="utf-8",
        )

    adapters = {
        name: {
            "manifest_sha256": hashlib.sha256(
                (root / name / "manifest.toml").read_bytes()
            ).hexdigest()
        }
        for name in ("fixture", "status")
    }
    (root / "bundle_lock.json").write_text(json.dumps({"adapters": adapters}), encoding="utf-8")
    monkeypatch.setattr(discovery, "_find_bundled_tools_root", lambda: root)
    monkeypatch.setenv("ETHER_DATA_DIR", str(tmp_path / "absent"))
    monkeypatch.setenv("ETHER_MCP_AUTH_TOKEN", "never-disclose")
    return root


def _install_runtime_spies(monkeypatch) -> Mock:
    spy = Mock(side_effect=AssertionError("unexpected runtime side effect"))
    for target in (
        "ether.cli.context.CliContext.from_args",
        "ether.cli.commands.run.SupervisedExecutionService.execute_tool",
        "shutil.which",
        "socket.getaddrinfo",
        "socket.create_connection",
        "subprocess.Popen",
        "os.makedirs",
        "pathlib.Path.write_bytes",
        "pathlib.Path.write_text",
    ):
        monkeypatch.setattr(target, spy)
    return spy


def test_registered_name_help_routes_to_verified_preview_without_setup(
    synthetic_bundle, tmp_path, monkeypatch, capsys
):
    spy = _install_runtime_spies(monkeypatch)

    # JSON mode with leading Ether options and --input-schema
    assert (
        main(
            [
                "--json",
                "--policy",
                "unrestricted",
                "fixture",
                "--help",
                "--input-schema",
                "fixture.input",
            ]
        )
        == EXIT_SUCCESS
    )
    out, err = capsys.readouterr()
    assert not err
    assert "never-disclose" not in out
    payload = json.loads(out)
    assert payload["name"] == "fixture"
    assert payload["policy"] == "unrestricted"
    assert payload["input_schema"] == "fixture.input"
    assert payload["accepts"] == ["fixture.input"]
    assert payload["produces"] == ["fixture.output"]
    assert payload["missing"] == []
    assert set(payload["checks"].values()) == {"unverified"}

    # Human mode with -h
    assert main(["fixture", "-h"]) == EXIT_SUCCESS
    out, err = capsys.readouterr()
    assert not err
    assert "Offline fixture summary" in out
    assert "Missing requirements input_schema" in out
    assert "Unverified checks" in out
    assert "never-disclose" not in out

    # Quiet mode suppresses stdout and stderr on success
    assert main(["-q", "fixture", "--help"]) == EXIT_SUCCESS
    out, err = capsys.readouterr()
    assert out == ""
    assert err == ""

    assert not (tmp_path / "absent").exists()
    spy.assert_not_called()


def test_reserved_builtin_wins_over_colliding_bundle_name(synthetic_bundle, monkeypatch, capsys):
    preview_spy = Mock(side_effect=AssertionError("built-in must not route to tool preview"))
    monkeypatch.setattr("ether.cli.commands.tool.handle_tool_preview", preview_spy)

    with pytest.raises(SystemExit) as exc:
        main(["status", "--help"])
    assert exc.value.code == 0
    out, _ = capsys.readouterr()
    assert "usage: ether status" in out
    preview_spy.assert_not_called()


def test_explicit_tool_preview_works_for_colliding_name(synthetic_bundle, monkeypatch, capsys):
    spy = _install_runtime_spies(monkeypatch)

    assert main(["--json", "tool", "preview", "status"]) == EXIT_SUCCESS
    out, err = capsys.readouterr()
    assert not err
    assert json.loads(out)["name"] == "status"
    spy.assert_not_called()


@pytest.mark.parametrize(
    "argv",
    [
        ["unknown_op", "--help"],
        ["--json", "unknown_op", "--help"],
        ["../fixture", "--help"],
        ["--json", "../fixture", "--help"],
        ["FIXTURE", "--help"],
        ["--json", "FIXTURE", "--help"],
    ],
)
def test_unknown_and_case_mismatched_operations_are_rejected(
    synthetic_bundle, monkeypatch, capsys, argv
):
    spy = _install_runtime_spies(monkeypatch)
    assert main(argv) == EXIT_USAGE_ERROR
    out, err = capsys.readouterr()
    assert "never-disclose" not in out + err
    if "--json" in argv:
        assert not err
        payload = json.loads(out)
        assert payload["is_error"] is True
        assert payload["status"] == "error"
        assert payload["code"] == "INVALID_ARGUMENT"
        assert payload["error"] == "UnknownOperation"
        assert payload["phase"] == "input"
        assert payload["next_step"]
    else:
        assert out == ""
        assert "Unknown operation" in err
    spy.assert_not_called()


@pytest.mark.parametrize(
    "argv",
    [
        ["fixture", "--json", "--help"],
        ["fixture", "--help", "--json"],
        ["fixture", "--policy", "safe", "--help"],
        ["fixture", "-q", "--help"],
        ["fixture", "-s", "sess-1", "--help"],
        ["--json", "fixture", "--policy", "safe", "--help"],
    ],
)
def test_misplaced_ether_options_after_operation_are_rejected(
    synthetic_bundle, monkeypatch, capsys, argv
):
    spy = _install_runtime_spies(monkeypatch)
    assert main(argv) == EXIT_USAGE_ERROR
    out, err = capsys.readouterr()
    assert "never-disclose" not in out + err
    if "--json" in argv:
        assert not err
        payload = json.loads(out)
        assert payload["is_error"] is True
        assert payload["code"] == "INVALID_ARGUMENT"
        assert payload["error"] == "MisplacedOption"
        assert payload["phase"] == "input"
        assert payload["next_step"]
    else:
        assert out == ""
        assert "precede the operation" in err
    spy.assert_not_called()


@pytest.mark.parametrize(
    "argv",
    [
        ["fixture"],
        ["fixture", "192.0.2.1"],
        ["--json", "fixture", "192.0.2.1"],
        ["fixture", "--profile", "fast", "192.0.2.1"],
    ],
)
def test_execution_shorthand_remains_disabled(synthetic_bundle, monkeypatch, capsys, argv):
    spy = _install_runtime_spies(monkeypatch)
    assert main(argv) == EXIT_USAGE_ERROR
    out, err = capsys.readouterr()
    if "--json" in argv:
        assert not err
        payload = json.loads(out)
        assert payload["is_error"] is True
        assert payload["code"] == "INVALID_ARGUMENT"
        assert payload["error"] == "UnsupportedShorthand"
        assert payload["phase"] == "input"
        assert "ether run" in payload["next_step"]
    else:
        assert out == ""
        assert "not enabled" in err
    spy.assert_not_called()


@pytest.mark.parametrize(
    "argv",
    [
        ["fixture", "192.0.2.1", "--help"],
        ["fixture", "--help", "--bogus"],
        ["fixture", "--help", "--input-schema"],
        ["--json", "fixture", "--help", "--bogus"],
        ["--json", "-s", "sess-1", "fixture", "--help"],
        ["-s", "sess-1", "fixture", "--help"],
        ["--json", "--tools", "never-disclose", "fixture", "--help"],
    ],
)
def test_invalid_shorthand_help_arguments_and_custom_tools_are_rejected(
    synthetic_bundle, monkeypatch, capsys, argv
):
    spy = _install_runtime_spies(monkeypatch)
    assert main(argv) == EXIT_USAGE_ERROR
    out, err = capsys.readouterr()
    assert "never-disclose" not in out + err
    if "--json" in argv:
        assert not err
        payload = json.loads(out)
        assert payload["is_error"] is True
        assert payload["code"] == "INVALID_ARGUMENT"
        assert payload["phase"] == "input"
        assert payload["next_step"]
    else:
        assert out == ""
        assert err
    spy.assert_not_called()


def test_shorthand_help_rejects_tampered_manifest(synthetic_bundle, monkeypatch, capsys):
    (synthetic_bundle / "fixture" / "manifest.toml").write_text("never-disclose", encoding="utf-8")
    spy = _install_runtime_spies(monkeypatch)

    assert main(["--json", "fixture", "--help"]) == EXIT_USAGE_ERROR
    out, err = capsys.readouterr()
    assert not err
    payload = json.loads(out)
    assert payload["is_error"] is True
    assert payload["code"] == "INVALID_ARGUMENT"
    assert "never-disclose" not in out + err
    spy.assert_not_called()
