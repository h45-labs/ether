"""Offline preview must stay independent of the runtime and any installed tools."""

import hashlib
import json
from unittest.mock import Mock

import pytest

from ether.cli.router import main
from ether.registry import discovery

pytestmark = pytest.mark.fast


@pytest.fixture
def static_bundle(tmp_path, monkeypatch):
    root = tmp_path / "bundle"
    folder = root / "fixture"
    folder.mkdir(parents=True)
    manifest = folder / "manifest.toml"
    manifest.write_text(
        """
[meta]
name = "fixture"
description = "Offline example"
binary = "missing"
[input]
accepts = ["fixture.input"]
[output]
produces = ["fixture.output"]
[profiles]
secret = ["never-disclose"]
"""
    )
    entry = {"manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    (root / "bundle_lock.json").write_text(json.dumps({"adapters": {"fixture": entry}}))
    monkeypatch.setattr(discovery, "_find_bundled_tools_root", lambda: root)
    monkeypatch.setenv("ETHER_DATA_DIR", str(tmp_path / "absent"))
    monkeypatch.setenv("ETHER_MCP_AUTH_TOKEN", "never-disclose")
    return manifest


def test_static_preview_needs_no_runtime(static_bundle, tmp_path, monkeypatch, capsys):
    spy = Mock(side_effect=AssertionError("unexpected side effect"))
    for name in (
        "ether.cli.context.CliContext.from_args",
        "shutil.which",
        "socket.getaddrinfo",
        "socket.create_connection",
        "subprocess.Popen",
        "os.makedirs",
        "pathlib.Path.write_bytes",
        "pathlib.Path.write_text",
    ):
        monkeypatch.setattr(name, spy)
    assert main(["--json", "tool", "preview", "fixture", "--input-schema", "fixture.input"]) == 0
    out, err = capsys.readouterr()
    assert not err and "never-disclose" not in out
    preview = json.loads(out)
    assert preview["produces"] == ["fixture.output"]
    assert preview["missing"] == []
    assert preview["policy"] == "safe"
    assert set(preview["checks"].values()) == {"unverified"}
    assert main(["tool", "preview", "fixture"]) == 0
    out, err = capsys.readouterr()
    assert "Offline example" in out and "missing" in out and "never-disclose" not in out
    assert not (tmp_path / "absent").exists()
    spy.assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        ["../fixture"],
        ["fixture", "--input-schema", "never-disclose"],
        ["fixture", "--tools", "never-disclose"],
        ["missing"],
    ],
)
def test_preview_rejects_unsupported_input(static_bundle, args, capsys):
    assert main(["--json", "tool", "preview", *args]) == 2
    out, err = capsys.readouterr()
    assert json.loads(out)["is_error"]
    assert "never-disclose" not in out + err


def test_preview_requires_verified_manifest(static_bundle, capsys):
    static_bundle.write_text("never-disclose")
    assert main(["--json", "tool", "preview", "fixture"]) == 2
    out, err = capsys.readouterr()
    assert json.loads(out)["is_error"]
    assert "never-disclose" not in out + err
