"""Unit tests for ToolRegistry trust_mode validation and trusted_public_keys decoding."""

import base64
import hashlib
import textwrap
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ether.config import EtherSettings, RegistrySettings
from ether.registry.loader import PluginLoader
from ether.registry.registry import ToolRegistry


def _write_dummy_plugin(tools_dir: Path, name: str = "dummy_plugin") -> tuple[Path, Path]:
    tool_dir = tools_dir / name
    tool_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = tool_dir / "manifest.toml"
    adapter_path = tool_dir / "adapter.py"

    manifest_path.write_text(
        textwrap.dedent(
            f"""\
            [meta]
            name = "{name}"
            description = "Harmless synthetic plugin for trust validation tests"
            categories = ["Testing"]
            execution_tier = "coroutine"

            [input]
            accepts = ["network.host"]

            [output]
            produces = ["network.host"]
            """
        ),
        encoding="utf-8",
    )
    adapter_path.write_text(
        textwrap.dedent(
            """\
            from typing import AsyncIterator, List
            from ether.registry.adapter import ToolAdapter
            from ether.schemas.base import BaseFinding

            class DummyPluginAdapter(ToolAdapter):
                execution_tier = "coroutine"
                def validate_install(self) -> bool:
                    return True
                def build_command(self, target, params) -> List[str]:
                    return []
                async def parse_output(self, output, target) -> AsyncIterator[BaseFinding]:
                    if False:
                        yield BaseFinding(pik={}, data={})
            """
        ),
        encoding="utf-8",
    )
    return adapter_path, manifest_path


def _sign_plugin(adapter_path: Path, manifest_path: Path) -> bytes:
    priv = Ed25519PrivateKey.generate()
    digest = PluginLoader.compute_bundle_digest(adapter_path, manifest_path)
    sig_b64 = base64.b64encode(priv.sign(digest)).decode("ascii")
    adapter_path.with_suffix(".py.sig").write_text(sig_b64, encoding="utf-8")
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    manifest_path.with_suffix(".toml.sha256").write_text(manifest_sha, encoding="utf-8")
    return priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


@pytest.mark.fast
@pytest.mark.parametrize("encoding", ["base64", "hex"])
def test_tool_registry_strict_mode_decodes_base64_and_hex_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, encoding: str
) -> None:
    """ToolRegistry loads a signed adapter in strict mode with both Base64 and hex keys (#109)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("ETHER_PLUGIN_TRUST_MODE", raising=False)

    tools_dir = tmp_path / "tools"
    adapter_path, manifest_path = _write_dummy_plugin(tools_dir)
    pub_raw = _sign_plugin(adapter_path, manifest_path)
    pub_key = base64.b64encode(pub_raw).decode("ascii") if encoding == "base64" else pub_raw.hex()

    settings = EtherSettings(
        registry=RegistrySettings(trust_mode="strict", trusted_public_keys=[pub_key])
    )
    reg = ToolRegistry(tools_dir=str(tools_dir), settings=settings)
    reg.load_tools()

    entry = reg.get_tool("dummy_plugin")
    assert entry is not None
    assert entry["adapter"].__class__.__name__ == "DummyPluginAdapter"


@pytest.mark.fast
@pytest.mark.parametrize(
    "bad_key",
    [
        "not-valid-base64!",
        "z" * 64,
        base64.b64encode(b"too-short").decode("ascii"),
        "",
    ],
)
def test_tool_registry_strict_mode_rejects_invalid_trusted_public_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_key: str
) -> None:
    """Invalid trusted_public_keys raise a clear ValueError instead of failing later (#109)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("ETHER_PLUGIN_TRUST_MODE", raising=False)

    tools_dir = tmp_path / "tools"
    adapter_path, manifest_path = _write_dummy_plugin(tools_dir)
    _sign_plugin(adapter_path, manifest_path)

    settings = EtherSettings(
        registry=RegistrySettings(trust_mode="strict", trusted_public_keys=[bad_key])
    )
    reg = ToolRegistry(tools_dir=str(tools_dir), settings=settings)
    reg.load_tools()

    with pytest.raises(ValueError, match="Invalid trusted_public_keys entry"):
        reg.get_tool("dummy_plugin")


@pytest.mark.fast
@pytest.mark.parametrize("bad_mode", ["enforce", "1", "true", "unknown"])
def test_tool_registry_invalid_env_trust_mode_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_mode: str
) -> None:
    """Unrecognized ETHER_PLUGIN_TRUST_MODE values fail closed and never load unsigned adapters in DEV (#113)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ETHER_PLUGIN_TRUST_MODE", bad_mode)

    tools_dir = tmp_path / "tools"
    _write_dummy_plugin(tools_dir)

    reg_lazy = ToolRegistry(tools_dir=str(tools_dir))
    reg_lazy.load_tools()
    with pytest.raises(ValueError, match="Invalid plugin trust mode"):
        reg_lazy.get_tool("dummy_plugin")

    eager_settings = EtherSettings(registry=RegistrySettings(lazy_load_adapters=False))
    reg_eager = ToolRegistry(tools_dir=str(tools_dir), settings=eager_settings)
    reg_eager.load_tools()
    assert "dummy_plugin" not in reg_eager.tools
    assert "Invalid plugin trust mode" in reg_eager.load_errors["dummy_plugin"]


@pytest.mark.fast
def test_tool_registry_explicit_dev_mode_allows_unsigned_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Explicit 'dev' ETHER_PLUGIN_TRUST_MODE still permits unsigned local adapters (#113)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ETHER_PLUGIN_TRUST_MODE", " DEV ")

    tools_dir = tmp_path / "tools"
    _write_dummy_plugin(tools_dir)

    reg = ToolRegistry(tools_dir=str(tools_dir))
    reg.load_tools()
    entry = reg.get_tool("dummy_plugin")
    assert entry is not None
    assert entry["adapter"].__class__.__name__ == "DummyPluginAdapter"
