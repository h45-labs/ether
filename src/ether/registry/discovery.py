"""Read first-party operation metadata without importing or probing adapters."""

import hashlib
import re
import tomllib
from typing import Any

from ether.registry.loader import PluginSecurityError, _find_bundled_tools_root, _read_bundle_lock
from ether.registry.manifest import Manifest


def bundled_names() -> frozenset[str]:
    """Retrieve the operation inventory without loading adapter implementations."""
    return frozenset(_read_bundle_lock(_find_bundled_tools_root()))


def bundled_manifest(name: str) -> Manifest:
    """Validate exactly the bytes being parsed, against the installed bundle lock."""
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", name):
        raise ValueError("Invalid operation name")
    root = _find_bundled_tools_root()
    entry = _read_bundle_lock(root).get(name)
    if entry is None:
        raise ValueError("Unknown operation")
    path = root / name / "manifest.toml"
    if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
        raise PluginSecurityError("Unavailable bundled manifest")
    raw = path.read_bytes()
    if not isinstance(entry, dict) or hashlib.sha256(raw).hexdigest() != entry.get(
        "manifest_sha256"
    ):
        raise PluginSecurityError("Unverified bundled manifest")
    manifest = Manifest.model_validate(tomllib.loads(raw.decode("utf-8")))
    if manifest.meta.name != name:
        raise PluginSecurityError("Mismatched bundled manifest")
    return manifest


def preview_operation(name: str, *, policy: str, input_schema: str | None = None) -> dict[str, Any]:
    """Report static input requirements. This does not issue an execution grant."""
    manifest = bundled_manifest(name)
    accepted = manifest.input.get("accepts", [])
    if input_schema is not None and input_schema not in accepted:
        raise ValueError("Unsupported input schema")
    return {
        "name": name,
        "summary": manifest.meta.one_line_summary or manifest.meta.description,
        "policy": policy,
        "input_schema": input_schema,
        "accepts": accepted,
        "target_types": manifest.input.get("target_types", []),
        "produces": manifest.output.get("produces", []),
        "missing": [] if input_schema else ["input_schema"],
        "constraints": {
            "tier": manifest.meta.execution_tier,
            "default_timeout_seconds": manifest.execution.default_timeout_sec,
        },
        "checks": dict.fromkeys(
            ("installation", "authorization", "destination", "isolation"), "unverified"
        ),
    }
