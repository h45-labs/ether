"""Isolated supply-chain and packaging integrity tests (#79, #80, #81, #82, #100, #104)."""

from __future__ import annotations

import hashlib
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.fast
def test_dockerfile_pins_binary_checksums_and_base_digests() -> None:
    """Verify Dockerfile pins SHA-256 checksums for downloaded binaries and base images (#79)."""
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")

    # Base image and uv stage must be pinned by @sha256 digest
    from_lines = [
        line.strip()
        for line in dockerfile.splitlines()
        if line.strip().startswith(("FROM ", "COPY --from="))
    ]
    assert len(from_lines) >= 2
    for line in from_lines:
        assert re.search(r"@sha256:[0-9a-f]{64}\b", line), f"Unpinned image reference: {line}"

    # subfinder and nuclei must have amd64 and arm64 64-hex SHA-256 args and sha256sum -c before unzip
    for tool in ("SUBFINDER", "NUCLEI"):
        for arch in ("AMD64", "ARM64"):
            pattern = rf"^ARG {tool}_SHA256_{arch}=[0-9a-f]{{64}}$"
            assert re.search(pattern, dockerfile, re.MULTILINE), f"Missing {tool}_SHA256_{arch}"

    assert dockerfile.count("sha256sum -c -") >= 2
    for tool_zip in ("subfinder.zip", "nuclei.zip"):
        verify_pos = dockerfile.find(f'{tool_zip}" | sha256sum -c -')
        unzip_pos = dockerfile.find(f"unzip -q /tmp/{tool_zip}")
        assert verify_pos != -1 and unzip_pos != -1 and verify_pos < unzip_pos


@pytest.mark.fast
def test_dockerfile_installs_from_uv_lock() -> None:
    """Verify Dockerfile copies uv.lock and installs hash-verified locked dependencies (#80)."""
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert re.search(r"^COPY\s+pyproject\.toml\s+uv\.lock\s+", dockerfile, re.MULTILINE)
    assert "uv export --frozen --no-dev --no-emit-project" in dockerfile
    assert "pip install --no-cache-dir --require-hashes -r " in dockerfile
    assert "pip install --no-cache-dir --no-deps ." in dockerfile
    assert not re.search(r"pip install --no-cache-dir \.\s*$", dockerfile, re.MULTILINE)


@pytest.mark.fast
def test_ci_workflow_has_least_privilege_permissions() -> None:
    """Verify ci.yml declares top-level permissions: contents: read (#82)."""
    ci_data = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert ci_data.get("permissions") == {"contents": "read"}


@pytest.mark.fast
def test_release_workflow_uploads_sbom_and_fails_on_release_error() -> None:
    """Verify release.yml does not ignore GH Release errors and publishes CycloneDX SBOM (#81)."""
    release_data = yaml.safe_load(
        (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    )

    pypi_steps = release_data["jobs"]["pypi-release"]["steps"]
    gh_release_steps = [s for s in pypi_steps if "softprops/action-gh-release" in s.get("uses", "")]
    assert len(gh_release_steps) == 1
    assert gh_release_steps[0].get("continue-on-error") is not True

    docker_steps = release_data["jobs"]["docker-release"]["steps"]
    sbom_idx = next(
        i for i, s in enumerate(docker_steps) if "anchore/sbom-action" in s.get("uses", "")
    )
    assert docker_steps[sbom_idx]["with"]["output-file"] == "ether-sbom.cdx.json"

    after_steps = docker_steps[sbom_idx + 1 :]
    has_upload = any(
        "actions/upload-artifact" in s.get("uses", "")
        and s.get("with", {}).get("path") == "ether-sbom.cdx.json"
        for s in after_steps
    )
    has_attest = any(
        "cosign attest" in s.get("run", "") and "ether-sbom.cdx.json" in s.get("run", "")
        for s in after_steps
    )
    assert has_upload and has_attest


@pytest.mark.fast
def test_install_deps_pins_commits_and_verifies_checksums(tmp_path: Path) -> None:
    """Verify scripts/install_deps.sh pins git commits and verifies archive checksums (#100)."""
    script_path = REPO_ROOT / "scripts/install_deps.sh"
    script = script_path.read_text(encoding="utf-8")

    # Syntax check
    syntax = subprocess.run(
        ["bash", "-n", str(script_path)], capture_output=True, text=True, check=False
    )
    assert syntax.returncode == 0, syntax.stderr

    # No unpinned git clone of HEAD
    assert "git clone" not in script
    assert re.search(r'^NIKTO_COMMIT="[0-9a-f]{40}"$', script, re.MULTILINE)
    assert re.search(r'^EXPLOITDB_COMMIT="[0-9a-f]{40}"$', script, re.MULTILINE)
    assert 'fetch --depth 1 https://github.com/sullo/nikto.git "$NIKTO_COMMIT"' in script
    assert (
        'fetch --depth 1 https://gitlab.com/exploit-database/exploitdb.git "$EXPLOITDB_COMMIT"'
        in script
    )

    # Checksum verification precedes unzip for both subfinder and nuclei
    for tool in ("subfinder", "nuclei"):
        verify_idx = script.find(f'verify_sha256 "$tmp_dir/{tool}.zip"')
        unzip_idx = script.find(f'unzip -q "$tmp_dir/{tool}.zip"')
        assert verify_idx != -1 and unzip_idx != -1 and verify_idx < unzip_idx

    # Behavioral check of verify_sha256 helper on matching and mismatched payloads
    payload = tmp_path / "artifact.zip"
    payload.write_bytes(b"hermetic-test-payload")
    digest = hashlib.sha256(b"hermetic-test-payload").hexdigest()

    helper_snippet = script.split("verify_sha256()", 1)[1].split(
        "\nsubfinder_expected_sha256()", 1
    )[0]
    bash_fn = f'log_error() {{ echo "$1" >&2; }}\nverify_sha256(){helper_snippet}'

    ok = subprocess.run(
        ["bash", "-c", f"{bash_fn}\nverify_sha256 {payload} {digest}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr

    bad = subprocess.run(
        ["bash", "-c", f"{bash_fn}\nverify_sha256 {payload} {'0' * 64}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0


@pytest.mark.fast
def test_pyproject_and_uv_lock_require_mcp_v2() -> None:
    """Verify pyproject.toml and uv.lock declare mcp>=2.0.0 (#104)."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    assert "mcp>=2.0.0" in deps
    assert not any(d.startswith("mcp>=1.") for d in deps)

    uv_lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    ether_pkg = next(p for p in uv_lock["package"] if p["name"] == "ether-core")
    mcp_req = next(r for r in ether_pkg["metadata"]["requires-dist"] if r["name"] == "mcp")
    assert mcp_req["specifier"] == ">=2.0.0"
