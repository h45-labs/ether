"""Unit tests for #165: Attributable evidence capture before interpretation."""

import json
import sys
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, Optional
from uuid import UUID

import pytest

from ether.common.evidence import (
    BoundedEvidenceBuffer,
    EvidenceCaptureWriter,
    EvidenceFrame,
    read_channel_bytes,
    read_channel_text,
    verify_evidence,
)
from ether.common.forensic_log import LogSpooler
from ether.core.executor import Executor
from ether.core.session import ExecutionSession
from ether.gateway.gate import (
    ActionGateway,
    ActionRequest,
    ActionSource,
    CallerIdentity,
    GatePolicy,
)
from ether.graph.store import GraphStore
from ether.registry.adapter import ToolAdapter
from ether.registry.registry import ToolRegistry
from ether.schemas.base import BaseFinding
from ether.schemas.network import NetworkHost

pytestmark = pytest.mark.fast


def test_split_unicode_across_chunks_preserved_byte_for_byte(tmp_path: Path):
    text = "host=alpha 🚀 euro=€ café=é\n"
    raw = text.encode("utf-8")
    # Split inside the 4-byte rocket emoji and inside the 3-byte euro sign
    split1 = raw.index("🚀".encode("utf-8")) + 2
    split2 = raw.index("€".encode("utf-8")) + 1

    writer = EvidenceCaptureWriter(
        session_id="sess-unicode",
        action_id="act-unicode",
        tool="synthetic",
        target="192.0.2.1",
        evidence_dir=tmp_path,
    )
    writer.record_bytes("stdout", raw[:split1])
    writer.record_bytes("stdout", raw[split1:split2])
    writer.record_bytes("stdout", raw[split2:])
    manifest = writer.finalize(exit_code=0)

    assert manifest.completeness.complete is True
    assert manifest.completeness.frames_captured == 3
    assert manifest.redaction_state == "clean"

    decoded, had_errors = read_channel_text(writer.artifact_path, channel="stdout")
    assert had_errors is False
    assert "\ufffd" not in decoded
    assert decoded == text
    assert read_channel_bytes(writer.artifact_path, channel="stdout") == raw

    ver = verify_evidence(writer.manifest_path)
    assert ver.valid is True
    assert ver.absent is False
    assert ver.frame_count == 3


def test_mixed_streams_preserve_capture_order_and_channel_separation(tmp_path: Path):
    writer = EvidenceCaptureWriter(
        session_id="sess-mixed",
        action_id="act-mixed",
        tool="synthetic",
        target="192.0.2.2",
        evidence_dir=tmp_path,
    )
    f0 = writer.record_text("stdout", "out-1\n")
    f1 = writer.record_text("stderr", "err-1\n")
    f2 = writer.record_text("stdout", "out-2\n")
    f3 = writer.record_text("stderr", "err-2\n")
    manifest = writer.finalize(exit_code=0)

    assert [f.seq for f in (f0, f1, f2, f3) if f is not None] == [0, 1, 2, 3]
    assert manifest.channels == ("stdout", "stderr")
    assert set(manifest.channel_sha256.keys()) == {"stdout", "stderr"}

    out_text, _ = read_channel_text(writer.artifact_path, channel="stdout")
    err_text, _ = read_channel_text(writer.artifact_path, channel="stderr")
    assert out_text == "out-1\nout-2\n"
    assert err_text == "err-1\nerr-2\n"


def test_display_log_distinguished_from_exact_parser_input(tmp_path: Path):
    raw_stdout = '\x1b[32mprogress 10%\rprogress 100%\x1b[0m\n{"host":"192.0.2.1"}\n'
    display_log = tmp_path / "display.log"
    spooler = LogSpooler(str(display_log))
    spooler.write("=== Execution Start ===\n")
    spooler.write(raw_stdout)
    spooler.write("=== Execution End ===\n")
    spooler.close()

    writer = EvidenceCaptureWriter(
        session_id="sess-distinguish",
        action_id="act-distinguish",
        tool="synthetic",
        target="192.0.2.1",
        evidence_dir=tmp_path,
    )
    writer.record_text("stdout", raw_stdout)
    writer.finalize(exit_code=0)

    display_text = display_log.read_text(encoding="utf-8")
    exact_text, _ = read_channel_text(writer.artifact_path, channel="stdout")

    assert "=== Execution Start ===" in display_text
    assert "\x1b[32m" not in display_text
    assert "progress 10%" not in display_text

    assert "=== Execution Start ===" not in exact_text
    assert exact_text == raw_stdout


def test_bounded_buffer_and_capture_truncation(tmp_path: Path):
    buf = BoundedEvidenceBuffer(max_bytes=20, max_frames=2)
    for i in range(4):
        frame = EvidenceFrame(
            seq=i,
            channel="stdout",
            captured_at="2026-01-01T00:00:00+00:00",
            encoding="utf-8",
            byte_length=8,
            payload_b64="YWFhYWFhYWE=",
            sha256="0" * 64,
            redaction_state="clean",
        )
        assert buf.append(frame) is True
    assert len(buf.snapshot()) == 2
    assert buf.current_bytes == 16
    assert buf.evicted_frames == 2
    assert buf.evicted_bytes == 16

    oversized = EvidenceFrame(
        seq=99,
        channel="stdout",
        captured_at="2026-01-01T00:00:00+00:00",
        encoding="utf-8",
        byte_length=25,
        payload_b64="YQ==" * 25,
        sha256="0" * 64,
        redaction_state="clean",
    )
    assert buf.append(oversized) is False

    writer = EvidenceCaptureWriter(
        session_id="sess-trunc",
        action_id="act-trunc",
        tool="synthetic",
        target="192.0.2.3",
        evidence_dir=tmp_path,
        max_capture_bytes=10,
    )
    writer.record_bytes("stdout", b"0123456789")
    dropped = writer.record_bytes("stdout", b"ABCDEF")
    assert dropped is None
    manifest = writer.finalize(exit_code=0)

    assert manifest.completeness.truncated is True
    assert manifest.completeness.complete is False
    assert manifest.completeness.bytes_captured == 10
    assert manifest.completeness.bytes_dropped == 6
    assert manifest.completeness.frames_dropped == 1
    assert verify_evidence(writer.manifest_path).valid is True


def test_tamper_and_absent_evidence_fail_verification(tmp_path: Path):
    # Absent manifest
    missing_manifest = tmp_path / "does_not_exist.evidence.manifest.json"
    res_missing_manifest = verify_evidence(missing_manifest)
    assert res_missing_manifest.valid is False
    assert res_missing_manifest.absent is True

    writer = EvidenceCaptureWriter(
        session_id="sess-tamper",
        action_id="act-tamper",
        tool="synthetic",
        target="192.0.2.4",
        evidence_dir=tmp_path,
    )
    writer.record_text("stdout", "clean line\n")
    writer.finalize(exit_code=0)

    # Tamper artifact
    original_artifact = writer.artifact_path.read_text(encoding="utf-8")
    writer.artifact_path.write_text(original_artifact + "\n", encoding="utf-8")
    res_tamper_artifact = verify_evidence(writer.manifest_path)
    assert res_tamper_artifact.valid is False
    assert res_tamper_artifact.absent is False
    assert res_tamper_artifact.artifact_hash_valid is False

    # Restore artifact, tamper manifest
    writer.artifact_path.write_text(original_artifact, encoding="utf-8")
    manifest_data = json.loads(writer.manifest_path.read_text(encoding="utf-8"))
    manifest_data["tool"] = "tampered-tool"
    writer.manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")
    res_tamper_manifest = verify_evidence(writer.manifest_path)
    assert res_tamper_manifest.valid is False
    assert res_tamper_manifest.manifest_valid is False

    # Delete artifact -> absent evidence must NEVER verify successfully
    writer.artifact_path.unlink()
    res_absent_artifact = verify_evidence(writer.manifest_path)
    assert res_absent_artifact.valid is False
    assert res_absent_artifact.absent is True


def test_default_redaction_and_retention_metadata(tmp_path: Path):
    secret_token = "Bearer abcdefghijklmnopqrstuvwxyz12345"
    writer = EvidenceCaptureWriter(
        session_id="sess-redact",
        action_id="act-redact",
        tool="synthetic",
        target="192.0.2.5",
        evidence_dir=tmp_path,
        retention_class="forensic",
    )
    writer.record_text("stdout", f"Authorization: {secret_token}\n")
    manifest = writer.finalize(exit_code=0)

    assert manifest.redaction_state == "redacted"
    assert manifest.retention_class == "forensic"
    assert manifest.retain_until is not None

    persisted_text, _ = read_channel_text(writer.artifact_path, channel="stdout")
    assert "abcdefghijklmnopqrstuvwxyz12345" not in persisted_text
    assert "***REDACTED***" in persisted_text
    assert verify_evidence(writer.manifest_path).valid is True


class _SyntheticPyAdapter(ToolAdapter):
    name = "synthetic_py"
    description = "Synthetic python subprocess adapter for evidence capture test"

    def validate_install(self) -> bool:
        return True

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> list[str]:
        script = (
            "import sys; "
            "sys.stdout.buffer.write(b'line1:\\xf0\\x9f'); "
            "sys.stdout.buffer.flush(); "
            "sys.stderr.write('warn1\\n'); "
            "sys.stderr.flush(); "
            "sys.stdout.buffer.write(b'\\x9a\\x80\\n'); "
            "sys.stdout.buffer.flush()"
        )
        return [sys.executable, "-c", script]

    async def parse_output(
        self,
        raw_stdout: str,
        target: BaseFinding,
        context: Optional[Dict[str, Any]] = None,
    ) -> AsyncIterator[BaseFinding]:
        if raw_stdout.strip():
            yield NetworkHost.create(ip="192.0.2.10")


@pytest.mark.asyncio
async def test_executor_direct_evidence_capture_split_unicode_and_stderr(tmp_path: Path):
    executor = Executor()
    writer = EvidenceCaptureWriter(
        session_id="sess-exec",
        action_id="act-exec",
        tool="synthetic_py",
        target="192.0.2.10",
        evidence_dir=tmp_path,
    )
    findings = [
        f
        async for f in executor.run_tool(
            adapter=_SyntheticPyAdapter(),
            target=NetworkHost.create(ip="192.0.2.10"),
            params={},
            task_id="act-exec",
            cwd=str(tmp_path),
            evidence_writer=writer,
        )
    ]
    assert len(findings) == 1
    ver = verify_evidence(writer.manifest_path)
    assert ver.valid is True
    stdout_text, had_err = read_channel_text(writer.artifact_path, channel="stdout")
    stderr_text, _ = read_channel_text(writer.artifact_path, channel="stderr")
    assert had_err is False
    assert stdout_text == "line1:🚀\n"
    assert stderr_text == "warn1\n"


class _FakeRunner:
    async def run(
        self,
        *,
        adapter: Any,
        target: BaseFinding,
        params: Dict[str, Any],
        task_id: str,
        cwd: str,
        env: Optional[Dict[str, str]] = None,
        use_shell: bool = False,
        shell_path: Optional[str] = None,
        on_output: Optional[Callable[[str], Any]] = None,
        on_error_output: Optional[Callable[[str], Any]] = None,
        timeout_seconds: Optional[int] = None,
    ) -> AsyncIterator[BaseFinding]:
        if on_output:
            await on_output("\x1b[33mhello\rworld\x1b[0m\n")
        if on_error_output:
            await on_error_output("stderr-detail\n")
        yield NetworkHost.create(ip="192.0.2.11")

    async def stop(self, task_id: str) -> None:
        return None


class _FakeAdapter(ToolAdapter):
    name = "fake_tool"
    description = "Fake adapter"

    def validate_install(self) -> bool:
        return True

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> list[str]:
        return ["fake_tool"]

    async def parse_output(
        self,
        raw_stdout: str,
        target: BaseFinding,
        context: Optional[Dict[str, Any]] = None,
    ) -> AsyncIterator[BaseFinding]:
        if False:
            yield target


@pytest.mark.asyncio
async def test_execution_session_captures_and_verifies_attributable_evidence(tmp_path: Path):
    store = GraphStore(":memory:")
    await store.initialize()
    ws_id = await store.create_workspace("TestWS")
    sess_id = await store.create_session(ws_id, "TestSess")
    session_id = UUID(sess_id)

    registry = ToolRegistry()
    from ether.config import EtherSettings

    settings = EtherSettings()
    settings.storage.capture_evidence = True
    gateway = ActionGateway(registry, store, policy=GatePolicy.SAFE, settings=settings)
    session = ExecutionSession.create(
        store=store,
        gateway=gateway,
        registry=registry,
        command_runner=_FakeRunner(),
        data_dir=str(tmp_path),
    )

    req = ActionRequest(
        caller=CallerIdentity.local_cli("fixture"),
        session_id=session_id,
        tool_name="nmap",
        params={"flags": "-p 80 192.0.2.11"},
        triggered_by=ActionSource.USER,
        is_explicit_shell=True,
    )
    job_id = await session.dispatch(req)
    task = session.get_running_task(job_id)
    if task is not None:
        await task

    manifest = session.get_action_evidence_manifest(job_id)
    assert manifest is not None
    assert manifest.channels == ("stdout", "stderr")
    assert manifest.completeness.complete is True

    ver = session.verify_action_evidence(job_id)
    assert ver is not None
    assert ver.valid is True

    evidence_file = (
        tmp_path / "logs" / "sessions" / str(session_id) / "evidence" / manifest.artifact_file
    )
    out_text, _ = read_channel_text(evidence_file, channel="stdout")
    err_text, _ = read_channel_text(evidence_file, channel="stderr")
    assert out_text == "\x1b[33mhello\rworld\x1b[0m\n"
    assert err_text == "stderr-detail\n"
    assert "=== Execution Start" not in out_text

    await store.close()


def test_split_secret_is_redacted_and_session_files_are_private(tmp_path):
    options = dict(
        session_id="fixture",
        action_id="action",
        tool="fixture",
        target="never-disclose",
        evidence_dir=tmp_path,
    )
    writer = EvidenceCaptureWriter(**options)
    writer.record_stream("stdout", b"Authorization: Bearer abcdef")
    writer.record_stream("stderr", b"unrelated channel\n")
    writer.record_stream("stdout", b"ghijklmnopqrstuvwxyz12345\n")
    manifest = writer.finalize(exit_code=0)
    assert manifest.redaction_state == "redacted"
    assert b"abcdef" not in read_channel_bytes(writer.artifact_path)
    assert "never-disclose" not in writer.manifest_path.read_text()
    for path in (writer.artifact_path, writer.manifest_path):
        assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        EvidenceCaptureWriter(**options)
    assert verify_evidence(writer.manifest_path).valid
