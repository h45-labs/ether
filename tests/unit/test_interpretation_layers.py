"""Unit tests for #166: Decoupled L0-L3 offline interpretation pipeline."""

import json
from pathlib import Path

import pytest

from ether.common.evidence import EvidenceCaptureWriter
from ether.core.interpretation import (
    InterpretationPolicyContext,
    L0ExecutionRecord,
    L1ArtifactReader,
    L2DeclarativeMapper,
    L2MappedRecord,
    L2MappingSpec,
    L3DomainInterpreter,
    interpret_evidence_manifest,
    interpret_raw_evidence,
)
from ether.schemas.network import NetworkHost

pytestmark = pytest.mark.fast


def _host_domain_validator(rec: L2MappedRecord) -> NetworkHost:
    ip = rec.pik["ip"]
    port_count = rec.data.get("open_ports", 0)
    if isinstance(port_count, int) and port_count < 0:
        raise ValueError("open_ports cannot be negative")
    return NetworkHost.create(ip=ip, hostname=rec.data.get("hostname"))


def test_offline_synthetic_interpreter_proof_997_plus_3(tmp_path: Path):
    """Proof: 997 valid + 3 malformed records (L1, L2, L3) retain 997 with partial status & source refs."""
    lines = []
    for i in range(997):
        octet3 = (i // 250) % 255
        octet4 = (i % 250) + 1
        lines.append(
            json.dumps(
                {
                    "addr": f"192.0.{octet3}.{octet4}",
                    "host": f"host-{i}.example.test",
                    "ports": i % 10,
                }
            )
        )

    # Inject 3 malformed records across L1, L2, and L3:
    # 1) L1 malformed JSON at index 100
    lines.insert(100, "{not-valid-json")
    # 2) L2 missing required/PIK field 'addr' at index 500
    lines.insert(500, json.dumps({"host": "missing-ip.example.test", "ports": 2}))
    # 3) L3 invalid domain value (negative open_ports) at index 900
    lines.insert(
        900,
        json.dumps({"addr": "192.0.2.254", "host": "bad-domain.example.test", "ports": -5}),
    )

    payload = "\n".join(lines) + "\n"
    writer = EvidenceCaptureWriter(
        session_id="sess-997",
        action_id="act-997",
        tool="synthetic_offline",
        target="192.0.2.0/24",
        evidence_dir=tmp_path,
    )
    writer.record_text("stdout", payload)
    manifest = writer.finalize(exit_code=0)

    spec = L2MappingSpec(
        schema_type="network.host",
        field_map={"addr": "ip", "host": "hostname", "ports": "open_ports"},
        pik_fields=("ip",),
        required_fields=("ip",),
        transforms={"ip": "strip", "hostname": "lower", "open_ports": "int"},
    )

    outcome = interpret_evidence_manifest(
        writer.manifest_path,
        mapping_spec=spec,
        channel="stdout",
        domain_validator=_host_domain_validator,
    )

    assert outcome.l0_record is not None
    assert outcome.l0_record.action_id == "act-997"
    assert outcome.l0_record.exit_code == 0
    assert outcome.l0_record.complete is True
    assert outcome.policy_context.grants_execution_authority is False

    assert outcome.status == "partial"
    assert outcome.records_total == 1000
    assert outcome.records_retained == 997
    assert outcome.records_failed == 3
    assert len(outcome.observations) == 997
    assert len(outcome.diagnostics) == 3

    # Verify layer attribution of the 3 failures
    assert [d.layer for d in outcome.diagnostics] == ["L1", "L2", "L3"]
    assert all(d.source_ref is not None for d in outcome.diagnostics)
    assert all(d.source_ref.action_id == "act-997" for d in outcome.diagnostics if d.source_ref)

    # Verify source references are preserved on all 997 retained observations without polluting PIK
    expected_digest = manifest.channel_sha256["stdout"]
    for obs in outcome.observations:
        assert obs.layer == "L3"
        assert obs.source_ref.action_id == "act-997"
        assert obs.source_ref.evidence_digest == expected_digest
        assert obs.source_ref.channel == "stdout"
        assert obs.source_ref.line_number >= 1
        assert len(obs.source_ref.raw_digest) == 64
        assert set(obs.finding.pik.keys()) == {"ip"}


def test_layers_l0_l1_l2_l3_independent_and_no_execution_authority():
    l0 = L0ExecutionRecord(
        action_id="act-ind",
        session_id="sess-ind",
        tool_name="synthetic",
        target_ref="192.0.2.1",
        exit_code=1,  # Non-zero process exit does not prevent offline interpretation of valid output
        evidence_digest="a" * 64,
        channel="stdout",
        encoding="utf-8",
        complete=True,
        truncated=False,
        redaction_state="clean",
    )
    ctx = InterpretationPolicyContext(
        trust_level="untrusted",
        permission_scope="read_only",
        assurance_level="schema_validated",
    )
    assert ctx.grants_execution_authority is False

    spec = L2MappingSpec(
        schema_type="network.host",
        field_map={"ip": "ip", "name": "hostname"},
        pik_fields=("ip",),
        required_fields=("ip",),
        transforms={"ip": "strip", "hostname": "lower"},
    )
    raw = "ip=192.0.2.50 name=WEB01.TEST\nbad_line_without_equals\n"
    outcome = interpret_raw_evidence(
        raw,
        action_id="act-ind",
        evidence_digest="a" * 64,
        mapping_spec=spec,
        record_format="kv",
        l0_record=l0,
        policy_context=ctx,
    )

    assert outcome.l0_record == l0
    assert outcome.status == "partial"
    assert outcome.records_retained == 1
    assert outcome.records_failed == 1
    assert outcome.observations[0].finding.pik == {"ip": "192.0.2.50"}
    assert outcome.observations[0].finding.data["hostname"] == "web01.test"


def test_l1_bounded_resources_enforced():
    reader = L1ArtifactReader(
        record_format="jsonl",
        max_records=3,
        max_record_bytes=128,
        max_total_bytes=1024,
    )
    raw = "\n".join(
        [
            json.dumps({"ip": "192.0.2.1"}),
            json.dumps({"ip": "192.0.2.2", "pad": "x" * 200}),  # exceeds max_record_bytes
            json.dumps({"ip": "192.0.2.3"}),
            json.dumps({"ip": "192.0.2.4"}),  # exceeds max_records (3 processed)
        ]
    )
    res = reader.extract(raw, action_id="act-bound", evidence_digest="b" * 64)
    assert res.resource_truncated is True
    assert len(res.records) == 2
    codes = [d.code for d in res.diagnostics]
    assert "L1_RECORD_TOO_LARGE" in codes
    assert "L1_MAX_RECORDS_EXCEEDED" in codes


def test_absent_or_tampered_evidence_fails_at_l0(tmp_path: Path):
    spec = L2MappingSpec(
        schema_type="network.host",
        field_map={"ip": "ip"},
        pik_fields=("ip",),
        required_fields=("ip",),
    )
    missing_manifest = tmp_path / "missing.evidence.manifest.json"
    outcome = interpret_evidence_manifest(missing_manifest, mapping_spec=spec)
    assert outcome.status == "failed"
    assert outcome.l0_record is None
    assert outcome.records_retained == 0
    assert outcome.diagnostics[0].layer == "L0"
    assert outcome.diagnostics[0].code == "L0_EVIDENCE_ABSENT"


def test_l2_mapper_and_l3_interpreter_can_run_independently():
    reader = L1ArtifactReader(record_format="jsonl")
    l1 = reader.extract(
        '{"host":"192.0.2.77","ports":"bad_int"}\n{"host":"192.0.2.78","ports":"80"}\n',
        action_id="act-step",
        evidence_digest="c" * 64,
    )
    assert len(l1.records) == 2

    mapper = L2DeclarativeMapper(
        L2MappingSpec(
            schema_type="network.host",
            field_map={"host": "ip", "ports": "port_count"},
            pik_fields=("ip",),
            transforms={"port_count": "int"},
        )
    )
    l2 = mapper.map_records(l1.records)
    assert len(l2.records) == 1
    assert len(l2.diagnostics) == 1
    assert l2.diagnostics[0].layer == "L2"
    assert l2.diagnostics[0].code == "L2_TRANSFORM_ERROR"

    obs, diags = L3DomainInterpreter().interpret_mapped(l2.records)
    assert len(obs) == 1
    assert len(diags) == 0
    assert obs[0].finding.pik == {"ip": "192.0.2.78"}


def test_incomplete_capture_retains_valid_prefix_without_claiming_completion(tmp_path):
    record = b'{"addr":"192.0.2.1"}\n'
    writer = EvidenceCaptureWriter(
        session_id="fixture",
        action_id="partial",
        tool="fixture",
        target="fixture",
        evidence_dir=tmp_path,
        max_capture_bytes=len(record),
    )
    writer.record_bytes("stdout", record * 2)
    writer.finalize()
    spec = L2MappingSpec(schema_type="network.host", field_map={"addr": "ip"}, pik_fields=("ip",))
    report = interpret_evidence_manifest(writer.manifest_path, mapping_spec=spec)
    assert report.status == "partial"
    assert report.records_retained == 1
    assert report.resource_truncated
    assert (
        interpret_evidence_manifest(
            writer.manifest_path, mapping_spec=spec, channel="stderr"
        ).status
        == "failed"
    )
