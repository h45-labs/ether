"""Dedicated hermetic tests for #167, #168, #169, and #170 using synthetic fixtures."""

from __future__ import annotations

import itertools
import json
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from ether.common.exceptions import PolicyViolationError
from ether.graph.provenance import (
    ConflictResolutionPolicy,
    ProvenanceRecord,
    ProvenanceStore,
    resolve_observations,
)
from ether.graph.store import GraphStore, SessionSealedError
from ether.schemas.base import BaseFinding
from ether.services.artifacts import (
    ArtifactAuthContext,
    ArtifactIngestLimits,
    ingest_artifact,
    preview_artifact,
    reinterpret_artifact,
)


async def _setup_store_and_session() -> Tuple[GraphStore, ProvenanceStore, str]:
    store = GraphStore(":memory:")
    await store.initialize()
    _, session_id = await store.get_or_create_default_session()
    prov = ProvenanceStore(store)
    await prov.initialize()
    return store, prov, session_id


def _make_service_finding(
    host: str = "192.0.2.10",
    port: int = 443,
    banner: str = "nginx/1.24",
    version: str = "1.24.0",
) -> BaseFinding:
    return BaseFinding(
        schema_type="network.service",
        schema_version="1.0",
        pik={"ip": host, "port": port, "protocol": "tcp"},
        data={"ip": host, "port": port, "protocol": "tcp", "banner": banner, "version": version},
    )


@pytest.mark.fast
@pytest.mark.asyncio
async def test_167_provenance_independent_of_entity_identity_and_idempotent_replay():
    store, prov, session_id = await _setup_store_and_session()
    try:
        finding = _make_service_finding()
        node_id = await store.upsert_finding(session_id, finding, action_id="act_1")
        ts_obs = datetime(2026, 1, 10, 12, 0, 0, tzinfo=UTC)
        ts_interp = datetime(2026, 1, 10, 12, 0, 5, tzinfo=UTC)

        rec_a = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding,
            source_kind="action",
            source_id="act_1",
            evidence_digest="a" * 64,
            evidence_location="data/logs/act_1.log#L1-L4",
            interpreter_name="nmap.parser",
            interpreter_version="1.0.0",
            config={"timeout": 30},
            observation_time=ts_obs,
            interpretation_time=ts_interp,
        )
        rec_a_dup = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding,
            source_kind="action",
            source_id="act_1",
            evidence_digest="a" * 64,
            evidence_location="data/logs/act_1.log#L1-L4",
            interpreter_name="nmap.parser",
            interpreter_version="1.0.0",
            config={"timeout": 30},
            observation_time=ts_obs,
            interpretation_time=ts_interp,
        )
        # Varied source (import, different location & interpreter version) for the exact same entity.
        rec_b = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding,
            source_kind="import",
            source_id="imp_1",
            evidence_digest="b" * 64,
            evidence_location="fixtures/scan.json#record/0",
            interpreter_name="ether.structured_artifact",
            interpreter_version="1.1.0",
            config={"strict": True},
            observation_time=ts_obs,
            interpretation_time=ts_interp,
        )

        # PIK / node_id is completely unchanged by provenance metadata.
        assert node_id == store.generate_node_id("network.service", finding.pik)
        assert rec_a.observation_id == rec_a_dup.observation_id
        assert rec_a.to_canonical_json() == rec_a_dup.to_canonical_json()
        assert rec_a.canonical_digest() == rec_a_dup.canonical_digest()
        assert rec_a.observation_id != rec_b.observation_id

        await prov.record_observations(session_id, [rec_a, rec_a_dup, rec_b])
        stored = await prov.list_observations(session_id, node_id=node_id)
        assert len(stored) == 2
        assert {o.source_kind for o in stored} == {"action", "import"}
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_168_conflict_resolution_permutation_invariant_and_sealed_immutable():
    store, prov, session_id = await _setup_store_and_session()
    try:
        finding_a = _make_service_finding(banner="nginx/1.22", version="1.22.1")
        finding_b = _make_service_finding(banner="nginx/1.24", version="1.24.0")
        finding_c = _make_service_finding(banner="caddy/2.7", version="2.7.5")
        node_id = store.generate_node_id(finding_a.schema_type, finding_a.pik)
        await store.upsert_finding(session_id, finding_a, action_id="act_1")

        # Identical logical timestamps for all three competing observations.
        same_ts = datetime(2026, 2, 1, 8, 30, 0, tzinfo=UTC)
        obs_1 = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding_a,
            source_kind="action",
            source_id="act_1",
            evidence_digest="1" * 64,
            evidence_location="loc/1",
            interpreter_name="interp",
            interpreter_version="1.0",
            observation_time=same_ts,
            interpretation_time=same_ts,
            claim_status="observed",
        )
        obs_2 = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding_b,
            source_kind="import",
            source_id="imp_2",
            evidence_digest="2" * 64,
            evidence_location="loc/2",
            interpreter_name="interp",
            interpreter_version="1.0",
            observation_time=same_ts,
            interpretation_time=same_ts,
            claim_status="observed",
        )
        obs_3 = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding_c,
            source_kind="action",
            source_id="act_3",
            evidence_digest="3" * 64,
            evidence_location="loc/3",
            interpreter_name="interp",
            interpreter_version="1.0",
            observation_time=same_ts,
            interpretation_time=same_ts,
            claim_status="inferred",
        )

        # Every permutation of identical-timestamp conflicting observations yields the exact same view.
        baseline = resolve_observations([obs_1, obs_2, obs_3])
        assert baseline is not None
        assert baseline.node_id == node_id
        assert baseline.has_conflicts is True
        assert "banner" in baseline.disputed_fields
        assert "version" in baseline.disputed_fields
        assert len(baseline.conflicts["banner"].alternatives) == 3

        for perm in itertools.permutations([obs_1, obs_2, obs_3]):
            view = resolve_observations(list(perm))
            assert view is not None
            assert view.model_dump() == baseline.model_dump()

        # Verified claim wins over observed even with identical timestamps.
        obs_verified = ProvenanceRecord.from_finding(
            session_id=session_id,
            node_id=node_id,
            finding=finding_c,
            source_kind="action",
            source_id="act_verify",
            evidence_digest="4" * 64,
            evidence_location="loc/4",
            interpreter_name="verifier",
            interpreter_version="1.0",
            observation_time=same_ts,
            interpretation_time=same_ts,
            claim_status="verified",
            verification_criteria="tls_http_header_match",
        )
        await prov.record_observations(session_id, [obs_1, obs_2, obs_3, obs_verified])

        # Seal session: read resolution still works, writes are blocked.
        await store.close_session(session_id)
        sealed_view = await prov.resolve_node(
            session_id, node_id, policy=ConflictResolutionPolicy()
        )
        assert sealed_view is not None
        assert sealed_view.canonical_data["banner"] == "caddy/2.7"
        assert sealed_view.conflicts["banner"].resolution_reason == "claim_status"
        assert len(sealed_view.conflicts["banner"].alternatives) == 3

        with pytest.raises(SessionSealedError):
            await prov.record_observations(session_id, [obs_1])
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_169_offline_artifact_ingestion_bounds_auth_and_partial_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Ensure zero process or network calls occur anywhere during ingestion.
    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Offline artifact ingestion must never spawn processes or network I/O")

    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)

    store, prov, session_id = await _setup_store_and_session()
    try:
        oversized_val = "x" * 2048
        artifact_payload = {
            "artifact_type": "ether.artifact.v1",
            "format_version": "1.0",
            "source": {
                "interpreter_name": "synthetic.fixture",
                "interpreter_version": "1.0.0",
                "config": {"mode": "strict"},
            },
            "records": [
                {
                    "schema_type": "network.host",
                    "pik": {"ip": "198.51.100.1"},
                    "data": {"ip": "198.51.100.1", "hostname": "alpha.example.invalid"},
                },
                {
                    "schema_type": "network.host",
                    "pik": {"ip": "198.51.100.2"},
                    "data": {"ip": "198.51.100.2", "blob": oversized_val},
                },
                {"schema_type": "", "pik": {}},  # malformed
                {
                    "schema_type": "network.host",
                    "pik": {"ip": "198.51.100.3"},
                    "data": {"ip": "198.51.100.3"},
                    "follow_on_actions": ["nmap -sV 198.51.100.3"],
                },
            ],
        }
        artifact_file = tmp_path / "fixture.json"
        artifact_file.write_text(json.dumps(artifact_payload), encoding="utf-8")

        limits = ArtifactIngestLimits(max_bytes=16384, max_record_bytes=512)

        # Independent read/write authorization checks.
        with pytest.raises(PermissionError):
            preview_artifact(
                artifact_file,
                auth=ArtifactAuthContext(can_read_artifact=False, can_write_graph=False),
                limits=limits,
            )

        # Read-only preview succeeds when write is unauthorized.
        preview = preview_artifact(
            artifact_file,
            auth=ArtifactAuthContext(
                can_read_artifact=True,
                can_write_graph=False,
                allowed_roots=[str(tmp_path)],
            ),
            limits=limits,
        )
        assert preview.status == "partial"
        assert len(preview.valid_findings) == 1
        assert preview.rejected_records == 3

        # Ingest fails if write is not authorized.
        with pytest.raises(PermissionError):
            await ingest_artifact(
                store,
                prov,
                session_id,
                artifact_file,
                auth=ArtifactAuthContext(can_read_artifact=True, can_write_graph=False),
                limits=limits,
            )

        # Authorized ingest persists valid record with partial status & distinct import_id.
        result = await ingest_artifact(
            store,
            prov,
            session_id,
            artifact_file,
            auth=ArtifactAuthContext(
                can_read_artifact=True,
                can_write_graph=True,
                actor="analyst-offline",
                allowed_roots=[str(tmp_path)],
            ),
            limits=limits,
        )
        assert result.import_id.startswith("imp_")
        assert result.status == "partial"
        assert result.valid_records == 1
        assert result.rejected_records == 3
        assert len(result.node_ids) == 1
        assert len(result.observation_ids) == 1

        # Top-level implicit follow-on action is rejected outright.
        bad_manifest = json.dumps(
            {"format_version": "1.0", "auto_execute": True, "records": []}
        ).encode("utf-8")
        with pytest.raises(PolicyViolationError):
            preview_artifact(bad_manifest, auth=ArtifactAuthContext(can_read_artifact=True))

        # Oversized artifact rejected before parsing.
        with pytest.raises(ValueError, match="exceeds max_bytes"):
            preview_artifact(
                b"{" + b" " * 5000 + b"}",
                auth=ArtifactAuthContext(can_read_artifact=True),
                limits=ArtifactIngestLimits(max_bytes=1024),
            )

        # Sealed session rejects ingest with zero writes.
        await store.close_session(session_id)
        with pytest.raises(SessionSealedError):
            await ingest_artifact(
                store,
                prov,
                session_id,
                artifact_file,
                auth=ArtifactAuthContext(
                    can_read_artifact=True, can_write_graph=True, allowed_roots=[str(tmp_path)]
                ),
                limits=limits,
            )
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_170_reinterpretation_revisions_outside_sealed_sessions(tmp_path: Path):
    store, prov, session_id = await _setup_store_and_session()
    try:
        artifact_payload = {
            "artifact_type": "ether.artifact.v1",
            "format_version": "1.0",
            "source": {
                "interpreter_name": "fixture.parser",
                "interpreter_version": "1.0.0",
            },
            "records": [
                {
                    "schema_type": "network.service",
                    "pik": {"ip": "203.0.113.5", "port": 8080, "protocol": "tcp"},
                    "data": {
                        "ip": "203.0.113.5",
                        "port": 8080,
                        "protocol": "tcp",
                        "product": "httpd-legacy",
                    },
                }
            ],
        }
        artifact_file = tmp_path / "retained.json"
        artifact_file.write_text(json.dumps(artifact_payload), encoding="utf-8")

        auth = ArtifactAuthContext(
            can_read_artifact=True, can_write_graph=True, allowed_roots=[str(tmp_path)]
        )
        with pytest.raises(PermissionError):
            await ingest_artifact(store, prov, session_id, artifact_file)
        ingest_res = await ingest_artifact(store, prov, session_id, artifact_file, auth=auth)
        original_manifest = await prov.get_import_manifest(ingest_res.import_id)
        assert original_manifest is not None

        # Seal the original session before reinterpretation.
        await store.close_session(session_id)

        class _V1Interpreter:
            name = "fixture.parser"
            version = "1.0.0"
            schema_version = "1.0"

            def interpret(
                self, payload: Dict[str, Any], config: Dict[str, Any]
            ) -> Tuple[List[BaseFinding], List[str]]:
                rec = payload["records"][0]
                return [BaseFinding(**rec)], []

        class _CorrectedV2Interpreter:
            name = "fixture.parser"
            version = "2.0.0"
            schema_version = "1.1"

            def interpret(
                self, payload: Dict[str, Any], config: Dict[str, Any]
            ) -> Tuple[List[BaseFinding], List[str]]:
                rec = dict(payload["records"][0])
                data = dict(rec["data"])
                data["product"] = config.get("corrected_product", "apache-httpd")
                rec["data"] = data
                rec["schema_version"] = self.schema_version
                return [BaseFinding(**rec)], []

        # Deterministic same-version reinterpretation.
        rev1_a = await reinterpret_artifact(
            store,
            prov,
            ingest_res.import_id,
            artifact_file,
            auth=auth,
            interpreter=_V1Interpreter(),
        )
        rev1_b = await reinterpret_artifact(
            store,
            prov,
            ingest_res.import_id,
            artifact_file,
            auth=auth,
            interpreter=_V1Interpreter(),
        )
        assert rev1_a.revision.status == "complete"
        assert rev1_a.revision.source_hash_verified is True
        assert rev1_a.revision.output_digest == rev1_b.revision.output_digest
        assert rev1_a.revision.revision_id == rev1_b.revision.revision_id

        # Corrected v2 interpretation produces distinct revision stored outside sealed session.
        rev2 = await reinterpret_artifact(
            store,
            prov,
            ingest_res.import_id,
            artifact_file,
            auth=auth,
            interpreter=_CorrectedV2Interpreter(),
            config={"corrected_product": "apache-httpd-2.4"},
        )
        assert rev2.revision.status == "complete"
        assert rev2.revision.revision_id != rev1_a.revision.revision_id
        assert rev2.revision.output_digest != rev1_a.revision.output_digest
        assert rev2.observations[0].observed_data["product"] == "apache-httpd-2.4"

        # Original import manifest, source hash, and sealed session observations remain unchanged.
        after_manifest = await prov.get_import_manifest(ingest_res.import_id)
        assert after_manifest is not None
        assert after_manifest.evidence_digest == original_manifest.evidence_digest
        sealed_obs = await prov.list_observations(session_id)
        assert len(sealed_obs) == 1
        assert sealed_obs[0].observed_data["product"] == "httpd-legacy"

        # Targeting the sealed session explicitly must still raise SessionSealedError.
        with pytest.raises(SessionSealedError):
            await reinterpret_artifact(
                store,
                prov,
                ingest_res.import_id,
                artifact_file,
                auth=auth,
                interpreter=_CorrectedV2Interpreter(),
                target_session_id=session_id,
            )

        # Missing input cannot be reported complete.
        missing_res = await reinterpret_artifact(
            store,
            prov,
            ingest_res.import_id,
            tmp_path / "does_not_exist.json",
            auth=auth,
            interpreter=_CorrectedV2Interpreter(),
        )
        assert missing_res.revision.status == "incomplete_missing_input"
        assert missing_res.revision.source_hash_verified is False

        # Altered input cannot be reported complete.
        altered_file = tmp_path / "altered.json"
        altered_file.write_text(json.dumps({"records": []}), encoding="utf-8")
        altered_res = await reinterpret_artifact(
            store,
            prov,
            ingest_res.import_id,
            altered_file,
            auth=auth,
            interpreter=_CorrectedV2Interpreter(),
        )
        assert altered_res.revision.status == "incomplete_altered_input"
        assert altered_res.revision.source_hash_verified is False
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_offline_import_is_atomic_idempotent_and_passive(monkeypatch):
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, sid = await store.get_or_create_default_session()
        provenance = ProvenanceStore(store)
        await provenance.initialize()
        auth = ArtifactAuthContext(can_read_artifact=True, can_write_graph=True)
        record = {"schema_type": "fixture.item", "pik": {"name": "alpha"}, "data": {"size": 1}}
        raw = json.dumps({"records": [record]}).encode()
        calls = []

        async def on_batch(*args):
            calls.append(args)

        store.on_findings_batch(on_batch)
        with pytest.raises(PermissionError):
            await ingest_artifact(
                store,
                provenance,
                sid,
                raw,
                auth=auth.model_copy(update={"allowed_sessions": frozenset({"another"})}),
            )
        untrusted = json.dumps({"records": [{**record, "claim_status": "verified"}]}).encode()
        assert preview_artifact(untrusted, auth=auth).status == "failed"

        async def fail(*args, **kwargs):
            raise ValueError("synthetic failure")

        with monkeypatch.context() as patch:
            patch.setattr(store.fts_index, "sync_node_texts", fail)
            with pytest.raises(ValueError, match="synthetic failure"):
                await ingest_artifact(store, provenance, sid, raw, auth=auth)
        assert await store.query_nodes(session_id=sid) == []
        assert await provenance.list_observations(sid) == []
        async with store.get_read_conn() as db:
            async with db.execute("SELECT COUNT(*) FROM artifact_imports") as cur:
                assert (await cur.fetchone())[0] == 0

        first = await ingest_artifact(store, provenance, sid, raw, auth=auth)
        second = await ingest_artifact(store, provenance, sid, raw, auth=auth)
        assert first.observation_ids == second.observation_ids
        assert len(first.observation_ids) == 1
        assert (await store.query_nodes(session_id=sid))[0]["observation_count"] == 1
        assert calls == []
        with pytest.raises(PermissionError):
            await reinterpret_artifact(
                store,
                provenance,
                first.import_id,
                raw,
                auth=ArtifactAuthContext(can_read_artifact=True),
            )
        other = await store.create_session((await store.get_session(sid))["workspace_id"], "other")
        derived = await reinterpret_artifact(
            store, provenance, first.import_id, raw, auth=auth, target_session_id=other
        )
        assert derived.observations[0].session_id == other
        assert len(await provenance.list_observations(other)) == 1
        assert calls == []
    finally:
        await store.close()
