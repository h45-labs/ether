"""Hermetic unit tests for evidence summary export and retention (#165, #173)."""

from __future__ import annotations

import json
import stat
from datetime import datetime, timedelta
from pathlib import Path
from typing import Tuple

import pytest

from ether.common.evidence import (
    EvidenceCaptureWriter,
    EvidenceManifest,
    RetentionClass,
    discover_session_manifests,
    evaluate_manifest_retention,
    read_channel_text,
    verify_evidence,
)
from ether.graph.provenance import ProvenanceStore
from ether.graph.store import GraphStore
from ether.schemas.base import BaseFinding
from ether.services.artifacts import (
    ArtifactAuthContext,
    ingest_artifact,
    reinterpret_artifact,
)
from ether.services.evidence_lifecycle import (
    EvidenceLifecycleAuthContext,
    expire_session_evidence,
    export_session_evidence_summary,
    preview_session_retention,
)


async def _setup_temp_store(tmp_path: Path) -> Tuple[GraphStore, ProvenanceStore, Path]:
    data_dir = tmp_path / "ether_data"
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    db_path = data_dir / "ether.db"
    store = GraphStore(str(db_path))
    await store.initialize()
    prov = ProvenanceStore(store)
    await prov.initialize()
    return store, prov, data_dir


def _capture_action(
    *,
    data_dir: Path,
    session_id: str,
    action_id: str,
    tool: str = "nmap",
    target: str = "192.0.2.10",
    stdout_chunks: Tuple[bytes, ...] = (b"PORT 443/tcp open https\n",),
    stderr_chunks: Tuple[bytes, ...] = (),
    retention_class: RetentionClass = "session",
    redact_secrets: bool = True,
    max_capture_bytes: int = 1024 * 1024,
) -> Tuple[EvidenceManifest, Path, Path]:
    writer = EvidenceCaptureWriter(
        session_id=session_id,
        action_id=action_id,
        tool=tool,
        target=target,
        data_dir=str(data_dir),
        retention_class=retention_class,
        redact_secrets=redact_secrets,
        max_capture_bytes=max_capture_bytes,
    )
    for chunk in stdout_chunks:
        writer.record_bytes("stdout", chunk)
    for chunk in stderr_chunks:
        writer.record_bytes("stderr", chunk)
    manifest = writer.finalize(exit_code=0)
    return manifest, writer.manifest_path, writer.artifact_path


def _write_artifact_file(path: Path, banner: str = "nginx/1.24", port: int = 443) -> Path:
    payload = {
        "artifact_type": "ether.artifact.v1",
        "format_version": "1.0",
        "records": [
            {
                "schema_type": "network.service",
                "schema_version": "1.0",
                "pik": {"ip": "192.0.2.10", "port": port, "protocol": "tcp"},
                "data": {
                    "ip": "192.0.2.10",
                    "port": port,
                    "protocol": "tcp",
                    "banner": banner,
                    "version": "1.24.0",
                },
                "claim_status": "observed",
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@pytest.mark.fast
@pytest.mark.asyncio
async def test_export_summary_with_scoped_provenance_revisions_and_file_output(
    tmp_path: Path,
) -> None:
    store, prov, data_dir = await _setup_temp_store(tmp_path)
    try:
        ws_id = await store.create_workspace("fixture-ws")
        sess_a = "sess-a"
        await store.create_session(ws_id, "Session A", session_id=sess_a)

        # Capture split-Unicode + mixed stream evidence (#165)
        _capture_action(
            data_dir=data_dir,
            session_id=sess_a,
            action_id="act-unicode",
            stdout_chunks=(b"hello \xe2\x82", b"\xac world\n"),
            stderr_chunks=(b"warn: minor\n",),
        )

        # Ingest offline artifact & create a reinterpretation revision in a separate open session
        artifact_path = _write_artifact_file(tmp_path / "scan_a.json", port=8443)
        ingest_auth = ArtifactAuthContext(
            can_read_artifact=True,
            can_write_graph=True,
            actor="fixture-importer",
            allowed_roots=[str(tmp_path)],
            allowed_sessions=frozenset({sess_a}),
        )
        ingest_res = await ingest_artifact(
            store,
            prov,
            sess_a,
            artifact_path,
            auth=ingest_auth,
        )

        sess_rev_target = "sess-a-reinterp"
        await store.create_session(ws_id, "Reinterp Target", session_id=sess_rev_target)
        rev_res = await reinterpret_artifact(
            store,
            prov,
            ingest_res.import_id,
            artifact_path,
            auth=ArtifactAuthContext(
                can_read_artifact=True,
                can_write_graph=True,
                actor="operator",
                allowed_roots=[str(tmp_path)],
                allowed_sessions=frozenset({sess_a, sess_rev_target}),
            ),
            target_session_id=sess_rev_target,
        )

        await store.close_session(sess_a)

        out_file = tmp_path / "exports" / "sess_a_summary.json"
        auth = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            actor="operator-1",
            allowed_sessions=frozenset({sess_a, sess_rev_target}),
            allowed_roots=[str(tmp_path)],
        )
        export = await export_session_evidence_summary(
            store,
            sess_a,
            auth=auth,
            data_dir=str(data_dir),
            output_path=out_file,
            include_redacted_excerpts=True,
            extra_revision_ids=[rev_res.revision.revision_id],
        )

        assert export.session_id == sess_a
        assert export.session_closed is True
        assert export.integrity_status == "verified"
        assert len(export.evidence_items) == 1
        assert export.evidence_items[0].channel_excerpts["stdout"] == "hello \u20ac world\n"
        assert export.evidence_items[0].channel_excerpts["stderr"] == "warn: minor\n"
        assert export.provenance.observation_count >= 1
        assert len(export.provenance.import_manifests) == 1
        limited = await export_session_evidence_summary(
            store,
            sess_a,
            auth=auth.model_copy(update={"allowed_sessions": frozenset({sess_a})}),
            data_dir=str(data_dir),
            extra_revision_ids=[rev_res.revision.revision_id],
        )
        assert limited.provenance.revisions == []
        assert len(export.provenance.revisions) == 1
        assert export.provenance.revisions[0]["revision_id"] == rev_res.revision.revision_id
        assert export.graph_summary["node_count"] >= 1
        assert export.export_sha256

        # Output file exists, is private (0o600), and refuses overwrite
        assert out_file.is_file()
        assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
        written = json.loads(out_file.read_text(encoding="utf-8"))
        assert written["export_sha256"] == export.export_sha256

        with pytest.raises(FileExistsError):
            await export_session_evidence_summary(
                store,
                sess_a,
                auth=auth,
                data_dir=str(data_dir),
                output_path=out_file,
            )
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_secret_privacy_redacts_unredacted_capture_nodes_and_events(
    tmp_path: Path,
) -> None:
    store, prov, data_dir = await _setup_temp_store(tmp_path)
    try:
        ws_id = await store.create_workspace("fixture-sec")
        sess = "sess-secret"
        await store.create_session(ws_id, "Secret Session", session_id=sess)

        secret_token = "sk-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        gh_token = "ghp_0123456789abcdef0123456789abcdef"
        _capture_action(
            data_dir=data_dir,
            session_id=sess,
            action_id="act-unredacted",
            target=f"https://user:{secret_token}@example.com",
            stdout_chunks=(f"Authorization: Bearer {secret_token}\ntoken={gh_token}\n".encode(),),
            redact_secrets=False,
        )

        finding = BaseFinding(
            schema_type="credential.found",
            schema_version="1.0",
            pik={"host": "192.0.2.10", "username": "admin"},
            data={
                "host": "192.0.2.10",
                "username": "admin",
                "password": "super-secret-password-999",
                "api_key": secret_token,
                "notes": f"found Bearer {secret_token}",
            },
        )
        await store.upsert_finding(sess, finding, action_id="act-unredacted")
        await store.log_audit_event(
            sess,
            "manual.note",
            f"Operator pasted api_key={secret_token}",
            "OK",
        )

        auth = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            actor="operator",
            allowed_sessions=frozenset({sess}),
            allowed_roots=[str(tmp_path)],
        )
        export = await export_session_evidence_summary(
            store,
            sess,
            auth=auth,
            data_dir=str(data_dir),
            include_redacted_excerpts=True,
        )

        serialized = json.dumps(export.model_dump())
        assert secret_token not in serialized
        assert gh_token not in serialized
        assert "super-secret-password-999" not in serialized
        assert export.evidence_items[0].redaction_state == "redacted"
        assert "[REDACTED]" in serialized or "***REDACTED***" in serialized
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_cross_session_isolation_and_auth_fail_closed(tmp_path: Path) -> None:
    store, prov, data_dir = await _setup_temp_store(tmp_path)
    try:
        ws_id = await store.create_workspace("fixture-iso")
        sess_a = "sess-alpha"
        sess_b = "sess-beta"
        await store.create_session(ws_id, "Alpha", session_id=sess_a)
        await store.create_session(ws_id, "Beta", session_id=sess_b)

        _capture_action(data_dir=data_dir, session_id=sess_a, action_id="act-a")
        _b_manifest, b_mpath, _b_apath = _capture_action(
            data_dir=data_dir,
            session_id=sess_b,
            action_id="act-b",
            target="secret-beta-target.internal",
            stdout_chunks=(b"beta-only-payload\n",),
        )

        await store.upsert_finding(
            sess_b,
            BaseFinding(
                schema_type="network.service",
                schema_version="1.0",
                pik={"ip": "198.51.100.2", "port": 22, "protocol": "tcp"},
                data={"ip": "198.51.100.2", "port": 22, "protocol": "tcp", "banner": "beta-ssh"},
            ),
            action_id="act-b",
        )

        # Plant a copy of session B's manifest inside session A's evidence dir
        a_ev_dir = data_dir / "logs" / "sessions" / sess_a / "evidence"
        planted = a_ev_dir / "planted_b.evidence.manifest.json"
        planted.write_text(b_mpath.read_text(encoding="utf-8"), encoding="utf-8")

        # Unauthorized context fails closed
        with pytest.raises(PermissionError):
            await export_session_evidence_summary(
                store,
                sess_a,
                auth=EvidenceLifecycleAuthContext(can_export_summary=False),
                data_dir=str(data_dir),
            )

        # Session-scoped context rejects sess_b
        auth_a = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            can_preview_retention=True,
            allowed_sessions=frozenset({sess_a}),
            allowed_roots=[str(tmp_path)],
        )
        with pytest.raises(PermissionError):
            await export_session_evidence_summary(
                store, sess_b, auth=auth_a, data_dir=str(data_dir)
            )

        export_a = await export_session_evidence_summary(
            store,
            sess_a,
            auth=auth_a,
            data_dir=str(data_dir),
            include_redacted_excerpts=True,
        )
        serialized = json.dumps(export_a.model_dump())
        assert "beta-only-payload" not in serialized
        assert "beta-ssh" not in serialized
        assert "secret-beta-target.internal" not in serialized
        assert export_a.integrity_status == "partial"

        assert "act-b" not in serialized and sess_b not in serialized
        assert any(i["status"] == "cross_session_rejected" for i in export_a.unavailable_inputs)
        with pytest.raises(PermissionError):
            await export_session_evidence_summary(
                store,
                sess_a,
                auth=EvidenceLifecycleAuthContext(can_export_summary=True),
                data_dir=str(tmp_path / "missing"),
            )
        assert not (tmp_path / "missing").exists()
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_tampering_missing_and_partial_evidence_fail_closed(tmp_path: Path) -> None:
    store, prov, data_dir = await _setup_temp_store(tmp_path)
    try:
        ws_id = await store.create_workspace("fixture-tamper")
        sess = "sess-tamper"
        await store.create_session(ws_id, "Tamper Session", session_id=sess)

        # 1. Tampered artifact
        _m1, _mp1, ap1 = _capture_action(data_dir=data_dir, session_id=sess, action_id="act-tamper")
        ap1.write_text('{"tampered": true}\n', encoding="utf-8")

        # 2. Missing artifact
        _m2, mp2, ap2 = _capture_action(data_dir=data_dir, session_id=sess, action_id="act-missing")
        ap2.unlink()
        assert verify_evidence(mp2).valid is False
        assert verify_evidence(mp2).absent is True

        # 3. Partial / truncated artifact
        _m3, _mp3, _ap3 = _capture_action(
            data_dir=data_dir,
            session_id=sess,
            action_id="act-partial",
            stdout_chunks=(b"A" * 200,),
            max_capture_bytes=64,
        )

        auth = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            allowed_sessions=frozenset({sess}),
            allowed_roots=[str(tmp_path)],
        )
        export = await export_session_evidence_summary(
            store,
            sess,
            auth=auth,
            data_dir=str(data_dir),
            include_redacted_excerpts=True,
        )

        by_action = {item.action_id: item for item in export.evidence_items}
        assert by_action["act-tamper"].status == "tampered"
        assert by_action["act-tamper"].channel_excerpts == {}
        assert by_action["act-missing"].status == "missing"
        assert by_action["act-missing"].verification["absent"] is True
        assert by_action["act-partial"].status == "partial"
        assert by_action["act-partial"].completeness["truncated"] is True
        assert export.integrity_status == "failed"
        assert len(export.unavailable_inputs) == 3
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_symlinks_rejected_everywhere(tmp_path: Path) -> None:
    store, prov, data_dir = await _setup_temp_store(tmp_path)
    try:
        ws_id = await store.create_workspace("fixture-sym")
        sess = "sess-sym"
        await store.create_session(ws_id, "Symlink Session", session_id=sess)

        _m, mpath, apath = _capture_action(data_dir=data_dir, session_id=sess, action_id="act-real")
        ev_dir = mpath.parent

        # Symlinked manifest inside evidence dir
        sym_manifest = ev_dir / "evil.evidence.manifest.json"
        sym_manifest.symlink_to(mpath)

        manifests, disc_errors = discover_session_manifests(sess, data_dir=str(data_dir))
        assert sym_manifest not in manifests
        assert any("symlink" in err.lower() for err in disc_errors)
        assert verify_evidence(sym_manifest).valid is False

        # Symlinked artifact fails read_channel_text
        sym_art = tmp_path / "sym_artifact.jsonl"
        sym_art.symlink_to(apath)
        with pytest.raises(ValueError, match="symlink"):
            read_channel_text(sym_art)

        # Symlinked output_path fails export
        sym_out = tmp_path / "sym_out.json"
        sym_out.symlink_to(tmp_path / "nonexistent_target.json")
        auth = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            allowed_sessions=frozenset({sess}),
            allowed_roots=[str(tmp_path)],
        )
        with pytest.raises((FileExistsError, ValueError)):
            await export_session_evidence_summary(
                store,
                sess,
                auth=auth,
                data_dir=str(data_dir),
                output_path=sym_out,
            )

        # Symlinked evidence_dir fails preview
        sym_dir = tmp_path / "sym_ev_dir"
        sym_dir.symlink_to(ev_dir)
        with pytest.raises(ValueError, match="symlink"):
            await preview_session_retention(
                store,
                sess,
                auth=EvidenceLifecycleAuthContext(
                    can_preview_retention=True,
                    allowed_sessions=frozenset({sess}),
                    allowed_roots=[str(tmp_path)],
                ),
                evidence_dir=sym_dir,
            )
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
async def test_retention_preview_denied_open_expiry_and_authorized_closed_expiry_with_fake_clock(
    tmp_path: Path,
) -> None:
    store, prov, data_dir = await _setup_temp_store(tmp_path)
    try:
        ws_id = await store.create_workspace("fixture-ret")
        sess = "sess-retention"
        await store.create_session(ws_id, "Retention Session", session_id=sess)

        # Capture ephemeral (1d), session (30d), and archived (never)
        m_eph, mp_eph, ap_eph = _capture_action(
            data_dir=data_dir,
            session_id=sess,
            action_id="act-eph",
            retention_class="ephemeral",
        )
        _m_sess, mp_sess, ap_sess = _capture_action(
            data_dir=data_dir,
            session_id=sess,
            action_id="act-sess",
            retention_class="session",
        )
        _m_arch, mp_arch, ap_arch = _capture_action(
            data_dir=data_dir,
            session_id=sess,
            action_id="act-arch",
            retention_class="archived",
        )

        # Add graph finding + provenance to verify they survive evidence expiry
        artifact_path = _write_artifact_file(tmp_path / "ret_scan.json")
        await ingest_artifact(
            store,
            prov,
            sess,
            artifact_path,
            auth=ArtifactAuthContext(
                can_read_artifact=True,
                can_write_graph=True,
                allowed_roots=[str(tmp_path)],
                allowed_sessions=frozenset({sess}),
            ),
        )

        completed_dt = datetime.fromisoformat(m_eph.completed_at)
        fake_now_after_2_days = completed_dt + timedelta(days=2)

        # Preview on OPEN session: ephemeral is expired by clock, but NOT eligible because open
        preview_auth = EvidenceLifecycleAuthContext(
            can_preview_retention=True,
            allowed_sessions=frozenset({sess}),
            allowed_roots=[str(tmp_path)],
        )
        preview_open = await preview_session_retention(
            store,
            sess,
            auth=preview_auth,
            data_dir=str(data_dir),
            now=fake_now_after_2_days,
        )
        assert preview_open.session_closed is False
        by_id_open = {i.action_id: i for i in preview_open.items}
        assert by_id_open["act-eph"].expired_by_clock is True
        assert by_id_open["act-eph"].eligible_for_expiry is False
        assert "session_not_closed" in by_id_open["act-eph"].denial_reasons
        assert "retention_class_archived_protected" in by_id_open["act-arch"].denial_reasons

        # Expiry on OPEN session is denied and deletes nothing
        expire_auth = EvidenceLifecycleAuthContext(
            can_export_summary=True,
            can_preview_retention=True,
            can_expire_evidence=True,
            actor="operator-admin",
            reason="Storage cleanup after 48h retention window",
            allowed_sessions=frozenset({sess}),
            allowed_roots=[str(tmp_path)],
        )
        with pytest.raises(PermissionError, match="not CLOSED"):
            await expire_session_evidence(
                store,
                sess,
                auth=expire_auth,
                data_dir=str(data_dir),
                now=fake_now_after_2_days,
            )
        assert ap_eph.exists()

        # Close the session, then dry_run first (no deletion)
        await store.close_session(sess)
        dry_res = await expire_session_evidence(
            store,
            sess,
            auth=expire_auth,
            data_dir=str(data_dir),
            now=fake_now_after_2_days,
            dry_run=True,
        )
        assert dry_res.expired_count == 0
        assert ap_eph.exists()

        # Missing reason or missing can_expire_evidence fails closed
        with pytest.raises(PermissionError):
            await expire_session_evidence(
                store,
                sess,
                auth=EvidenceLifecycleAuthContext(
                    can_expire_evidence=True, reason="   ", allowed_sessions=frozenset({sess})
                ),
                data_dir=str(data_dir),
                now=fake_now_after_2_days,
            )

        # Execute authorized expiry on CLOSED session
        exp_res = await expire_session_evidence(
            store,
            sess,
            auth=expire_auth,
            data_dir=str(data_dir),
            now=fake_now_after_2_days,
        )
        assert exp_res.expired_count == 1
        assert exp_res.audit_logged is True
        assert not ap_eph.exists()
        assert mp_eph.exists()  # manifest preserved
        assert ap_sess.exists()  # 30d window still active
        assert ap_arch.exists()  # archived never expires

        tombstone = mp_eph.parent / "act-eph.evidence.expired.json"
        assert tombstone.is_file()
        assert stat.S_IMODE(tombstone.stat().st_mode) == 0o600

        # Expiration must NOT silently validate a missing input
        verify_after = verify_evidence(mp_eph, expected_session_id=sess)
        assert verify_after.valid is False
        assert verify_after.absent is True

        # Export after expiry retains provenance, findings, and audit trail while disclosing expiry
        export_after = await export_session_evidence_summary(
            store,
            sess,
            auth=expire_auth,
            data_dir=str(data_dir),
            now=fake_now_after_2_days,
        )
        assert export_after.integrity_status == "partial"
        exp_items = {i.action_id: i for i in export_after.evidence_items}
        assert exp_items["act-eph"].status == "expired"
        assert exp_items["act-eph"].unavailable_reason == "expired_by_policy"
        assert exp_items["act-sess"].status == "verified"
        assert exp_items["act-arch"].status == "verified"
        assert export_after.graph_summary["node_count"] >= 1
        assert export_after.provenance.observation_count >= 1
        assert any(
            ev["schema_type"] == "system.evidence.expired" for ev in export_after.audit_events
        )

        # An unrelated receipt cannot explain missing evidence.
        tombstone.write_text('{"session_id":"unrelated"}', encoding="utf-8")
        altered = await export_session_evidence_summary(
            store, sess, auth=expire_auth, data_dir=str(data_dir), now=fake_now_after_2_days
        )
        assert (
            next(i for i in altered.evidence_items if i.action_id == "act-eph").status == "missing"
        )

        # Pure clock helper check on archived
        arch_eval = evaluate_manifest_retention(_m_arch, now=completed_dt + timedelta(days=5000))
        assert arch_eval.expired is False
        assert arch_eval.status == "archived"
    finally:
        await store.close()
