# Evidence summaries and retention

Use [evidence_lifecycle](../src/ether/services/evidence_lifecycle.py) from a trusted host process. The host authenticates the caller and grants explicit session IDs, filesystem roots and operations. Construct grants from trusted policy. Never accept a serialized grant from an untrusted caller. Keep evidence directories private to the process and serialize maintenance with session reopen and other filesystem changes.

```python
from ether.services.evidence_lifecycle import (
    EvidenceLifecycleAuthContext,
    export_session_evidence_summary,
    preview_session_retention,
)


async def inspect_evidence(store, session_id, data_dir, actor):
    auth = EvidenceLifecycleAuthContext(
        actor=actor,
        allowed_sessions=frozenset({session_id}),
        allowed_roots=[str(data_dir)],
        can_export_summary=True,
        can_preview_retention=True,
    )
    summary = await export_session_evidence_summary(
        store, session_id, auth=auth, data_dir=str(data_dir)
    )
    preview = await preview_session_retention(store, session_id, auth=auth, data_dir=str(data_dir))
    return summary, preview
```

## Summary contents

The `ether.evidence_summary.v1` export reports verification and capture status, graph counts, event identifiers and timestamps, and scoped provenance. It omits action targets, node contents and raw event payloads. Channel excerpts default off. Redaction recognizes common sensitive fields and token formats. Review free-form metadata and any requested excerpts before sharing. A supplied `output_path` must be new and within an authorized root. The exporter publishes it with mode 0600.

The export digest covers compact, sorted JSON without the `export_sha256` field. Digests check consistency. Authenticating a replacement of both manifest and payload requires a separately trusted signature. The graph seal and evidence status are reported separately.

Summary discovery uses the session's observations. For detached revisions, supply known IDs through `extra_revision_ids` or `extra_import_ids`. Cross-session revisions require authorization for both sessions. The summary is separate from the SQLite session export and canonical replay.

## Expiry

Capture remains opt-in. The default retention periods are one day for ephemeral evidence, 30 days for session evidence and 365 days for forensic evidence. Archived evidence has no expiry. No scheduler deletes files.

Use `preview_session_retention` for a read-only report. To expire a payload, a trusted process must grant `can_expire_evidence`, supply a nonempty reason and call `expire_session_evidence` for a closed session. Use `dry_run=True` first and restrict `action_ids` to the intended actions. Only verified, eligible payloads past their deadline can be removed. Each removal preserves its manifest and records an expiry receipt. Findings, revisions and audit metadata remain. Receipts and the database audit event are separate writes, so investigate interrupted maintenance before retrying.
