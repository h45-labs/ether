# Evidence and replay

Current forensic display logs can combine output streams with headers and footers. An intact log hash does not prove that exact parser inputs were captured. Check capture fidelity before claiming reinterpretation is reproducible.

## Accepted requirements (#152)

Capture permitted evidence with channel, order, encoding, time, action, completeness, digest, retention and redaction state. Bound resources before parsing. Keep unavailable data explicitly unavailable. Distinguish process, capture, interpretation and persistence outcomes. Keep valid observations on partial failures.

Prefer standard readers, then bounded declarative mappings, reusable domain readers and finally custom code. L0 records execution, L1 validates structure, L2 maps fields and L3 interprets domain semantics. None grants execution authority. A fixture corpus must cover truncation, malformed records, unexpected fields, Unicode, duplicates and previous regressions.

- #42 reconstructs canonical graph state from events into independent storage.
- #169 imports untrusted artifacts without execution or implicit follow-on actions.
- #170 creates a revision from retained inputs. Preserve source hashes and store derived records outside sealed sessions. A new operation is a rerun.
- #167 records source action or import, evidence location, digest, interpreter, schema, configuration and observation and interpretation times. Keep these out of entity identity.
- #168 and #171 preserve conflicts, distinguish observed and inferred claims from verified conclusions, and retain disputed or superseded observations. Record verification criteria. Never manufacture confidence scores.
- #173 governs evidence, revisions, normalized findings and audit metadata separately. Expiration cannot silently validate a missing input.

## Capture and offline ingestion

Separate capture is opt-in via `storage.capture_evidence` and defaults to false. The subprocess reader records channel data before parsing. Custom runners can provide only their spooled text. Each action has a private artifact and digest manifest. The default byte cap is 16 MiB. Retention dates describe intended lifetime. They do not schedule deletion. Digest verification checks consistency with the stored manifest and cannot authenticate a replacement of both files.

Use `preview_artifact` for bounded validation of `ether.artifact.v1` JSON. The root contains a records array with schema_type, pik and data per record. An explicit ArtifactAuthContext grants artifact reads and graph writes separately. Path inputs also require allowed_roots. Untrusted inputs cannot assert verified status. Keep these grants inside the trusted host process.

`ingest_artifact` commits the import manifest, observations and graph rows in one writer transaction. Duplicate imports return stored observation IDs and skip reactive callbacks. `reinterpret_artifact` checks the retained digest and stores a revision separately. A target session must be open. A missing, altered or partial input cannot prove a complete interpretation. Provenance tables are local to the database and are outside canonical replay and session exports.

Evidence summary and expiry grants require explicit sessions and filesystem roots. Check both sides of a cross-session revision. Keep lifecycle audit events replayable without modifying canonical graph state. See [evidence lifecycle](../../docs/evidence-lifecycle.md).
