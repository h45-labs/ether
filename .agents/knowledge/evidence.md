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
