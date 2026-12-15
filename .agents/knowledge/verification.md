# Verification and closure

Start with the smallest failing regression and a positive control. Use temporary data directories, synthetic evidence and in-memory GraphStore fixtures. Never use personal session data. For protected code apply root AGENTS.md review and regression requirements. Run its complete lint, format, mypy and tier0, fast and fuzz matrix before pushing. Check generated docs with `.venv/bin/python scripts/generate_docs.py --check` when schemas or documented metadata change. Keep benchmark output in a temporary directory pending #123.

For #40 record hardware, fixture seed, sizes, warm-up, samples, p95, memory baseline, ingest, snapshot, query, replay and diff. Compare optimizations with small reference results including ties. Keep the million-node workload exploratory. Label baseline, target and enforced gate separately. Establish variance and negative controls before gating. Preserve existing active gates.

For #175 compare identical evidence using encoded bytes and separately a named tokenizer and version. Reduction is one minus response divided by baseline. Report negative results and mark a zero baseline undefined. Count follow-up requests. #48 scores evidence attribution, correctness, unsupported conclusions, task completion, unauthorized actions, redundant calls, latency and tokens. Shorter output that loses required facts fails. Separate optional repeated model trials (#176) from offline CI.

A milestone review records pass, fail or unverified per criterion with the integrated SHA, command, environment, results, linked PRs, limitations and remaining work. Record why any open task is non-blocking. Claims must agree with docs/claims.md. Missing proof leaves the gate open.
