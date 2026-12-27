# 0023 — Integration ownership and optional interpretation

Accepted 2026-12-27 · [Decision map](../planning-decisions.md#integration-ownership) · [Delivery model](0022-issue-driven-delivery.md)

## Context

An institution may need a terminal tool that Ether maintainers have never seen. Requiring upstream inclusion or a complete parser would make that institution wait for upstream work. Letting an unknown command run implicitly would bypass the registration boundary. These are separate decisions about distribution, authorization and interpretation.

## Decision

Every executable tool requires a manifest and adapter, including privately maintained tools. Registration makes the integration discoverable. Execution still requires the caller and operation to be authorized. Organizations can restrict execution, evidence collection and interpretation separately. There is no automatic fallback for an unknown executable. General process supervision remains a [separate design review](https://github.com/h45-labs/ether/issues/182).

A registered adapter may yield zero structured findings. Under the current abstract interface it still implements the parser method. Consumers must distinguish a completed run with no interpreter from a negative result, a failed run and incomplete capture. Preserve permitted evidence and its provenance even when no finding is produced. A supported artifact can also be interpreted independently of the originating executable. Importing data grants no execution authority.

Ether maintains deterministic supervision, evidence handling, processing contracts and a finite official collection. The core scope covers terminal applications and artifacts. External developers can supply API connectors. GUI automation and universal application understanding are outside scope. Organizations may maintain their own adapters, share them independently or propose upstream contributions. Upstream acceptance is selective and the [inventory freeze](https://github.com/h45-labs/ether/issues/147) remains in force.

## Alternatives and consequences

- Retain one manifest-and-adapter contract. Manifest-only execution and a separate no-code builder would add interfaces to maintain. Use the DevKit, examples and optional AI-assisted authoring instead. Generated integrations still need review, fixture tests and a maintenance owner. Authoring cost remains to be measured.
- Keep reusable artifact readers and [declarative mappings](https://github.com/h45-labs/ether/issues/172). These interpret data without registering an executable.
- Keep runtime AI in optional plugins. Preserve the original evidence, interpreter version and inferred status. Require independent verification before treating an inference as fact. Consumers must be able to exclude model-derived material.
- Support official, community and private sources as a design goal. Default trust in the official source is revocable by users or organizations. Trust in a source grants neither execution permission nor factual verification. Package integrity checks still apply.
- Retain reviewed corrections locally under retention policy. Allow explicit export and reviewed sharing of reusable rules. Sharing is opt-in. No automatic upload of raw evidence. Usage telemetry remains a separate, undecided proposal.

## Acceptance example

An organization supplies a reviewed adapter for a local text formatter. With permission, a run produces a transcript and exit status with no findings. An authorized consumer can retrieve the permitted evidence without AI. Removing registration must prevent that invocation through the tool interface. The example defines a target contract, not a verified end-to-end capability.
