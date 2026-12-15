# 0022 — Use GitHub issues for delivery and Git for durable decisions

Accepted 2026-12-15 · [Roadmap index](https://github.com/h45-labs/ether/issues/133)

The milestone checklists had drifted from closed issues, and unpublished changes could duplicate assigned work. A contributor should be able to begin from one issue without reconstructing a conversation.

## Decision

Assign one independently verifiable deliverable per leaf. Use a single native parent for ownership and native dependencies for prerequisites. A cluster links related changes across milestones without forcing a single PR. Milestones describe outcomes. Each scheduled milestone gets a verification issue that records what actually landed and which measurements support closure.

Keep the live queue, discussions, status and dependencies in GitHub. Keep strategy in the roadmap, vocabulary in the glossary, durable trade-offs in ADRs and practical instructions in agent knowledge. [The decision map](../planning-decisions.md) connects these records.

## Consequences

A versioned task ledger would make offline planning easier but would create a second mutable queue. The repository therefore contains stable references and definitions only. An issue can move without erasing discussion. A P0 defect can interrupt the sequence. M1.5 and M2 can proceed together, and later work can start when its specific prerequisites are met.

A local commit is insufficient proof of integration. Review related worktrees, preserve unrelated changes and link the integrated tests. An unimplemented design remains labeled as such. Future runtime ADRs are written as their milestones begin.
