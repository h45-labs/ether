# Interface contracts

Accepted direction for #145. Verify the checkout before describing features as available.

- Reserve built-ins. Resolve registered shorthand only for unambiguous contracts. Ether options precede the registered operation. Explicit run handles collisions. Reject unknown operations and ambiguous arguments. Never fall through to a shell or PATH.
- Generate help and structured discovery from trusted metadata. Preview must make no writes, launches or external calls. Mark external checks unverified and suppress sensitive values.
- Test human, quiet and JSON responses including early rejection. JSON stdout is one object, diagnostics go to stderr. Explicit NDJSON is separate work (#181). Use stable error categories with a phase and next step.
- Compare semantic outcomes across CLI, SDK and MCP. Preserve legitimate differences in authority and presentation. Update repository consumers with breaking changes. Keep headless operation and deterministic behavior independent of any model provider.
- Bound summary, delta, entity, evidence and artifact views by bytes, estimated tokens, entities, depth and excerpt size. Authorize each view. Use stable ordering, explicit omissions and scoped continuation. Similarity supports discovery without establishing facts.
