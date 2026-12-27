# Ether decision map

Accepted 2026-12-15. This record maps the design review to durable GitHub owners. [Open the assignment index](https://github.com/h45-labs/ether/issues/133) for live status. See the [roadmap](../ROADMAP.md), [glossary](../GLOSSARY.md) and [delivery ADR](adr/0022-issue-driven-delivery.md).

**Reading the map.** Proposed means under discussion. Accepted records a direction. Implemented requires integrated code. Verified requires evidence. Superseded points to a replacement. Deferred preserves a proposal without scheduling it. Acceptance of a deferral authorizes no implementation.

**Compatibility decision.** There is no obligation to preserve obsolete public CLI, SDK or response syntax. Change in-repository consumers, tests and documentation together. Preserve stored evidence, deterministic identity and architectural review for frozen contracts. This qualification supersedes earlier compatibility assumptions in Q23, Q25, Q34 and Q35.

## Issue ownership

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q1 | GitHub owns actionable work. Git holds strategy, terminology, rationale and reusable instructions. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q2 | Keep M1–M6 and add M1.5 in parallel with M2. | [#134](https://github.com/h45-labs/ether/issues/134) · [#25](https://github.com/h45-labs/ether/issues/25) |
| Q3 | Use cross-milestone cluster trackers and native blockers. One task has one owning parent. | [#133](https://github.com/h45-labs/ether/issues/133) · [#145](https://github.com/h45-labs/ether/issues/145) |
| Q4 | A leaf includes enough context, exclusions, acceptance criteria and verification for an agent. | [#56](https://github.com/h45-labs/ether/issues/56) |
| Q5 | Split oversized tasks into independently reviewable changes. Keep atomic changes together. | [#59](https://github.com/h45-labs/ether/issues/59) · [#157](https://github.com/h45-labs/ether/issues/157) · [#158](https://github.com/h45-labs/ether/issues/158) · [#159](https://github.com/h45-labs/ether/issues/159) · [#160](https://github.com/h45-labs/ether/issues/160) |
| Q6 | Triage by design, blocked, existing implementation, verification and ready status. | [#133](https://github.com/h45-labs/ether/issues/133) · [#179](https://github.com/h45-labs/ether/issues/179) |
| Q7 | Investigate unpublished work before overlapping edits. Leave unrelated work unblocked. | [#136](https://github.com/h45-labs/ether/issues/136) |
| Q8 | Keep deferred proposals discoverable without scheduling implementation. | [#64](https://github.com/h45-labs/ether/issues/64) · [#182](https://github.com/h45-labs/ether/issues/182) · [#183](https://github.com/h45-labs/ether/issues/183) |
| Q9 | Update durable guidance when an invariant or pitfall changes. | [#135](https://github.com/h45-labs/ether/issues/135) |
| Q10 | Apply tracking and documentation separately from runtime implementation. | [#133](https://github.com/h45-labs/ether/issues/133) |

## Milestone gates

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q11 | Measure outcomes. Record the disposition of open work that does not block an exit. | [#184](https://github.com/h45-labs/ether/issues/184) |
| Q12 | M1 establishes trustworthy baselines, packaging and evidence regardless of measured savings. | [#24](https://github.com/h45-labs/ether/issues/24) · [#31](https://github.com/h45-labs/ether/issues/31) |
| Q13 | M1.5 establishes correctness before dependent ergonomics. | [#134](https://github.com/h45-labs/ether/issues/134) · [#164](https://github.com/h45-labs/ether/issues/164) |
| Q14 | Urgent security defects interrupt any wave. Track impact, work priority and release holds separately. | [Wave 0.5](https://github.com/h45-labs/ether/issues/190) · [#27](https://github.com/h45-labs/ether/issues/27) · [#180](https://github.com/h45-labs/ether/issues/180) |
| Q15 | Run independent graph and execution work concurrently. | [#25](https://github.com/h45-labs/ether/issues/25) · [#134](https://github.com/h45-labs/ether/issues/134) |
| Q16 | Separate baselines, targets and calibrated enforcement with negative controls. | [#40](https://github.com/h45-labs/ether/issues/40) · [#123](https://github.com/h45-labs/ether/issues/123) |
| Q17 | Start M3 tasks against specific capabilities as they become available. | [#26](https://github.com/h45-labs/ether/issues/26) · [#44](https://github.com/h45-labs/ether/issues/44) · [#45](https://github.com/h45-labs/ether/issues/45) |
| Q18 | Fix authorization early. Require independent proof before claiming containment. | [#27](https://github.com/h45-labs/ether/issues/27) · [#188](https://github.com/h45-labs/ether/issues/188) |
| Q19 | Freeze new adapter inventory until M2 and M3 exit. Maintain existing adapters and fixtures. | [#147](https://github.com/h45-labs/ether/issues/147) · [#186](https://github.com/h45-labs/ether/issues/186) · [#187](https://github.com/h45-labs/ether/issues/187) |
| Q20 | Keep interactive work gated and mesh unscheduled pending its own ADR. | [#28](https://github.com/h45-labs/ether/issues/28) · [#29](https://github.com/h45-labs/ether/issues/29) · [#55](https://github.com/h45-labs/ether/issues/55) |
| Q21 | Track routine maintenance outside product milestones. | [#135](https://github.com/h45-labs/ether/issues/135) |
| Q22 | Require integrated evidence in a final review per scheduled milestone. | [#184](https://github.com/h45-labs/ether/issues/184) · [#185](https://github.com/h45-labs/ether/issues/185) · [#186](https://github.com/h45-labs/ether/issues/186) · [#187](https://github.com/h45-labs/ether/issues/187) · [#188](https://github.com/h45-labs/ether/issues/188) · [#189](https://github.com/h45-labs/ether/issues/189) |

## Execution contracts

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q23 | Prefer registered shorthand. Retain explicit run for collisions where useful. | [#161](https://github.com/h45-labs/ether/issues/161) |
| Q24 | Reserve built-ins. Reject unknown names without PATH or shell fallback. | [#161](https://github.com/h45-labs/ether/issues/161) |
| Q25 | Ether owns the prefix and the registered operation owns subsequent arguments. | [#161](https://github.com/h45-labs/ether/issues/161) |
| Q26 | Resolve only unambiguous inputs and explain alternatives before side effects. | [#161](https://github.com/h45-labs/ether/issues/161) |
| Q27 | Normalize once into an immutable request with authority derived separately. | [#155](https://github.com/h45-labs/ether/issues/155) |
| Q28 | Compare authorized and dispatched vectors with property tests. | [#155](https://github.com/h45-labs/ether/issues/155) · [#68](https://github.com/h45-labs/ether/issues/68) |
| Q29 | Separate resolution, authorization, supervision, interpretation and persistence. | [#166](https://github.com/h45-labs/ether/issues/166) · [#156](https://github.com/h45-labs/ether/issues/156) |
| Q30 | Allow L0–L3 interpretation independently of trust. | [#166](https://github.com/h45-labs/ether/issues/166) |
| Q31 | Defer general process supervision to a separate safety review. | [#182](https://github.com/h45-labs/ether/issues/182) |
| Q32 | Preview without execution, writes or external calls. Show unverified checks. | [#162](https://github.com/h45-labs/ether/issues/162) |
| Q33 | Offer discovery and help without launching a binary. | [#162](https://github.com/h45-labs/ether/issues/162) |
| Q34 | Define human, JSON and quiet modes. Schedule explicit NDJSON separately. | [#163](https://github.com/h45-labs/ether/issues/163) · [#181](https://github.com/h45-labs/ether/issues/181) |
| Q35 | Test current cross-interface semantics. Update consumers together when replacing obsolete syntax. | [#164](https://github.com/h45-labs/ether/issues/164) |
| Q36 | Expose partial capture, interpretation and persistence. Reject unmet mandatory guarantees. | [#156](https://github.com/h45-labs/ether/issues/156) |

## Authority and assurance

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q37 | Require an attributable principal, including for internal actions. | [#153](https://github.com/h45-labs/ether/issues/153) |
| Q38 | Separate identity, delegation and interface. Ignore self-asserted privileges. | [#153](https://github.com/h45-labs/ether/issues/153) |
| Q39 | Intersect deployment, principal, session and request permissions. | [#154](https://github.com/h45-labs/ether/issues/154) |
| Q40 | Represent independent capabilities with mandatory constraints. | [#154](https://github.com/h45-labs/ether/issues/154) |
| Q41 | Plan restricted, operator and isolated modes. Keep isolation unavailable without proof. | [#154](https://github.com/h45-labs/ether/issues/154) · [#188](https://github.com/h45-labs/ether/issues/188) |
| Q42 | Require explicit local trust and authenticated remote use. Reject missing grants. | [#153](https://github.com/h45-labs/ether/issues/153) · [#66](https://github.com/h45-labs/ether/issues/66) |
| Q43 | Authorize session access independently for each operation. | [#66](https://github.com/h45-labs/ether/issues/66) |
| Q44 | Record sanitized decision evidence including correlation and policy version. | [#154](https://github.com/h45-labs/ether/issues/154) |
| Q45 | Differentiate validation, supervision, verified isolation and rejection. | [#154](https://github.com/h45-labs/ether/issues/154) · [#188](https://github.com/h45-labs/ether/issues/188) |
| Q46 | Preserve mandatory safeguards in development with isolated fixtures. | [#180](https://github.com/h45-labs/ether/issues/180) |
| Q47 | Document in-process SDK trust assumptions and retain policy checks. | [#153](https://github.com/h45-labs/ether/issues/153) · [#164](https://github.com/h45-labs/ether/issues/164) |
| Q48 | Maintain reusable defensive regression coverage beyond M4. | [#180](https://github.com/h45-labs/ether/issues/180) · [#49](https://github.com/h45-labs/ether/issues/49) |

## Interpretation and evidence

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q49 | Allow supported artifacts to be interpreted independently of executable integration. | [#169](https://github.com/h45-labs/ether/issues/169) |
| Q50 | Prefer standard readers and declarative mappings before custom code. | [#172](https://github.com/h45-labs/ether/issues/172) |
| Q51 | Separate mechanism, interpretation, trust, permission and assurance. | [#166](https://github.com/h45-labs/ether/issues/166) |
| Q52 | Capture attributable evidence before interpretation within retention limits. | [#165](https://github.com/h45-labs/ether/issues/165) |
| Q53 | Distinguish event replay, reinterpretation and new execution. | [#42](https://github.com/h45-labs/ether/issues/42) · [#170](https://github.com/h45-labs/ether/issues/170) |
| Q54 | Create attributable revisions and preserve sealed sources. | [#170](https://github.com/h45-labs/ether/issues/170) |
| Q55 | Trace findings to source observations separately from PIK. | [#167](https://github.com/h45-labs/ether/issues/167) |
| Q56 | Preserve observed, inferred, verified, disputed and superseded classifications. | [#171](https://github.com/h45-labs/ether/issues/171) |
| Q57 | Retain valid records on partial failure and report diagnostics. | [#156](https://github.com/h45-labs/ether/issues/156) · [#166](https://github.com/h45-labs/ether/issues/166) |
| Q58 | Allow bounded offline import without implicit operations. | [#169](https://github.com/h45-labs/ether/issues/169) |
| Q59 | Record interpreter, schema and configuration identifiers for deterministic results. | [#167](https://github.com/h45-labs/ether/issues/167) · [#170](https://github.com/h45-labs/ether/issues/170) |
| Q60 | Evaluate dependency value, licensing and resource cost before adoption. | [#183](https://github.com/h45-labs/ether/issues/183) |
| Q61 | Configure separate retention classes and disclose unavailable inputs. | [#173](https://github.com/h45-labs/ether/issues/173) |
| Q62 | Keep a sanitized deterministic regression corpus. | [#178](https://github.com/h45-labs/ether/issues/178) |

## Graph and agent evaluation

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q63 | Artifacts record input, events record change and the graph represents interpreted state. | [#152](https://github.com/h45-labs/ether/issues/152) · [#42](https://github.com/h45-labs/ether/issues/42) |
| Q64 | Preserve stable identity independently of observation and provenance changes. | [#167](https://github.com/h45-labs/ether/issues/167) · [#77](https://github.com/h45-labs/ether/issues/77) |
| Q65 | Keep conflicting observations and a deterministic current view. | [#168](https://github.com/h45-labs/ether/issues/168) |
| Q66 | Keep SQLite embedded until demonstrated limits justify a change. | [#61](https://github.com/h45-labs/ether/issues/61) · [#177](https://github.com/h45-labs/ether/issues/177) |
| Q67 | Default to bounded, projected, session-scoped reads. | [#37](https://github.com/h45-labs/ether/issues/37) · [#38](https://github.com/h45-labs/ether/issues/38) · [#39](https://github.com/h45-labs/ether/issues/39) |
| Q68 | Decompose storage incrementally behind a reviewed facade. | [#61](https://github.com/h45-labs/ether/issues/61) |
| Q69 | Compare canonical logical bytes, excluding physical layout. | [#42](https://github.com/h45-labs/ether/issues/42) |
| Q70 | Standardize 1k, 10k and 100k workloads. Keep 1M exploratory. | [#40](https://github.com/h45-labs/ether/issues/40) |
| Q71 | Rank deterministically for information value within budget. | [#36](https://github.com/h45-labs/ether/issues/36) |
| Q72 | Offer progressive summary, delta, entity, evidence and artifact access. | [#174](https://github.com/h45-labs/ether/issues/174) |
| Q73 | Expose truncation and stable continuation under independent budgets. | [#44](https://github.com/h45-labs/ether/issues/44) · [#174](https://github.com/h45-labs/ether/issues/174) |
| Q74 | Compute byte and token reduction separately, including negative results. | [#175](https://github.com/h45-labs/ether/issues/175) |
| Q75 | Prioritize exact and structured retrieval. Similarity cannot establish facts. | [#41](https://github.com/h45-labs/ether/issues/41) |
| Q76 | Keep the core deterministic and independent of LLM providers. | [#177](https://github.com/h45-labs/ether/issues/177) · [#176](https://github.com/h45-labs/ether/issues/176) |
| Q77 | Gate efficiency on correctness and evidence attribution. | [#48](https://github.com/h45-labs/ether/issues/48) |
| Q78 | Separate deterministic CI from optional repeated model evaluation. | [#48](https://github.com/h45-labs/ether/issues/48) · [#176](https://github.com/h45-labs/ether/issues/176) |
| Q79 | Check optimization quality against reference fixtures. | [#36](https://github.com/h45-labs/ether/issues/36) · [#40](https://github.com/h45-labs/ether/issues/40) |
| Q80 | Maintain bounded offline operation with optional indexes disabled. | [#177](https://github.com/h45-labs/ether/issues/177) |

## Recovery and implementation

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q81 | Classify existing work before assigning overlapping changes. Avoid destructive cleanup. | [#136](https://github.com/h45-labs/ether/issues/136) · [#137](https://github.com/h45-labs/ether/issues/137) · [#138](https://github.com/h45-labs/ether/issues/138) · [#139](https://github.com/h45-labs/ether/issues/139) · [#140](https://github.com/h45-labs/ether/issues/140) · [#141](https://github.com/h45-labs/ether/issues/141) · [#142](https://github.com/h45-labs/ether/issues/142) |
| Q82 | Integrate into dev and release through main. Track hotfix reconciliation. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q83 | Use independent worktrees for concurrent changes and coordinate atomic changes. | [#133](https://github.com/h45-labs/ether/issues/133) · [#136](https://github.com/h45-labs/ether/issues/136) |
| Q84 | Record shared ownership, bundle integrity and frozen-module review requirements. | [#145](https://github.com/h45-labs/ether/issues/145) · [#147](https://github.com/h45-labs/ether/issues/147) · [#148](https://github.com/h45-labs/ether/issues/148) |
| Q85 | Use W0–W6, including W0.5 security stabilization, for scheduling guidance. Follow actual blockers. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q86 | Check the current base, related PRs and remaining scope before writing code. | [#136](https://github.com/h45-labs/ether/issues/136) |
| Q87 | Require integrated proof, regression checks and documentation for closure. | [#184](https://github.com/h45-labs/ether/issues/184) · [#185](https://github.com/h45-labs/ether/issues/185) |
| Q88 | Keep implementation focused and record independent follow-ups. | [#135](https://github.com/h45-labs/ether/issues/135) |

## Persistence

| Decision | Accepted direction | GitHub |
| --- | --- | --- |
| Q89 | Use a single assignment index. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q90 | Preserve issue numbers, history and existing evidence. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q91 | Trace each decision to durable documentation and its owner. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q92 | Capture scope and acceptance through an implementation issue form. | [#56](https://github.com/h45-labs/ether/issues/56) |
| Q93 | Keep agent knowledge targeted and distinguish future work from shipped behavior. | [#135](https://github.com/h45-labs/ether/issues/135) |
| Q94 | Use the repository-local ether-implement skill for a named issue. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q95 | Record proposal, acceptance, implementation, verification, supersession or deferral explicitly. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q96 | Begin consistency checks as advisory reports. | [#179](https://github.com/h45-labs/ether/issues/179) |
| Q97 | Keep the core lightweight, deterministic, headless and free of mandatory hosted services. | [#177](https://github.com/h45-labs/ether/issues/177) |
| Q98 | Deliver these planning changes independently from runtime work. | [#133](https://github.com/h45-labs/ether/issues/133) |
| Q99 | Verify coverage, linked work and remaining limitations before handoff. | [#133](https://github.com/h45-labs/ether/issues/133) · [#179](https://github.com/h45-labs/ether/issues/179) |

## Integration ownership

Accepted 2026-12-27 in [ADR 0023](adr/0023-integration-ownership.md). These decisions record direction. Links identify related work and constraints. The [backlog](https://github.com/h45-labs/ether/issues/64) holds unscheduled work. Filing a design or verification issue does not schedule implementation.

| Decision | Accepted direction | Related work |
| --- | --- | --- |
| Q100 | Limit the core to deterministic terminal supervision and artifact processing. Leave API connectors to extensions. | Q97 · [#133](https://github.com/h45-labs/ether/issues/133) |
| Q101 | Require a manifest and adapter for every executable tool. Keep structured extraction optional. Registration and permission are separate. | Q24 · [#161](https://github.com/h45-labs/ether/issues/161) · [#182](https://github.com/h45-labs/ether/issues/182) · [#198](https://github.com/h45-labs/ether/issues/198) |
| Q102 | Keep official integrations selective. Enable independently maintained private and public integrations, with optional upstream contributions. | Q19 · [#147](https://github.com/h45-labs/ether/issues/147) |
| Q103 | Favor tested templates and AI-assisted authoring over a dedicated no-code builder. Measure authoring effort. | [#150](https://github.com/h45-labs/ether/issues/150) · benchmark unscheduled · [#199](https://github.com/h45-labs/ether/issues/199) · [#200](https://github.com/h45-labs/ether/issues/200) |
| Q104 | Preserve authorized evidence without requiring findings. Keep independent artifact interpretation and declarative mappings. | Q49–Q50 · [#152](https://github.com/h45-labs/ether/issues/152) |
| Q105 | Allow optional AI interpretation plugins. Keep inferences attributable and separate from verified facts. | [#171](https://github.com/h45-labs/ether/issues/171) · plugin interface unscheduled · [#202](https://github.com/h45-labs/ether/issues/202) |
| Q106 | Allow official, community and private registries. Users and organizations can override default official trust. | [#147](https://github.com/h45-labs/ether/issues/147) · registry distribution unscheduled · [#201](https://github.com/h45-labs/ether/issues/201) |
| Q107 | Keep reviewed corrections local by default. Permit explicit export and opt-in contributions subject to review. | Unscheduled · [#203](https://github.com/h45-labs/ether/issues/203) |
