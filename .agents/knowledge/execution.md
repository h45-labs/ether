# Execution and authority

Current code uses ActionRequest, ActionGateway and ExecutionSession. Read their implementations on the target revision. The following are accepted M1.5 requirements (#134), not guarantees about a checkout.

- Track principal, delegation and interface separately through every path, including pipelines. A local trust source can work offline. Missing authentication, a caller-controlled source field or knowledge of a session ID confers no permissions. The SDK runs in the host process.
- Intersect deployment, caller, session and request grants independently for operations, sessions, destinations, files, resources, evidence and administration. A request may narrow its grant. Authorize discovery, read, evidence addition, execution, export, sealing and administration independently. Preserve sealed-session rejection.
- Keep the final authorized argument sequence intact. Test against a recording fake, including empty values, whitespace, repeats and Unicode. Compare actual dispatch with authorization after all transformations.
- Report validation, supervision and verified isolation independently. Current SAFE validation cannot certify isolation. Planned restricted, operator and isolated modes are described in the roadmap. Reject missing mandatory guarantees. Keep environment scrubbing, evidence protection, trust checks and explicit identity in development.
- Audit decisions using principal references, operation, policy version, time, correlation ID and reason. Exclude credentials and sensitive arguments. Test success, denial and incomplete evidence separately.
- Bound cancellation and shutdown. Exercise clean exit, timeouts, repeated cancellation, orphan detection, partial diffs and reader failures with synthetic processes. Check #140 before modifying shared stream handling.

## Execution contract checks

Use an explicit trusted caller at the service and session boundaries. The SDK shares its host process's trust boundary. Source labels do not establish authority. A submitted list is already tokenized. Keep a copy before the first await, reject disagreement with the authorized tuple, and avoid a second shell parse. The session recording fixture checks the values delivered to the adapter. Adapter-specific command transformations need independent verification.

Inspect process, capture, interpretation and persistence separately. Use the persisted count for partial writes. Public failures expose a stable code, phase, correlation ID and next step. Omit raw exception and process text. Keep authorized argument copies covered by export redaction.

Run the scoped Ruff check for BLE001 and S110 on the gateway, executor and session. The initial inventory found 32 blind catches and 18 silent handlers. Test unavailable dependencies as denials and include the isolated security suite.
