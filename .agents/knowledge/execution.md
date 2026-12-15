# Execution and authority

Current code uses ActionRequest, ActionGateway and ExecutionSession. Read their implementations on the target revision. The following are accepted M1.5 requirements (#134), not guarantees about a checkout.

- Track principal, delegation and interface separately through every path, including pipelines. A local trust source can work offline. Missing authentication, a caller-controlled source field or knowledge of a session ID confers no permissions. The SDK runs in the host process.
- Intersect deployment, caller, session and request grants independently for operations, sessions, destinations, files, resources, evidence and administration. A request may narrow its grant. Authorize discovery, read, evidence addition, execution, export, sealing and administration independently. Preserve sealed-session rejection.
- Keep the final authorized argument sequence intact. Test against a recording fake, including empty values, whitespace, repeats and Unicode. Compare actual dispatch with authorization after all transformations.
- Report validation, supervision and verified isolation independently. Current SAFE validation cannot certify isolation. Planned restricted, operator and isolated modes are described in the roadmap. Reject missing mandatory guarantees. Keep environment scrubbing, evidence protection, trust checks and explicit identity in development.
- Audit decisions using principal references, operation, policy version, time, correlation ID and reason. Exclude credentials and sensitive arguments. Test success, denial and incomplete evidence separately.
- Bound cancellation and shutdown. Exercise clean exit, timeouts, repeated cancellation, orphan detection, partial diffs and reader failures with synthetic processes. Check #140 before modifying shared stream handling.
