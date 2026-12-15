# Isolation verification

The CI job **Execution Security & Isolation** runs on pull requests to both `dev` and `main`, including documentation changes. To reproduce it on Linux with user namespaces and nftables available, run the following from the repository root.

```sh
HOME="$(mktemp -d)" ETHER_REQUIRE_NETNS_TEST=1 .venv/bin/python -m pytest -q tests/security --no-cov
```

| Check | Evidence | Limit |
| --- | --- | --- |
| MCP session grants | Concurrent callers can access their own sessions. Denied operations leave peer data unchanged. | The embedding application must authenticate the caller and supply trusted grants. |
| Persistence and seals | Two sessions keep distinct SQLite rows, redacted exports and independently verifiable seals. | A caller with direct filesystem access can read the underlying files. |
| Linux network namespace | An isolated worker drops capabilities and denies private loopback by default. A specific loopback grant permits only the selected address. | The test covers private loopback. It does not establish routed egress controls, filesystem isolation or resource limits. |

Network namespaces are opt-in through `execution.privilege_use_netns`. The namespace fixture fails when required kernel support is unavailable. Application-level checks cannot prove isolation of untrusted processes.

## Outstanding verification

- [#180](https://github.com/h45-labs/ether/issues/180) requires repository rules making the job mandatory and proof that a failing check blocks merge. Adding a workflow alone cannot enforce this.
- [#49](https://github.com/h45-labs/ether/issues/49) and [#50](https://github.com/h45-labs/ether/issues/50) track the private review and remaining containment tests, including routed traffic.
