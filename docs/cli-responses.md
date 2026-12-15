# CLI responses and static previews

## Preview a bundled operation

Use `ether tool preview NAME` or `ether NAME --help`. Add `--input-schema SCHEMA` to check a declared input. Place Ether options before the name in shorthand, as in `ether --json NAME --help`. Built-in command names take precedence. Use the explicit preview form to inspect a colliding name.

Preview verifies the manifest digest in the bundled lock and reads the configured policy. It lists accepted and produced schemas, missing inputs, the execution tier and the default timeout. It does not load adapter code, contact an external service, open a session or check installation. Authorization, destination checks and isolation remain unverified. Custom tool directories are unsupported for this preview.

Execution shorthand stays disabled pending the typed argument and denial checks in #68 and #180. Unknown and ambiguous requests fail without dispatch.

## Unified CLI responses

The following conventions cover all CLI commands (execution, pipeline, diagnostics, and data/management commands). Built-in `--help` and `--version` output remain human-readable.

| Mode | Standard output | Standard error |
| --- | --- | --- |
| Default | Progress, streamed output, tables, and summaries | Errors and remediation |
| Quiet (`-q`) | Suppresses progress, tables, and informational banners | Concise errors (no remedy banner) |
| JSON (`-j` / `--json`) | One JSON object (`is_error`, `status`, `exit_code`, plus command fields) | Diagnostics and progress |
| JSON and quiet | One JSON object | Errors only |

List commands (`tool list`, `tool search`, `session list`, `graph list-nodes`, `graph search`, `graph belief`, `ps`) return a single JSON object with `is_error`, `status` (`"ok"` or `"empty"`), `exit_code`, `total`, and a named array field (`tools`, `sessions`, `nodes`, `results`, `beliefs`, `actions`) rather than a bare top-level JSON array.

| Exit | Meaning |
| --- | --- |
| 0 | Completed or still running after the client wait deadline |
| 1 | Policy denial, process timeout, nonzero exit or a failed capture, interpretation or persistence phase |
| 2 | Invalid request, conflicting session arguments or unknown operation |
| 127 | Missing tool or executable |

Check `status` before treating exit 0 as completion. A wait deadline can return `running` while the job continues. A process timeout returns `COMMAND_TIMEOUT`. A partial result may contain persisted observations. Inspect `phase_outcomes` before acting on the count.

For errors, use `code`, `phase`, `correlation_id` and `next_step`. Examples include `INVALID_ARGUMENT` for input failures and `SCOPE_BLOCKED` for authorization failures. The CLI returns a process exit code. SDK and MCP clients receive structured results.

## Caller and session boundaries

The CLI represents a local OS user (`local_os_user` trust source, no hosted login), the in-process SDK an integration and local MCP stdio an agent. Automated or delegated CLI invocations (`--automated`, `--principal-type`, `--delegated-by`, or `CI`/`ETHER_AUTOMATED`/`ETHER_DELEGATED_BY`) drop direct human privileges (`is_human_direct=False`) and cannot escalate to unrestricted/shell execution. Remote MCP requires authenticated context. A session allowlist narrows access independently of operation scope. A caller with several allowed sessions and no configured default must select a session explicitly. Session-scoped log reads require attributable history or a full action identifier in the authorized directory. Legacy shortened filenames remain available only for unrestricted session lookup.

See `tests/unit/test_interface_parity.py` and `tests/security/test_mcp_session_authorization.py` for the synthetic success and denial matrix.
