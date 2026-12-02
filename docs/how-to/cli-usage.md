# Ether Headless CLI Operations Manual

Welcome to the **Ether Headless CLI Operations Manual**. This guide provides comprehensive operational instructions for driving Ether's reactive execution engine, inspecting tool adapters, managing entity graphs, executing semantic searches, querying agent telemetry deltas, and launching the native MCP server.

---

## 1. Global Command-Line Options

The `ether` binary accepts global options that configure the database, data directories, plugin discovery, logging verbosity, and security policies:

```bash
ether [GLOBAL_OPTIONS] <SUBCOMMAND> [SUBCOMMAND_OPTIONS]
```

| Flag | Long Option | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `-h` | `--help` | — | — | Display help and usage summary. |
| — | `--data-dir PATH` | `ETHER_DATA_DIR` | `~/.ether` | Base application directory for logs, scratchpad, and state. |
| — | `--db PATH` | — | `~/.ether/ether.db` | Target SQLite database file. Supports `:memory:` for ephemeral runs. |
| — | `--tools DIR` | — | Bundled `tools/` | Directory path containing pluggable tool adapters. |
| `-j` | `--json` | — | `false` | Output results in machine-readable JSON format across all CLI subcommands, with untruncated 64-character SHA-256 node IDs. |
| `-v` | `--verbose` | — | `false` | Enable verbose debug logging to stderr. |
| — | `--policy MODE` | — | `safe` | Gate policy mode: `safe` (SSRF/IMDS defense & scope) or `unrestricted`. |
| `-V` | `--version` | — | — | Display Ether version and exit. |

> **Plugin Trust Mode (`ETHER_PLUGIN_TRUST_MODE`):** `ToolRegistry` defaults to `PluginTrustMode.STRICT`. First-party bundled `tools/*` adapters are verified automatically against `tools/bundle_lock.json`, while external/third-party plugins require `.toml.sha256` and Ed25519 `.py.sig` sidecars. Set `ETHER_PLUGIN_TRUST_MODE=dev` (or `registry.trust_mode = "dev"` in `config.toml`) only when developing or testing unsigned local adapter edits.

---

## 2. System Diagnostics (`ether doctor`)

Run environmental, database, and toolchain checks to verify system readiness:

```bash
# Human-readable diagnostic report
ether doctor

# Output as machine-readable JSON
ether doctor --json
```

**Checks Performed:**
* Operating system architecture and Python runtime version.
* SQLite engine version and WAL journal capability.
* `sqlite-vec` extension loadability and vector virtual table support.
* Availability and executable paths for all registered security tools (`nmap`, `nuclei`, `ffuf`, etc.).

---

## 3. Tool Adapter Inspection (`ether tool`)

Inspect registered security tools, capabilities, and required arguments:

```bash
# List all registered tool adapters
ether tool list

# List adapters in JSON format
ether tool list --json

# Inspect detailed metadata for a specific tool
ether tool info nmap
ether tool info nuclei --json
```

---

## 4. Supervised Tool Execution (`ether run`)

Execute a security tool scan under Ether's reactive supervisor. Child stdout is normalized streamingly into typed findings and upserted into the session's entity graph:

```bash
# Run a port scan against a target host in the default session
ether run nmap 192.168.1.50

# Run with custom parameters and explicit session binding
ether run nmap 10.0.0.1 --session-id <SESSION_ID> --params '{"flags": "-sV -p 80,443"}'

# Execute under UNRESTRICTED policy (red-team workstation mode)
ether run nmap 10.10.10.20 --policy unrestricted --params '{"flags": "-p-"}'

# Broad -sV scans automatically run adaptive Stage 1 port discovery -> Stage 2 -sV on open ports
ether run nmap 10.48.157.67 --policy unrestricted --flags "-sV -T4 --top-ports 1000 -Pn --min-rate 500" -j

# Self-signed TLS / non-443 endpoints (UNRESTRICTED honors -k; tls_probe honors -p)
ether run http_probe https://10.48.157.67:8443/ --policy unrestricted --flags "-k" -j
ether run tls_probe 10.48.157.67 --flags "-p 8443" -j

# Output execution metrics and summary as JSON
ether run nuclei https://example.com --json
```

---

## 5. Session & Workspace Management (`ether session`)

Manage operational boundaries and investigation sessions:

```bash
# List active sessions in the database
ether session list

# Filter sessions by workspace
ether session list --workspace-id <WORKSPACE_ID>

# Output session listing as JSON
ether session list --json

# Create a new investigation session
ether session create "External Perimeter Assessment"

# Create a session under a specific workspace
ether session create "API Fuzzing" --workspace-id <WORKSPACE_ID>

# Verify cryptographic chain of custody and file hashes for a session's audit manifest
ether session verify-audit <SESSION_ID>

# Verify audit trail and output machine-readable JSON verification status
ether session verify-audit <SESSION_ID> --json

# Forensically seal a session and compress raw log spools to .log.gz
ether session close <SESSION_ID>
```

**Verification Output Example:**
```text
INDEX  ACTION ID  TOOL      LOG FILE                      CHAIN  FILE  STATUS
0      3a8f1b2c   nmap      3a8f1b2c.log.gz              PASS   PASS  VALID
1      b4c7d9e1   gobuster  b4c7d9e1.log.gz              PASS   PASS  VALID
[+] Cryptographic audit chain verified: All 2 entries intact.
```

---

## 6. Entity Graph Management & Search (`ether graph`)

Query, inspect, prune, export, and search discovered entities in the reactive graph:

### A. Listing Finding Nodes
```bash
# List all active finding nodes in a session
ether graph list-nodes <SESSION_ID>

# Filter by finding schema type
ether graph list-nodes <SESSION_ID> --type network.service
ether graph list-nodes <SESSION_ID> -t vulnerability.found

# Include decayed stale nodes
ether graph list-nodes <SESSION_ID> --include-stale

# Output nodes as JSON with full PIK and attribute data
ether graph list-nodes <SESSION_ID> --json
```

### B. Offline Semantic Similarity Search
Perform natural language k-NN vector search against findings using embedded `sqlite-vec`:

```bash
# Search for web servers or path traversal flaws
ether graph search <SESSION_ID> "Apache HTTP Server path traversal"

# Display plaintext credentials (passwords, tokens) using --unmask
ether graph search <SESSION_ID> "administrator login" --unmask

# Limit returned findings and enforce minimum similarity score
ether graph search <SESSION_ID> "OpenSSH remote code execution" --limit 5 --min-score 0.3

# Filter vector search by schema type
ether graph search <SESSION_ID> "WordPress CMS" --type web.technology

# Machine-readable JSON output with similarity scores
ether graph search <SESSION_ID> "critical RCE CVE" --json
```

### C. State Pruning (Decayed Nodes)
Permanently remove stale nodes older than a specified retention window:

```bash
# Prune stale nodes older than 7 days (default: 604800 seconds)
ether graph prune <SESSION_ID>

# Prune stale nodes older than 1 hour
ether graph prune <SESSION_ID> --max-age 3600 --json
```

### D. Encrypted Session Export & Import
Export investigation graphs into portable JSON or encrypted archives with Argon2id + AES-256-GCM:

```bash
# Export unencrypted session graph to JSON
ether graph export <SESSION_ID> -o investigation.json

# Export encrypted archive (prompts for passphrase or pass --passphrase)
ether graph export <SESSION_ID> -o session.enc --encrypt --passphrase "StrongPassword123!"

# Import findings into a target database
ether graph import session.enc --passphrase "StrongPassword123!" --session-id <NEW_SESSION_ID>
```

---

## 7. Agent Telemetry Protocol (`ether telemetry`)

The Agent Telemetry Protocol exposes token-budgeted graph snapshots and graph deltas designed for autonomous AI agents (Cursor, Claude, Swarms):

### A. Token-Budgeted State Snapshots
Compile a point-in-time snapshot utilizing dynamic programming 0/1 knapsack budgeting to fit findings into a strict LLM token window:

```bash
# Compile default 4000-token state snapshot
ether telemetry snapshot <SESSION_ID>

# Compile snapshot with specific token budget and target focus entity
ether telemetry snapshot <SESSION_ID> --max-tokens 2000 --entity <NODE_ID>

# Supply task objective for automated offline vector RAG finding injection
ether telemetry snapshot <SESSION_ID> --objective "Find exploitable web vulnerabilities on port 80" --json
```

### B. Set-Theoretic Graph Deltas
Query incremental graph deltas ($\Delta = S_{t+1} \setminus S_t$) to eliminate LLM context bloat:

```bash
# Query diff produced by a specific tool execution action
ether telemetry diff <SESSION_ID> --action-id <ACTION_ID>

# Query diff produced since a baseline timestamp (ISO or Unix epoch)
ether telemetry diff <SESSION_ID> --since "2026-11-22T20:00:00Z"

# Output diff as machine-readable JSON
ether telemetry diff <SESSION_ID> --action-id <ACTION_ID> --json
```

---

## 8. Process Execution Logs (`ether logs`)

Inspect append-only session activity feeds, terminal spools, and crash traces:

```bash
# Inspect the most recent 50 action log events for a session
ether logs <SESSION_ID>

# Limit log records returned
ether logs <SESSION_ID> --limit 20

# Filter exclusively for crash events and non-zero exit codes
ether logs <SESSION_ID> --crashes

# Output event log as JSON
ether logs <SESSION_ID> --json
```

---

## 9. Native Model Context Protocol Server (`ether mcp`)

Launch Ether as a native Model Context Protocol (MCP) server over standard I/O (stdio) or Server-Sent Events (SSE) for AI agent integration:

```bash
# Launch stdio MCP server (for Claude Desktop, Cursor, Zed)
ether mcp

# Bind MCP server to a specific persistent session
ether mcp --session-id <SESSION_ID>

# Run MCP server under UNRESTRICTED policy
ether mcp --policy unrestricted

# Launch SSE HTTP daemon for network agent access
ether mcp --transport sse --port 8000
```

**Exposed MCP Tools:**
* `execute_tool`: Supervise and run tools with `profile` presets (`fast`, `standard`, `deep`), timeout, output capture, and structured error diagnostics.
* `abort_action`: Safely terminate active running background scan tasks.
* `read_action_log`: Read recent spooled execution log lines for an action.
* `query_graph`: Query typed finding entities and attributes from the graph.
* `inspect_entity`: Fetch detailed attributes, PIK, and incident edges for a node.
* `get_diff`: Retrieve graph delta envelope for an action or baseline timestamp.
* `search_findings_semantic`: Natural language vector search via `sqlite-vec`.
* `get_attack_path`: Compute shortest directed multi-hop attack path between two entity nodes.
* `get_blast_radius`: Calculate transitive compromise blast radius up to a maximum hop depth.
* `get_crown_jewels`: Identify critical high-value assets and topological choke points.
* `search_tools`: Lazily search registered security tools by keyword, accepted schema, or produced schema (with `[profiles]`).
* `get_tool_info`: Inspect input/output schema contracts and binary discovery status.
* `manage_session`: Create, list, or inspect investigation sessions and workspaces.
* `get_deception_report`: Analyze honeypots, delay-tarpits, and low-confidence finding beliefs.
* `audit_drift`: Audit session graph against an architectural baseline specification.

---

## 10. Chained Tool Pipeline DAGs (`ether pipeline`)

Pipeline stages pass normalized findings downstream as typed targets. Ether validates the seed target and each downstream target, then checks the stage's flags before the adapter runs. Use `target` and `flags` for pipeline inputs. Additional parameters must be declared in the tool manifest's `[input].pipeline_params` list.

SAFE pipelines enforce the configured engagement scope. CLI, SDK, and MCP pipeline entry points supply the stage validator. Python callers using `PipelineEngine` directly must supply one for SAFE execution.

Pass `--session` to persist findings in a specific session:

```bash
# Chain subdomain discovery -> DNS resolution -> HTTP surface probing
ether pipeline "subfinder(target=example.com) | dnspython | http_probe" --session <SESSION_ID>

# Run with JSON summary output
ether pipeline "nmap(target=10.10.10.20) | http_probe" --session <SESSION_ID> --json
```

### Graph Intelligence Subcommands (`ether graph`)
```bash
# Compute shortest directed attack path between two entities
ether graph attack-path <SESSION_ID> <SOURCE_ID> <TARGET_ID>

# Calculate compromise blast radius from a node
ether graph blast-radius <SESSION_ID> <NODE_ID> --max-depth 10

# Identify critical crown-jewel assets
ether graph crown-jewels <SESSION_ID>
```

---

## 11. Architectural Drift & Baseline Auditing (`ether drift`)

The `ether drift` subsystem enables continuous architectural compliance verification by measuring the structural divergence between an observed session graph and an expected ground-truth baseline specification:

```bash
# 1. Export current verified graph state as ground-truth baseline JSON
ether drift export-baseline <SESSION_ID> --out baseline.json

# 2. Audit an observed session graph against the baseline in topology mode
ether drift audit <OBSERVED_SESSION_ID> --baseline baseline.json

# 3. Audit in strict mode (checking service versions, banners, and headers)
ether drift audit <OBSERVED_SESSION_ID> --baseline baseline.json --mode strict

# 4. Automatically record discrepancy findings (audit.drift) into session graph
ether drift audit <OBSERVED_SESSION_ID> --baseline baseline.json --record

# 5. Output drift report as machine-readable JSON
ether drift audit <OBSERVED_SESSION_ID> --baseline baseline.json --json
```

### Full Positional & Keyword Argument Symmetry
Ether CLI features an internal argument pre-normalization router. Autonomous AI agents and scripts can supply parameters either positionally or via standard options interchangeably without syntax errors:
```bash
# Equivalent positional and flag invocations:
ether drift export-baseline <SESSION_ID> --out baseline.json
ether drift export-baseline --session <SESSION_ID> --out baseline.json

ether drift audit <SESSION_ID> --baseline baseline.json
ether drift audit --session <SESSION_ID> --baseline baseline.json

ether run nmap 192.168.1.1
ether run --tool nmap --target 192.168.1.1
```

---

## 12. Real-World Goal-Oriented CLI Workflows

### Workflow A: End-to-End External Surface Discovery Pipeline
Automate a multi-stage target reconnaissance pass across passive DNS, port discovery, and web probing:

```bash
# 1. Create a dedicated engagement session
SESS=$(ether session create "Target Discovery: example.com" --json | jq -r '.session_id')

# 2. Run passive DNS discovery
ether run subfinder example.com --session-id "$SESS"

# 3. Probe discovered HTTP endpoints & fetch favicons (coroutine)
ether run http_probe https://example.com --session-id "$SESS"

# 4. Run targeted port scan against discovered host IP
ether run nmap 93.184.216.34 --session-id "$SESS" --params '{"flags": "-sV -p 80,443"}'

# 5. Review all discovered findings
ether graph list-nodes "$SESS"
```

### Workflow B: High-Speed Vulnerability Triaging with Vector Memory
Quickly locate critical assets and vulnerabilities across large engagement graphs:

```bash
# Search for web services running outdated Apache or Nginx
ether graph search <SESSION_ID> "outdated Apache or Nginx web servers"

# Search for critical CVEs and remote code execution findings
ether graph search <SESSION_ID> "remote code execution CVE vulnerabilities" --limit 5

# Inspect deep relationships (host, service, CVE edges) for a specific node ID
ether graph inspect-node <SESSION_ID> <NODE_ID>
```

### Workflow C: Encrypted Forensic Delivery & Client Handoff
Securely snapshot and hand off the entire engagement database:

```bash
# Export the entire session graph, event timeline, and notes to an encrypted bundle
ether graph export <SESSION_ID> -o engagement_deliverable.enc --encrypt --passphrase "ClientSecret2026"

# Verify on another workstation
ether graph import engagement_deliverable.enc --passphrase "ClientSecret2026" --json
```

---

## 11. Ergonomic Operational Commands (`status`, `ps`, `kill`, `report`, `graph tree`, `session use`, `config`)

Eliminate UUID copy-pasting and inspect full topologies or live jobs in one call:

```bash
# Pin an active default session (used automatically when session_id is omitted)
ether session use <SESSION_ID>

# One-glance summary of the active session, node counts, severities, and running jobs
ether status

# View the full graph (nodes + edges) as an ASCII hierarchy or JSON
ether graph tree
ether graph tree --json

# Supervise running/recent actions
ether ps
ether kill <ACTION_ID>

# Compile a Markdown or JSON engagement report (credentials masked by default)
ether report --format md -o engagement_report.md

# Initialize or inspect EtherSettings (config.toml)
ether config init
ether config show --json
```
