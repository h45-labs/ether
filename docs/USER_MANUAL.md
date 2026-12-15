# Ether User Manual

Complete installation, usage, SDK, container, adapter, and verification instructions for **Ether**.

---

## 1. Installation

### Prerequisites
- Python $\ge 3.11$
- Linux or macOS

```bash
# Option A: Fast Global CLI & MCP Install with pipx (Recommended)
pipx install ether-core

# Option B: Standard Python Install
pip install ether-core

# Option C: Local Development Clone
git clone https://github.com/h45-labs/ether.git
cd ether
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# Install supervised external security tools (nmap, nuclei, ffuf, etc.)
./scripts/install_deps.sh
```

---

## 2. How to Use Ether: 4 Core Methods

Ether is multi-modal by design. You can drive the engine through any of the following four interfaces:

### Method 1: The Headless CLI (For Operators & Shell Automation)

Use the CLI to inspect installed capabilities and review existing evidence. Run `ether --help` for the current command list.

```bash
ether doctor
ether tool list
ether session list
ether graph --help
ether session verify-audit --help
```

*For complete CLI reference and all flags, see the [Headless CLI Operations Guide](how-to/cli-usage.md).*

---

### Method 2: Native AI Agent MCP Server (For Claude Desktop, Cursor, & Swarms)

Ether exposes MCP over stdio or SSE. See the [CLI and MCP inventory](claims.md#cli-and-mcp-inventory) for supported differences.

#### Zero-Friction Setup for Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "ether": {
      "command": "ether",
      "args": ["mcp"]
    }
  }
}
```

#### Zero-Friction Setup for Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "ether": {
      "command": "ether",
      "args": ["mcp"]
    }
  }
}
```

*(Note: If installed via `pipx` without global PATH symlinks, replace `"command": "ether"` with `"command": "pipx"`, `"args": ["run", "ether-core", "mcp"]`.)*

Use the MCP operation `search_tools` to discover registered tools. The bundled adapters use the package lockfile in strict mode.

Ask the client to summarize an existing authorized session, cite its evidence and identify incomplete observations.

*For complete MCP instructions, see the [Agent Telemetry & MCP Guide](how-to/agent-telemetry-mcp.md).*

---

### Method 3: Python Async SDK (For Custom Applications & Pipelines)

Embed Ether directly into your Python scripts or custom security platforms:

```python
import asyncio
from ether import GraphStore
from ether.schemas.network import NetworkHost, NetworkService


async def main():
    # 1. Initialize SQLite WAL Storage (in-memory or persistent disk path)
    store = GraphStore(":memory:")
    await store.initialize()

    # 2. Create Workspace and Session
    ws_id = await store.create_workspace("Engagement Alpha")
    sess_id = await store.create_session(ws_id, "External Surface Recon")

    # 3. Insert Discovered Entity Findings
    host = NetworkHost.create(ip="10.10.10.5", hostname="target.internal")
    await store.upsert_finding(sess_id, host)

    service = NetworkService.create(
        host_ip="10.10.10.5",
        port=80,
        protocol="tcp",
        service_name="http",
        banner="nginx/1.18.0",
    )
    await store.upsert_finding(sess_id, service)

    # 4. Query Graph Nodes
    nodes = await store.get_all_nodes(sess_id)
    print(f"Discovered {len(nodes)} entities in session graph.")

    # 5. Semantic k-NN Search over findings via sqlite-vec
    results = await store.semantic_search(sess_id, "HTTP web server", limit=5)
    for r in results:
        print(f"Matched Node [{r['id']}]: Distance {r['distance']:.4f}")

    await store.close()


if __name__ == "__main__":
    asyncio.run(main())
```

---

### Method 4: Docker Container (For Containerized & Cloud Workflows)

The image runs as the ether user. Mount a writable, dedicated volume for its state.

```bash
# Build the Docker image locally
docker build -t ether:latest .

# Run CLI diagnostic check inside container
docker run --rm -v ether-state:/home/ether/.ether ether:latest doctor

# Run MCP server over stdio for containerized agents
docker run -i --rm -v ether-state:/home/ether/.ether ether:latest mcp
```

---

## 3. Universal Smart Adapter Arsenal (36 Pluggable Adapters)

Ether decouples command building, execution, and stream normalization into pluggable tool adapters located in `tools/<name>/`:

| Domain | Tool | Tier | Purpose & Capabilities | Normalized Schemas Produced |
| :--- | :--- | :--- | :--- | :--- |
| **Network & Port Scanning** | **`nmap`** | Subprocess (Tier B) | Host discovery, port scanning, OS detection, service versioning | `network.host`, `network.service` |
| | **`masscan`** | Subprocess (Tier B) | Asynchronous ultra-high-rate TCP port scanner | `network.host`, `network.service` |
| | **`naabu`** | Subprocess (Tier B) | Fast port scanner with flexible probe mechanics | `network.host`, `network.service` |
| | **`rustscan`** | Subprocess (Tier B) | High-speed port scanner with adaptive timeouts | `network.host`, `network.service` |
| | **`zmap`** | Subprocess (Tier B) | Single-packet network scanner for internet-scale surveys | `network.host`, `network.service` |
| | **`stealth_scan`** | Native Coroutine (Tier A) | Low-observable stealth TCP SYN scanner with honeypot/tarpit detection | `network.host`, `network.service` |
| **Web Surface & APIs** | **`gobuster`** | Subprocess (Tier B) | High-throughput URI, vhost, and directory brute-forcing | `web.endpoint`, `dns.record` |
| | **`ffuf`** | Subprocess (Tier B) | High-speed web fuzzer for paths, parameters, and headers | `web.endpoint` |
| | **`feroxbuster`** | Subprocess (Tier B) | Recursive content discovery and multi-threaded enumeration | `web.endpoint` |
| | **`katana`** | Subprocess (Tier B) | Next-generation web crawler and spidering framework | `web.endpoint`, `web.resource` |
| | **`kiterunner`** | Subprocess (Tier B) | OpenAPI, Swagger, and REST API route dictionary discovery | `web.endpoint` |
| | **`arjun`** | Subprocess (Tier B) | HTTP query parameter discovery and injection surface finder | `web.parameter`, `web.endpoint` |
| | **`nikto`** | Subprocess (Tier B) | Comprehensive web server misconfiguration and CGI scanner | `vulnerability.found`, `audit.misconfig` |
| | **`wpscan`** | Subprocess (Tier B) | WordPress core, plugin, and theme vulnerability auditor | `vulnerability.found`, `web.technology` |
| **DNS & OSINT** | **`subfinder`** | Subprocess (Tier B) | Fast passive subdomain discovery using curated online sources | `dns.record`, `domain.info` |
| | **`amass`** | Subprocess (Tier B) | In-depth network mapping and external asset discovery | `dns.record`, `network.netblock` |
| | **`dnspython`** | Native Coroutine (Tier A) | Wire-level RFC 1035 DNS interrogator and AXFR auditor | `dns.record`, `domain.info` |
| | **`dnsrecon`** | Subprocess (Tier B) | Advanced DNS enumeration and cache snooping tool | `dns.record` |
| | **`whois`** | Subprocess (Tier B) | Regional Internet Registry (RIR) and ASN lookup client | `network.netblock`, `domain.info` |
| | **`crtsh`** | Native Coroutine (Tier A) | Certificate Transparency log search for domain intelligence | `dns.record`, `tls.certificate` |
| | **`cloud_enum`** | Subprocess (Tier B) | Multi-cloud public asset enumerator (AWS S3, Azure Blob, GCP) | `cloud.asset` |
| **Vulnerability & Exploits** | **`nuclei`** | Subprocess (Tier B) | Template-driven protocol vulnerability scanner | `vulnerability.found` |
| | **`sqlmap`** | Subprocess (Tier B) | Automated SQL injection detection and database extraction | `vulnerability.found` |
| | **`ghauri`** | Subprocess (Tier B) | Advanced automated SQL injection detection engine | `vulnerability.found` |
| | **`searchsploit`** | Subprocess (Tier B) | Exploit-DB offline archive search and PoC indexing | `exploit.reference` |
| | **`cve_search`** | Native Coroutine (Tier A) | National Vulnerability Database (NVD) CVE lookup engine | `vulnerability.found` |
| **Credentials & Auth** | **`hydra`** | Subprocess (Tier B) | Network logon cracker across 50+ protocols (SSH, HTTP, SMB) | `credential.found` |
| | **`netexec`** | Subprocess (Tier B) | Active Directory and network exploitation assessment suite | `network.host`, `credential.found` |
| **In-Process Probers (Tier A)** | **`http_probe`** | Native Coroutine (Tier A) | In-process HTTP banner grabbing and tech fingerprinting | `web.endpoint`, `web.technology` |
| | **`tls_probe`** | Native Coroutine (Tier A) | In-process TLS/SSL handshake analysis and certificate validation | `tls.certificate`, `tls.cipher_suite` |
| | **`sslyze`** | Native Coroutine (Tier A) | In-depth SSL/TLS cipher suite and protocol security auditor | `tls.certificate`, `tls.cipher_suite` |
| | **`imds_probe`** | Native Coroutine (Tier A) | Cloud instance metadata service (IMDSv1/IMDSv2) token extractor | `cloud.asset` |
| | **`mysql_probe`** | Native Coroutine (Tier A) | Asynchronous MySQL service handshaking and banner probe | `database.service` |
| | **`postgres_probe`** | Native Coroutine (Tier A) | Asynchronous PostgreSQL protocol greeting and auth probe | `database.service` |
| | **`redis_probe`** | Native Coroutine (Tier A) | Lightweight async Redis info and unauthorized access probe | `database.service` |

*To build or scaffold your own tool adapter, consult the [Adapter Authoring Guide](how-to/author-adapters.md) and use the official [Ether DevKit (`ether-devkit`)](https://github.com/h45-labs/ether-devkit) developer CLI & agent skill.*

---

## 4. Testing & Verification

Use a disposable checkout for release checks. Track benchmark write isolation in [#123](https://github.com/h45-labs/ether/issues/123).

```bash
# Execute the comprehensive 6-stage release preflight check
./scripts/release-check.sh

# Run Tier 0 AST Invariants & Property-Based Tests (<2s)
pytest -m tier0

# Run Universal Adapter Fuzzing Suite across all tool adapters
pytest -m fuzz

# Run Full Regression Suite
pytest tests/

# Evaluate Performance Limits & Benchmark Invariants
python3 tests/benchmarks/runner.py --check --output-dir "$(mktemp -d)"

# Run In-Tree AST Mutation Testing
python3 tests/mutation/run_mutation_tests.py --target=canonicalize
```
