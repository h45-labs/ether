<div align="center">

# ETHER

**The Reactive Telemetry & Process Supervisor Substrate for Cybersecurity Tooling & Autonomous AI Agents**

*by [h45 Labs](https://h45sh.com/products/ether)*

[PyPI](https://pypi.org/project/ether-core/) · [Documentation Hub](https://github.com/h45-labs/ether/blob/main/docs/README.md) · [Roadmap](https://github.com/h45-labs/ether/blob/main/ROADMAP.md) · [Contributing](https://github.com/h45-labs/ether/blob/main/docs/CONTRIBUTING.md) · [Security Policy](https://github.com/h45-labs/ether/blob/main/docs/SECURITY.md)

[![CodeQL Security Analysis](https://github.com/h45-labs/ether/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/h45-labs/ether/actions/workflows/codeql.yml)
[![PyPI](https://img.shields.io/pypi/v/ether-core.svg)](https://pypi.org/project/ether-core/)
[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-ghcr.io-blue.svg)](https://github.com/h45-labs/ether/pkgs/container/ether)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Architecture: Headless Core](https://img.shields.io/badge/architecture-headless%20core-success)](https://github.com/h45-labs/ether/blob/main/docs/explanation/architecture.md)

*Ether operates as a deterministic process supervisor and reactive telemetry engine for cybersecurity operations—supervising CLI processes, normalizing streaming stdout/stderr into typed findings, and maintaining a live, event-sourced entity graph without UI bloat.*

*Read the manifesto: [The Substrate Beneath Security Tools](docs/blog/the-substrate.md) · Every public number is audited in the [claim ledger](docs/claims.md).*

</div>

---

## What is Ether?

Security tools (`nmap`, `nuclei`, `ffuf`, `gobuster`) emit unstructured terminal noise, exhaust LLM context windows, lack unified state, and expose agents to prompt injection. **Ether** solves this at the substrate level—supervising CLI processes as pure argument vectors, normalizing output into a deterministic SQLite WAL entity graph, and exposing it over CLI, Python SDK, and MCP:

- **Agent telemetry (MCP):** Graph changes and labeled untrusted output. See the [CLI and MCP inventory](docs/claims.md#cli-and-mcp-inventory) for interface differences.
- **Unified Attack Surface Graph:** Deterministic SHA-256 Primary Identity Keys (PIKs), cross-IP identity anchoring, and offline `sqlite-vec` search.
- **CI/CD Security Gates:** Headless `ether run` scans in pipelines with zero UI overhead.
- **Forensic Audit Trails:** Append-only SHA-256 hash-chained logs and AES-256-GCM encrypted session exports.

---

## Quickstart

```bash
pipx install ether-core
ether doctor
ether mcp --help
```

For full installation options (`uv`, PyPI, `./scripts/install_deps.sh`), all 4 usage interfaces (Headless CLI, MCP Server for Claude/Cursor, Python Async SDK, Docker), the 36-adapter arsenal, and verification commands, see the **[Ether User Manual](docs/USER_MANUAL.md)**.

---

## Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                   APPLICATIONS & AGENTS (Userland)                     │
│                                                                        │
│  [Autonomous AI Agents]        [CLI Operators]          [Custom SDK]   │
│  (Claude, Cursor, Swarms)    (Red-Teams / Scripts)    (Security Apps)  │
└────────────┬────────────────────────────┬───────────────────────┬──────┘
             │ (Model Context Protocol)   │ (Terminal CLI)        │ (Python)
             ▼                            ▼                       ▼
┌────────────────────────────────────────────────────────────────────────┐
│                    ETHER UNIFIED SYSTEM CALL RUNTIME                   │
├────────────────────────────────────────────────────────────────────────┤
│                           ETHER RUNTIME CORE                           │
│                                                                        │
│  ┌─────────────────────────┐  ┌─────────────────────────────────────┐  │
│  │ Process & Ring Governor │  │ Deterministic Reactive GraphStore   │  │
│  │ - Pure Argument Vectors │  │ - SHA-256 Primary Identity Keys     │  │
│  │ - 64KB Disk Spooler     │  │ - Idempotent Non-Destructive Upsert │  │
│  │ - 2MB Log Ring Buffer   │  │ - Temporal Decay & Identity Anchors │  │
│  │ - Secret Scrubbing      │  │ - Embedded Vector Memory (sqlite-vec)│ │
│  └─────────────────────────┘  └─────────────────────────────────────┘  │
│  ┌─────────────────────────┐  ┌─────────────────────────────────────┐  │
│  │ GatePolicy Enforcement  │  │ AI Telemetry & Injection Sandbox    │  │
│  │ - SAFE (SSRF/IMDS Def)  │  │ - Graph Deltas (not raw dumps)      │  │
│  │ - UNRESTRICTED Policy   │  │ - Neutralized Prompt Injection Bounds│ │
│  └─────────────────────────┘  └─────────────────────────────────────┘  │
│                                │                                       │
│                                ▼                                       │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │ Universal Device Driver Layer (Smart Adapters: tools/*)          │  │
│  │ - Tier A: In-Process Coroutines (http_probe, dnspython)          │  │
│  │ - Tier B: Binary Subprocesses (nmap, nuclei, ffuf, subfinder...) │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────┘
```

*For subsystem details, supervisory invariants, and ADRs, see the [Architecture Deep Dive](docs/explanation/architecture.md).*

---

## Documentation Hub (Diátaxis Framework)

Ether’s documentation is structured according to the **[Diátaxis Framework](https://diataxis.fr/)**:

- **[User Manual](docs/USER_MANUAL.md)** — Installation, CLI/MCP/SDK/Docker usage, 36-adapter arsenal, and testing gates
- **[Quickstart Tutorial](docs/tutorials/quickstart.md)** — Step-by-step first run
- **[Headless CLI Operations](docs/how-to/cli-usage.md)** · **[Agent Telemetry & MCP](docs/how-to/agent-telemetry-mcp.md)** · **[Authoring Tool Adapters](docs/how-to/author-adapters.md)**
- **[Architecture Deep Dive](docs/explanation/architecture.md)** · **[Database & Graph State](docs/explanation/database.md)** · **[Claim Ledger](docs/claims.md)**
- **[Schema Registry](docs/reference/schema-registry.md)** · **[Engineering Standards](docs/reference/engineering-standards.md)** · **[Master Roadmap](ROADMAP.md)**
- **[Contributing Guidelines](docs/CONTRIBUTING.md)** · **[Security Policy](docs/SECURITY.md)**

---

## License

Ether is released under the **MIT License**. See [LICENSE](https://github.com/h45-labs/ether/blob/main/LICENSE) for details.

## Brand & Trademark

The source code in this repository is open source under its respective license. The **h45 Labs** name, **Ether** name, logos, and visual marks are trademarks of **h45 Labs** (`h45sh.com`). Forks and derivative distributions may freely use and modify the code under the license terms, provided they rebrand and do not imply official endorsement by h45 Labs.
