<p align="center">
  <img src="assets/sentinel-logo.svg" alt="N0PERM SENTINEL logo" width="220">
</p>

<h1 align="center">N0PERM SENTINEL</h1>

<h3 align="center">AI-Powered Security Assessment Platform</h3>

<p align="center">
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-12261D.svg" alt="Python 3.11+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1E6B45.svg" alt="License: MIT"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-authorized%20assessment-A63D0A.svg" alt="Security: Authorized Assessment"></a>
  <a href="#mcp-client-setup"><img src="https://img.shields.io/badge/MCP-compatible-12261D.svg" alt="MCP Compatible"></a>
  <a href="docs/tool-catalogue.md"><img src="https://img.shields.io/badge/security%20tools-222-D95D14.svg" alt="Security Tools 222"></a>
  <a href="docs/AGENTS.md"><img src="https://img.shields.io/badge/AI%20agents-12-12261D.svg" alt="AI Agents 12"></a>
  <a href="#development"><img src="https://img.shields.io/badge/tests-1816%20passing-1E6B45.svg" alt="Tests 1816 passing"></a>
  <a href="requirements.txt"><img src="https://img.shields.io/badge/runtime%20dependencies-none-lightgrey.svg" alt="Dependencies: none"></a>
  <a href="https://github.com/bx1x0/n0perm-sentinel/stargazers"><img src="https://img.shields.io/github/stars/bx1x0/n0perm-sentinel?style=social" alt="GitHub Stars"></a>
</p>

<p align="center"><strong>Advanced AI-powered security assessment platform with 222 security tools and 12 specialist agents — strict authorization enforcement built in.</strong></p>

<p align="center">Owned &amp; developed by <a href="https://www.linkedin.com/in/sultanyousafzaii/">Sultan Salahuddin Ayubi</a> · <a href="https://n0perm.com">N0PERM</a></p>

<p align="center">
  📋 <a href="#whats-new">What's New</a> ·
  🏗️ <a href="#architecture">Architecture</a> ·
  🚀 <a href="#installation">Installation</a> ·
  🛠️ <a href="#features">Features</a> ·
  🤖 <a href="#ai-agents">AI Agents</a> ·
  📡 <a href="#api-reference">API Reference</a>
</p>

---

## Follow & Connect

- 💼 LinkedIn: [Sultan Salahuddin Ayubi](https://www.linkedin.com/in/sultanyousafzaii/)
- 🌐 Website: [n0perm.com](https://n0perm.com) — free cybersecurity learning and practice
- 🐙 GitHub: [bx1x0](https://github.com/bx1x0)

---

**MCP security automation platform with scope enforcement, typed tool
adapters, structured findings and reporting.** Built for N0PERM
([n0perm.com](https://n0perm.com)) — free cybersecurity learning and practice.

SENTINEL lets an AI agent (Claude, Cursor, VS Code Copilot, any MCP client)
run **authorized** security assessments through 222 typed tools, while a hard
scope gate ensures it can only touch assets you have declared in an
engagement scope file. Every execution is audit-logged; every result is a
structured, deduplicated finding with evidence — not a wall of raw text.

SENTINEL includes per-action intrusive approvals with operator
authentication, authorization subjects for every tool, mandatory DNS
validation, a centralized persistent rate-limit service, a
multi-provider LLM advisor (optional; rule-only without a key),
agent intelligence, OSV vulnerability intelligence, a tool
verification framework, and enterprise dashboard views. The
one-command `sentinel assess` flow is unchanged. Deliberate breaking
changes are listed in [SECURITY.md](SECURITY.md) and
[CHANGELOG.md](CHANGELOG.md).

> Authorized use only. See [SECURITY.md](SECURITY.md).

## Quickstart (one command)

```bash
pip install .
sentinel assess example.com
```

That's it. SENTINEL asks *"Do you own or have written permission to
test example.com? [y/N]"*, creates `scope.json` for you (apex +
wildcard + www), runs the orchestrator, and writes
`sentinel-report.md`. On Windows, if `sentinel` is not on your PATH,
use `python -m sentinel assess example.com`. Non-interactive:
`sentinel assess example.com --yes-i-am-authorized`. Bare `sentinel`
on a terminal opens a friendly menu.

The scope gate itself is unchanged: default deny-all, explicit
authorization, out-of-scope targets refused before execution. Manage
scope without editing JSON: `sentinel scope init|add|list|remove
<domain>`, plus `sentinel scope add-subject|remove-subject <field>
<value>` for non-host subjects (cloud accounts, usernames, local
artifacts, …). Execution commands auto-discover
`./scope.json` or `~/.sentinel/scope.json` when `--scope` is omitted
(`serve`/`dashboard` take an explicit `--scope`, else deny-all /
`$SENTINEL_SCOPE_FILE` for MCP).

## Features

### Why SENTINEL

Most AI-pentest wrappers build shell strings and dump raw output back to the
model. SENTINEL is engineered the other way:

- **Scope is a hard gate.** Default deny-all. Domains (exact/wildcard), IPs
  and CIDRs in a JSON scope file; out-of-scope targets are refused *before*
  execution and audit-logged. Bypass attempts (lookalike domains,
  `user@host` URLs, decimal IPs, homographs) are pinned in security tests.
- **No shell, ever.** External tools run as argv arrays with flag-injection
  validation, timeouts, output caps, scrubbed environment, process-group
  kill. Credential values are redacted from metadata; the audit log stores
  only an argv hash.
- **Typed adapters.** Every tool declares typed parameters (JSON Schema for
  MCP) and a parser that turns output into normalized findings with
  severity, evidence and references.
- **50 built-in tools work anywhere** — pure Python stdlib, zero install:
  DNS records, SPF/DKIM/DMARC email-auth check, TLS inspection, security
  headers, cookies, CORS, port scan, subdomain enumeration, JWT analyzer,
  hash identifier, password strength, and more.
- **172 external adapters** for the professional arsenal (nmap, nuclei,
  sqlmap, hydra, trivy, prowler, binwalk, semgrep, gitleaks, Impacket,
  BloodHound, aircrack-ng suite, lynis, …) with capability detection:
  missing tool = clean structured error, never a crash.
- **9 workflows**: `recon`, `web-assessment`, `web-hardening`,
  `api-security`, `email-impersonation-check`, `email-hardening`,
  `cloud-posture`, `container-posture`, `full-assessment`.
- **12-agent orchestration**: Recon, Network, Web, VulnIntel, Cloud, API,
  SourceCode, ConfigAudit, EvidenceValidation, RiskAnalysis, Reporting
  specialists + an Orchestrator that selects by objective and actual tool
  availability, branches on findings, never repeats failed actions, and
  consolidates a prioritized report. Hard step budget; intrusive tools
  need a per-action approval (below); an optional LLM may only reorder
  rule-approved options — it cannot approve, widen scope, or invent tools.
  It includes a shared assessment context: structured inter-agent messages,
  a cross-agent task board (no duplicate actions), evidence-aware
  delegation, failure-recovery policy, global budgets, and
  confidence/provenance propagation.
- **Central policy gate**: every caller (CLI, MCP, dashboard, agents,
  workflows) passes one decision point — known tool → authorization
  subjects/scope → risk/approval → rate limit → parameter safety —
  fail-closed and audit-logged. Tool output returned to LLM clients is
  sanitized and tagged as untrusted data (prompt-injection defense).
- **Per-action approvals**: intrusive tools require a persistent,
  single-use approval record bound by hash to the exact tool, subject,
  params and assessment, decided by an authenticated operator
  (`sentinel approvals list|show|approve|reject|add-operator`).
  `--approve-intrusive` is now an interactive per-operation prompt,
  never a blanket grant; the former global `SENTINEL_APPROVE_INTRUSIVE=1`
  approval is removed and ignored with a warning. MCP/dashboard calls
  without an approval create a pending record; the operator approves
  it and the client retries the exact call with `approval_id`.
- **Authorization subjects**: every one of the 222 tools declares
  what it acts on (domain/IP/CIDR/URL, cloud account/project,
  organization, username, email, repository, API endpoint, interface,
  local artifact); the concrete subject must be declared in the
  engagement scope or execution is denied — no unscoped external
  execution. Audit coverage with `sentinel authorization-subjects`
  ([docs/AUTHORIZATION-SUBJECTS.md](docs/AUTHORIZATION-SUBJECTS.md)).
- **Mandatory DNS validation**: every network target is resolved
  twice and every answer validated before execution; private/
  metadata/reserved answers are blocked unless explicitly scoped,
  built-in HTTP/TLS connects to pinned IPs with redirect
  re-validation. `--dns-guard` / `SENTINEL_DNS_GUARD` are legacy
  no-ops — validation cannot be disabled. External binaries still
  re-resolve themselves; the residual TOCTOU risk is documented in
  [SECURITY.md](SECURITY.md).
- **Centralized rate limiting**: one persistent SQLite-backed
  service enforces per-target/per-tool/per-assessment/global token
  budgets, total budgets, cooldowns and concurrency leases on every
  pathway. No disable switch; configure via scope-file `rate_limits`
  or `SENTINEL_RATE_LIMIT_*` env vars
  ([docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
- **Multi-provider LLM advisor (optional)**: OpenAI, Anthropic,
  Gemini, Groq, OpenRouter, Ollama and custom OpenAI-compatible
  endpoints, with fallback chains, separate orchestrator/specialist
  models, usage/budget/cost accounting and masked key handling.
  `sentinel llm list|status|test`; `--llm` opts agents in. No key =
  rule-only/MCP-only mode, exactly as before. See
  [docs/LLM-CONFIGURATION.md](docs/LLM-CONFIGURATION.md).
- **Tool verification**: `sentinel verify-tools` records an honest
  per-tool status — Implemented / Fixture-tested /
  Real-binary-verified (safe localhost probes only; absent binaries
  cap at Fixture-tested). Matrix:
  [docs/VERIFICATION-MATRIX.md](docs/VERIFICATION-MATRIX.md).
- **Vulnerability intelligence**: CVE/CWE/OSV extraction, CVSS v3.1
  scoring, EPSS + CISA KEV + NVD + OSV clients with local cache
  (offline by default; `--online` for live lookups), alias-aware
  dedupe/correlation, confirmed-vs-suspected confidence,
  false-positive indicators, contextual risk score, remediation
  priority, finding lifecycle with audit history.
- **Plugin system**: third-party adapters from a directory with strict
  manifest validation (traversal, duplicates, network-permission ceiling).
- **Local dashboard**: token-authenticated web UI (catalogue, run tools /
  workflows, findings, report downloads) plus enterprise views at
  `/enterprise` — approvals, LLM provider status (masked), verification
  status, rate-limit/budget monitoring, assessment history, vuln-intel
  and remediation tracking. Localhost by default; approving in the
  dashboard records an operator decision and never executes a tool.
- **Read-only cloud adapters**: kubectl/aws/gcloud/az/pacu and DB clients
  enforce verb/query allowlists in code — destructive operations cannot
  be expressed.
- **Evidence store + reporting**: SQLite findings/audit; JSON, Markdown,
  HTML (N0PERM identity), SARIF 2.1.0, CSV, PDF, executive summary and
  consultancy-grade reports (risk prioritization, remediation library,
  OWASP/CIS/NIST mapping aid, timeline, assessment comparison).
- **Hardening**: centralized rate limiting (above), TTL result cache,
  concurrent pool with scope re-check, config profiles
  (stealth/standard/aggressive).
- **Tested like it matters**: 1,816 tests — unit, per-adapter contract
  (argv + injection + parser fixtures), integration against local lab
  servers, fake-binary end-to-end, MCP protocol round trips, security
  tests. See `docs/ARCHITECTURE.md`.

## Installation

Python 3.11+. Runtime dependencies: **none** (stdlib only).

```bash
git clone <your-repo-url> n0perm-sentinel
cd n0perm-sentinel
pip install .            # provides the `sentinel` command
# or run without installing:
python3 -m sentinel.cli list-tools
```

External tools are optional and detected at runtime:

```bash
sentinel check-capabilities
```

On Kali, most adapters light up immediately. Built-ins always work.

## Scope file (auto-created; manual format reference)

```json
{
  "engagement": "Q3 assessment - example.com",
  "domains": ["example.com", "*.example.com"],
  "ips": ["203.0.113.10"],
  "cidrs": ["198.51.100.0/28"],
  "allow_localhost": false
}
```

`example.com` matches the apex only; `*.example.com` matches apex +
subdomains. Localhost is denied unless `allow_localhost` is true or listed
explicitly. Non-host subjects are declared with extra fields
(`cloud_accounts`, `cloud_projects`, `organizations`, `usernames`,
`emails`, `repositories`, `interfaces`, `local_artifacts`, `urls`,
`api_endpoints`) and an optional `rate_limits` object — see
`examples/scope.example.json` and
[docs/CONFIGURATION.md](docs/CONFIGURATION.md). Legacy host-only scope
files keep working for host-subject tools.

## CLI

```bash
sentinel list-tools [--category web] [--json]
sentinel check-capabilities
sentinel analyze https://example.com/login
sentinel assess example.com            # confirm -> scope -> assess -> report
sentinel scope list                     # no manual JSON, ever
sentinel run email_auth_check --target example.com   # scope auto-discovered
sentinel run nmap --target example.com --param ports=80,443 --scope scope.json --db evidence.db
sentinel workflow web-assessment --target https://example.com --scope scope.json --db evidence.db
sentinel report --db evidence.db --format html --out report.html
sentinel report --db evidence.db --format sarif --out report.sarif
sentinel agent web --target https://example.com --scope scope.json --db evidence.db
sentinel orchestrate --objective "web and API assessment" --target https://example.com --scope scope.json --db evidence.db
sentinel health                     # missing / broken / outdated tools
sentinel verify-tools               # Implemented/Fixture-tested/Real-binary-verified
sentinel verify-tools --matrix docs/VERIFICATION-MATRIX.md
sentinel authorization-subjects     # every tool's subjects (exit 1 if any missing)
sentinel approvals add-operator alice        # register operator (token shown once)
sentinel approvals list --status pending     # operator token required
sentinel approvals approve <id>              # approve one exact operation
sentinel llm list                   # providers + masked key state
sentinel llm status                 # selection, roles, fallback, budgets
sentinel llm test --all             # connection test (no token spend)
sentinel orchestrate --objective "web assessment" --target https://example.com --llm
sentinel intel enrich --db evidence.db            # cache-only enrichment
sentinel intel enrich --db evidence.db --online   # live NVD/EPSS/KEV/OSV
sentinel report --db evidence.db --format consultancy-html --out report.html
sentinel dashboard --scope scope.json --db evidence.db   # http://127.0.0.1:8765
sentinel list-tools --plugins examples/plugins
sentinel serve --scope scope.json        # MCP server on stdio
```

## MCP client setup

Claude Desktop (`claude_desktop_config.json`), Cursor and VS Code use the
same shape — a ready-to-copy example ships as
[`sentinel-mcp.json`](sentinel-mcp.json):

```json
{
  "mcpServers": {
    "n0perm-sentinel": {
      "command": "sentinel",
      "args": ["serve", "--scope", "/absolute/path/to/scope.json"]
    }
  }
}
```

Without `--scope`, set `SENTINEL_SCOPE_FILE`. With neither, the server is
deny-all for network tools (offline analyzers still work) — safe by default.
Intrusive tools over MCP/dashboard need a per-action approval: the call
creates a pending approval and returns its ID plus operator instructions;
the operator runs `sentinel approvals approve <id>` and the client retries
the exact same call with `approval_id` in the arguments, which executes
exactly once. The former global `SENTINEL_APPROVE_INTRUSIVE=1` approval no
longer approves anything (ignored with a stderr warning), and DNS
validation is mandatory (`SENTINEL_DNS_GUARD` is a legacy no-op). Tool
evidence returned to the client is sanitized and flagged
`evidence_untrusted`. Full environment-variable table:
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

The agent sees every tool with a typed input schema, plus three meta tools:
`sentinel_capabilities`, `sentinel_analyze_target`, `sentinel_run_workflow`.

## Tool catalogue

222 tools: 50 built-in + 172 external.
By category: active-directory 13, api 6, binary 11, cloud 24, compliance 8, crypto 3, database 6, dns 6, email 5, forensics 14, mobile 7, network 30, osint 14, password 11, sast 4, stego 8, web 45, wireless 7.
Full generated catalogue: [docs/tool-catalogue.md](docs/tool-catalogue.md).
Per-tool verification status:
[docs/VERIFICATION-MATRIX.md](docs/VERIFICATION-MATRIX.md);
authorization subjects:
[docs/AUTHORIZATION-SUBJECTS.md](docs/AUTHORIZATION-SUBJECTS.md).

## What's New

SENTINEL includes per-action intrusive approvals with operator authentication,
authorization subjects for every tool, mandatory DNS validation, a
centralized persistent rate-limit service, a multi-provider LLM advisor
(optional; rule-only without a key), agent intelligence, OSV vulnerability
intelligence, a tool verification framework, and enterprise dashboard
views. Full history: [CHANGELOG.md](CHANGELOG.md).

## Architecture

AI thinks. SENTINEL's policy engine decides. Authorized execution follows.
Every caller — CLI, MCP, dashboard, agents, workflows — passes one central
policy gate: known tool → authorization subjects/scope → risk/approval →
rate limit → parameter safety, fail-closed and audit-logged. Full design:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## AI Agents

12 agents: Recon, Network, Web, VulnIntel, Cloud, API, SourceCode,
ConfigAudit, EvidenceValidation, RiskAnalysis and Reporting specialists,
coordinated by an Orchestrator that selects by objective and actual tool
availability, branches on findings, and never repeats failed actions. An
optional LLM (OpenAI, Anthropic, Gemini, Groq, OpenRouter, Ollama, custom)
may only reorder rule-approved options — it cannot approve, widen scope,
or invent tools. Details: [docs/AGENTS.md](docs/AGENTS.md) ·
[docs/LLM-CONFIGURATION.md](docs/LLM-CONFIGURATION.md).

## API Reference

CLI, MCP tools, dashboard endpoints and configuration are documented in
[docs/API.md](docs/API.md) and
[docs/CONFIGURATION.md](docs/CONFIGURATION.md). MCP client setup:
[below](#mcp-client-setup) · ready-to-copy config:
[`sentinel-mcp.json`](sentinel-mcp.json).

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install pytest coverage
.venv/bin/python -m coverage run -m pytest tests -q
.venv/bin/python -m coverage report
```

Note: `.github/workflows/ci.yml` is included; if you push via an integration
without workflow permission, add that file through the GitHub web UI or
local git.

## Connect

- 💼 LinkedIn: [Sultan Salahuddin Ayubi](https://www.linkedin.com/in/sultanyousafzaii/)
- 🌐 [n0perm.com](https://n0perm.com)

## License

MIT — see [LICENSE](LICENSE).
