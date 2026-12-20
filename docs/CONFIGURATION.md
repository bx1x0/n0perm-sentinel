# Configuration

## Scope file (required for network tools)

```json
{"engagement": "Q3 assessment", "domains": ["example.com", "*.example.com"],
 "ips": ["203.0.113.10"], "cidrs": ["198.51.100.0/28"],
 "allow_localhost": false}
```

Default deny-all. `example.com` = apex only; `*.example.com` = apex +
subdomains. Examples in `examples/`.

## Environment variables (complete)

Scope, approvals, operator auth:

| Variable | Effect |
|---|---|
| `SENTINEL_SCOPE_FILE` | Scope file when `--scope` absent (discovery: `--scope` > this > `./scope.json` > `~/.sentinel/scope.json`) |
| `SENTINEL_APPROVAL_DB` | Approvals SQLite DB (default: evidence DB via `--db`, else `~/.sentinel/approvals.db`) |
| `SENTINEL_APPROVAL_TTL_SECONDS` | Approval record TTL (default 900) |
| `SENTINEL_OPERATOR_TOKEN` | Operator token presented for approval decisions (or `--operator-token`) |
| `SENTINEL_OPERATOR_TOKEN_HASH` | Out-of-band operator provisioning: salted PBKDF2 hash of the token |
| `SENTINEL_OPERATOR_ID` | Operator identity for the out-of-band hash (default `operator`) |
| `SENTINEL_APPROVE_INTRUSIVE` | **Removed.** No longer approves anything; entrypoints warn if set |
| `SENTINEL_DNS_GUARD` | **Legacy no-op.** DNS validation is mandatory and cannot be disabled |

Rate limits (defaults in the Rate limits section below; invalid
values fail loudly, there is no disable switch):

| Variable | Effect |
|---|---|
| `SENTINEL_RATE_LIMIT_DB` | Persistent rate-limit SQLite DB (default `~/.sentinel/rate-limit.db` for entrypoints) |
| `SENTINEL_RATE_LIMIT_PER_TARGET_PER_MINUTE` | Per-target token budget/min |
| `SENTINEL_RATE_LIMIT_PER_TOOL_PER_MINUTE` | Per-tool token budget/min |
| `SENTINEL_RATE_LIMIT_PER_ASSESSMENT_PER_MINUTE` | Per-assessment token budget/min |
| `SENTINEL_RATE_LIMIT_GLOBAL_PER_MINUTE` | Global token budget/min |
| `SENTINEL_RATE_LIMIT_PER_TARGET_CONCURRENCY` | Per-target concurrency leases |
| `SENTINEL_RATE_LIMIT_PER_TOOL_CONCURRENCY` | Per-tool concurrency leases |
| `SENTINEL_RATE_LIMIT_PER_ASSESSMENT_CONCURRENCY` | Per-assessment concurrency leases |
| `SENTINEL_RATE_LIMIT_GLOBAL_CONCURRENCY` | Global concurrency leases |
| `SENTINEL_RATE_LIMIT_COOLDOWN_SECONDS` | Cooldown after a rate/budget denial |
| `SENTINEL_RATE_LIMIT_LEASE_TTL_SECONDS` | Concurrency lease expiry |
| `SENTINEL_RATE_LIMIT_PER_TARGET_TOTAL_BUDGET` | Per-target total budget (never refills) |
| `SENTINEL_RATE_LIMIT_PER_TOOL_TOTAL_BUDGET` | Per-tool total budget |
| `SENTINEL_RATE_LIMIT_PER_ASSESSMENT_TOTAL_BUDGET` | Per-assessment total budget |
| `SENTINEL_RATE_LIMIT_GLOBAL_TOTAL_BUDGET` | Global total budget |

LLM (full detail in [LLM-CONFIGURATION.md](LLM-CONFIGURATION.md)):
`SENTINEL_LLM_ENABLED`, `SENTINEL_LLM_CONFIG`,
`SENTINEL_LLM_PROVIDER`, `SENTINEL_LLM_MODEL`,
`SENTINEL_LLM_BASE_URL`, `SENTINEL_LLM_FALLBACK`,
`SENTINEL_LLM_ORCHESTRATOR_PROVIDER`/`_MODEL`/`_BASE_URL`,
`SENTINEL_LLM_SPECIALIST_PROVIDER`/`_MODEL`/`_BASE_URL`,
`SENTINEL_LLM_<PROVIDER>_MODEL`/`_BASE_URL`/`_API_KEY`,
`SENTINEL_LLM_TIMEOUT`, `SENTINEL_LLM_HEALTH_TIMEOUT`,
`SENTINEL_LLM_MAX_RETRIES`, `SENTINEL_LLM_RETRY_BASE_DELAY`,
`SENTINEL_LLM_MAX_OUTPUT_TOKENS`, `SENTINEL_LLM_MAX_REQUESTS`,
`SENTINEL_LLM_MAX_TOKENS`, `SENTINEL_LLM_MAX_COST_USD`, plus provider
keys `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` /
`GOOGLE_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`,
`OLLAMA_API_KEY` (optional), `SENTINEL_LLM_CUSTOM_API_KEY` /
`CUSTOM_LLM_API_KEY` (optional).

Intel: `NVD_API_KEY` — optional NVD API key for
`intel enrich --online` (sent as a header, never logged/cached).

CLI equivalents: `--approve-intrusive` (interactive per-operation
prompt), `--approval-id`, `--assessment-id`, `--dns-guard` (legacy
no-op), `--llm` / `--llm-config`, `--online`, `--cache-dir`,
`--plugins DIR`, `--db evidence.db`, `--budget N`.
Intel enrichment is cache-only/offline unless `--online` is given.

## Authorization subjects

Every tool declares the subject type(s) it acts on (domain, IP, CIDR,
URL, cloud account/project, organization, username, email, repository,
API endpoint, interface, local artifact); the concrete subject must be
declared in the engagement scope file (`cloud_accounts`,
`cloud_projects`, `organizations`, `usernames`, `emails`,
`repositories`, `interfaces`, `local_artifacts`, `urls`,
`api_endpoints`, plus legacy `domains`/`ips`/`cidrs`). Undeclared or
missing subjects are denied; there is no unscoped external execution.
`sentinel assess <domain>` auto-declares the target's domain/URL/API
subjects and the current directory as a local artifact. Manage entries
with `sentinel scope add-subject <field> <value>`; audit coverage with
`sentinel authorization-subjects` (see
[AUTHORIZATION-SUBJECTS.md](AUTHORIZATION-SUBJECTS.md)).

## Rate limits

Defaults (whole tool runs; burst = per-minute budget, continuous
refill): per-target 300/min, per-tool 300/min, per-assessment
1000/min, global 2000/min; concurrency per-target 8, per-tool 8,
per-assessment 16, global 32; cooldown 5s; lease TTL 600s; total
budgets unset (unlimited) unless configured.

A centralized SQLite-backed service enforces per-target, per-tool,
per-assessment and global token budgets, optional total budgets,
cooldowns and concurrency leases on every pathway (CLI/MCP/dashboard/
agents/workflows). Entrypoints share the persistent DB at
`~/.sentinel/rate-limit.db`. Configure via a `rate_limits` object in
the scope file (e.g. `{"per_target_per_minute": 60,
"cooldown_seconds": 30, "global_concurrency": 8}`) or environment:
`SENTINEL_RATE_LIMIT_DB`, `SENTINEL_RATE_LIMIT_PER_TARGET_PER_MINUTE`,
`SENTINEL_RATE_LIMIT_PER_TOOL_PER_MINUTE`,
`SENTINEL_RATE_LIMIT_PER_ASSESSMENT_PER_MINUTE`,
`SENTINEL_RATE_LIMIT_GLOBAL_PER_MINUTE`,
`SENTINEL_RATE_LIMIT_*_CONCURRENCY`,
`SENTINEL_RATE_LIMIT_COOLDOWN_SECONDS`,
`SENTINEL_RATE_LIMIT_LEASE_TTL_SECONDS`,
`SENTINEL_RATE_LIMIT_*_TOTAL_BUDGET`. Invalid values fail loudly;
there is no disable switch. Denials are structured
(`code`/`dimension`/`key`/`limit`/`retry_after_seconds`) and audited
in the rate-limit DB.
