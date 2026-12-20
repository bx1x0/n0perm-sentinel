# SENTINEL Architecture

```
MCP client (Claude/Cursor/VS Code)        CLI (sentinel ...)
        |  stdio JSON-RPC 2.0                    |
        v                                        v
  sentinel/mcp/server.py                  sentinel/cli.py
        \                                        /
         v                                      v
              sentinel/workflows  (pipelines, analyze_target)
                        |
                        v
              sentinel/core/registry.py
   POLICY GATE: known tool -> subjects/scope -> approval ->
   rate limit -> param safety -> DNS validation -> capability
                        |
          +-------------+--------------+
          v                            v
  BuiltinAdapter.run_local     ExternalAdapter.build_argv
  (pure Python stdlib)               |
                               core/executor.py
                        argv-only, timeout, output cap,
                        env scrub, process-group kill
                                     |
                               adapter.parse()
          +-------------+--------------+
                        v
              Finding[] (normalized, severity, evidence)
                        |
              core/store.py (SQLite evidence + audit)
                        |
              sentinel/reporting (JSON / Markdown / HTML)
```

## Core invariants

1. **Default deny.** No scope file = no network tool runs. The registry
   checks scope before any adapter code executes; refusals are audit-logged.
2. **argv only.** `Executor.run` rejects string commands. Adapters validate
   targets with `safe_target` (leading-dash / metacharacter rejection) and
   place every user value in a single argv element. Option-like params are
   enums or charset-validated; rates/threads/depth are clamped.
3. **Never raise across the registry boundary.** Unknown tool, bad params,
   out-of-scope, missing binary, adapter crash, timeout — all become
   structured `ToolResult(ok=False, error=...)`.
4. **Evidence, not text.** Findings carry tool, target, severity, evidence
   snippet and a dedupe fingerprint; stored in SQLite with an audit row per
   execution (argv SHA-256 only, credentials redacted from metadata).
5. **Parsers never crash.** Empty/garbage/binary output yields `[]` or an
   info finding. Findings per run are capped.

## Adapter contract

```python
class MyAdapter(ExternalAdapter):       # or BuiltinAdapter
    spec = ToolSpec(name="mytool", category="web", description="...",
                    kind="external", binary="mytool", network=True,
                    target_param="target",
                    params=[ParamSpec("target", required=True), ...])
    def build_argv(self, params): ...   # validated argv, binary optional
    def parse(self, output, params): ...# -> list[Finding]
```

Built-ins implement `run_local(ctx, params) -> list[Finding]` instead.
Register the class in its module's `*_ADAPTER_CLASSES` list; aggregation is
in `sentinel/adapters/__init__.py`.

## MCP protocol

Hand-implemented stdio JSON-RPC (no SDK dependency): `initialize`
(protocol `2024-11-05`), `ping`, `tools/list` (registry tools with
ParamSpec-derived JSON Schema + 3 meta tools), `tools/call`, notifications
silent, `-32601/-32600/-32700/-32602` errors. Verified by subprocess
round-trip tests.

## Testing strategy

- **Unit**: scope matrix, executor, registry, store, reporting, workflows.
- **Contract**: every external adapter — exact argv, flag-injection
  rejection, parser vs realistic fixture, parser vs garbage.
- **Integration**: built-ins vs local HTTP/TLS/TCP/DNS lab servers on
  127.0.0.1; external adapters vs fake binaries on PATH; MCP subprocess;
  workflow vs local lab. No external network in tests, ever.
- **Security**: scope bypass attempts, argv injection, output flood cap,
  timeout grandchild kill, env scrubbing, credential redaction.
- Coverage measured with branch coverage; reported honestly in README/CI.

## Known limits

- External adapters are proven against fixtures + fake binaries in CI;
  per-tool status is recorded honestly by `sentinel verify-tools`
  (Implemented / Fixture-tested / Real-binary-verified; see
  `docs/VERIFICATION-MATRIX.md`). Parser fixtures track common output
  formats; tool version changes may need parser updates.
- External binaries re-resolve hostnames themselves after SENTINEL's
  mandatory DNS preflight; the residual TOCTOU risk is documented in
  SECURITY.md (built-ins connect to pinned IPs and do not re-resolve).
- DNS built-ins use a hand-rolled wire client (UDP with TCP fallback).

## Tool ecosystem and agent additions

- **Adapter packs**: forensics, mobile, stego, API, database, cloud-native
  (read-only allowlisted kubectl/aws/gcloud/az/pacu), OSINT/password
  extensions, and 27 new pure-Python built-ins (web-hardening/dns-email/protocols).
  Registry: 178 tools (49 built-in + 129 external).
- **Agents** (`sentinel/agents/`): deterministic plan→execute→observe loop
  over the registry; specialist profiles; hard step budget; intrusive
  tools gated behind an approval callback (exact-True only); findings
  graph + rule-based attack-chain recommender; optional LLM ranking that
  can only reorder recommendations.
- **Plugins** (`sentinel/plugins.py`): directory-loaded adapters with
  strict manifest validation and atomic registration.
- **Dashboard** (`sentinel/dashboard/`): stdlib HTTP, token auth on every
  route, catalogue/run/workflow/findings/report endpoints.
- **Reporting+** (`sentinel/reporting/extra.py`): SARIF 2.1.0, CSV
  (formula-injection guarded), hand-rolled PDF 1.4, executive summary.
- **Hardening** (`sentinel/core/{ratelimit,cache,pool,profiles}.py`):
  per-target token bucket, TTL cache, concurrent pool with in-worker
  scope re-check, validated config profiles.

## Orchestration and intelligence additions

- **Central policy gate** (`sentinel/core/policy.py`): `registry.run_tool`
  runs one `PolicyEngine.decision` — known tool → scope → risk/approval →
  rate limit → parameter safety — for every caller. Risk classes:
  passive/active/intrusive (canonical sets in policy.py). Entrypoint
  contexts (CLI/MCP/dashboard) set `require_approval=True`; library
  default preserves library behavior (scope always enforced).
- **DNS guard** (`core/dns_guard.py`, mandatory): resolve + validate every answer against
  scope/private/metadata ranges, pin, recheck.
- **Untrusted output** (`core/untrusted.py`): sanitization/tagging of
  tool output before LLM consumption; wired into MCP results.
- **Health** (`core/health.py`, `sentinel health`): installed/version/
  missing/broken/outdated across the registry.
- **Adapters**: 222 tools (50 built-in + 172 external). New packs:
  sast, compliance, AD, wireless, network+, web (netcat/wapiti/
  ssh-audit/sslscan/burp-REST). Adapter metadata class attributes
  (os_support, risk_class, auth_requirement, timeout_seconds,
  version_args) on new adapters.
- **Agents**: `agents/specialists.py` (11 specialists) +
  `agents/orchestrator.py` (Orchestrator) over the profile AssessmentAgent;
  execution only via `registry.run_tool`.
- **Intel** (`sentinel/intel/`): enrichment engine, NVD/EPSS/KEV clients
  (cache, rate limits, offline default), CVSS v3.1 calculator, lifecycle
  store.
- **Dashboard/reporting**: progress/agents/history/risk/assets/compare/
  audit/health/config APIs, SSE events, finding lifecycle;
  `reporting/consultancy.py` consultancy reports + comparison.
- Capability/verification matrix: `docs/VERIFICATION-MATRIX.md`.

## Security governance additions

- **Policy gate order** (`core/policy.py`): known tool →
  authorization subjects/scope → risk/approval → rate limit → param
  safety, fail-closed, every decision audit-logged exactly once; an
  audit failure on an allowed decision downgrades it to deny. The
  registry then runs mandatory DNS validation before capability check
  and execution, and releases the rate-limit lease afterwards.
- **Per-action approvals + operator auth** (`core/approvals.py`):
  persistent single-use records bound by canonical SHA-256
  (tool + subject + params + assessment), statuses
  pending/approved/rejected/expired/consumed, expiry enforced on
  access, transitions audit-logged in the same transaction. Operator
  tokens are salted PBKDF2-HMAC-SHA256 hashes, never stored in
  plaintext. CLI `--approve-intrusive` prompts per exact operation;
  MCP/dashboard create pending records for operator decision and
  exact-operation retry with `approval_id`. The former global
  `SENTINEL_APPROVE_INTRUSIVE` approval is removed (warned, ignored).
  Library contexts without an `approval_store` keep the legacy
  exact-`True` callback contract (documented in `core/context.py`).
- **Authorization subjects** (`core/subjects.py`, `core/scope.py`):
  all 222 tools declare subject bindings (domain/IP/CIDR/URL, cloud
  account/project, organization, username, email, repository, API
  endpoint, interface, local artifact, inline); the policy gate
  extracts concrete values from params and checks them against
  engagement scope fields. No definition/value/declaration = deny.
  `sentinel authorization-subjects [--markdown]` reports coverage;
  `docs/AUTHORIZATION-SUBJECTS.md` is its generated output.
- **Rate limiting** (`core/ratelimit.py`): centralized SQLite-backed
  service — per-target/tool/assessment/global token buckets, optional
  total budgets, cooldowns, concurrency leases with TTL expiry,
  structured denials, append-only audit. Entrypoints share
  `~/.sentinel/rate-limit.db` (or `$SENTINEL_RATE_LIMIT_DB`) across
  processes with `BEGIN IMMEDIATE` atomicity; a bare library context
  gets an in-memory service. Config: `RateLimitConfig`, scope-file
  `rate_limits`, `SENTINEL_RATE_LIMIT_*` env; invalid values raise.
- **Mandatory DNS/outbound protection** (`core/dns_guard.py`): two
  compared resolutions, every answer validated (private/loopback/
  link-local/CGNAT/reserved/documentation/benchmarking/multicast/
  metadata blocked unless explicitly scoped; embedded-IPv4 forms
  classified by the embedded address; CIDR targets checked at both
  ends). Built-in HTTP/TLS and net2 probes connect to validated
  pinned IPs (Host/SNI from the original hostname, certificate
  verification on; pins cached 120s per context), every redirect hop
  is re-validated, and `tls_inspect`'s unverified reconnect is
  explicit certificate inspection only. `--dns-guard` /
  `SENTINEL_DNS_GUARD` are legacy no-ops. External binaries get the
  same preflight but re-resolve themselves — residual TOCTOU is
  documented in SECURITY.md, not claimed fixed.
- **LLM advisor** (`sentinel/llm/`): provider catalogue + wire formats
  (`providers.py`: OpenAI, Anthropic, Gemini, Groq, OpenRouter,
  Ollama, custom OpenAI-compatible; keys in headers only, no
  redirects, loopback-only plain HTTP), env + JSON config with
  precedence and separate orchestrator/specialist roles
  (`config.py`), client with retries/fallback, pre-attempt budget
  checks (requests/tokens/cost), usage accounting and a documented
  price table with unknown prices reported as `null`, never invented
  (`client.py`, `pricing.py`). Advisory only: it may reorder
  rule-approved options; untrusted content is sanitized and wrapped
  (`core/untrusted.py`). No provider configured = rule-only mode.
  CLI: `sentinel llm list|status|test`; agents opt in with `--llm`.
  See `docs/LLM-CONFIGURATION.md`.
- **Agent intelligence** (`agents/intelligence.py`): one shared
  assessment context per run — structured secret-redacted messages,
  cross-agent task board (identical actions claimed once),
  evidence-aware planning/delegation from a fixed rule table,
  context-aware tool scoring, execution-history awareness,
  deterministic failure recovery (scope refusal stops the branch,
  approval denial skips without re-asking, intrusive never
  auto-retried), global budgets that only shrink, correlation, and
  confidence/provenance propagation. Execution still goes only
  through `registry.run_tool`.
- **Intel** (`sentinel/intel/`): OSV client/enrichment joins
  NVD/EPSS/KEV (injectable fetchers, JSON disk cache with TTL,
  per-client rate limits, env-only API keys, offline/cache-only by
  default). OSV is queried by id and exact package@version; alias
  sets union CVE/GHSA reports of the same flaw; fixed versions drive
  remediation actions. Unknown stays unknown (`kev.known=false`),
  never "not listed".
- **Verification framework** (`core/verification.py`,
  `sentinel verify-tools`): honest Implemented / Fixture-tested /
  Real-binary-verified tiers with safe localhost/fixture probes only;
  absent binaries and mock/fake-binary evidence cap at
  Fixture-tested; no production-verified tier. Records persist as
  JSON (append-only, atomic; status re-derived on load so hand-edited
  claims are downgraded) and render `docs/VERIFICATION-MATRIX.md`.
- **Dashboard enterprise** (`dashboard/enterprise.py`): `/enterprise`
  plus `/api/approvals`, `/api/llm/providers` (masked, never keys),
  `/api/verification`, `/api/ratelimit`, `/api/assessments`,
  `/api/intel`, `/api/remediation`, `/api/agents/monitoring`, all
  token-authenticated. Approving records an operator decision and
  never executes a tool; execution still consumes a per-action
  approval at the policy gate.
