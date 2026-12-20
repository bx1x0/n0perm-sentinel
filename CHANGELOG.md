# Changelog

## Security governance — 2026-12-20

Security-governance update. The one-command `sentinel assess` flow and
the 222-tool catalogue (50 built-in + 172 external) are preserved.

### Deliberate breaking changes

- **Global intrusive approval removed.** `SENTINEL_APPROVE_INTRUSIVE=1`
  no longer approves anything (entrypoints warn if set);
  `--approve-intrusive` is now an interactive prompt per exact
  operation, never a blanket grant.
- **Mandatory DNS validation.** `--dns-guard` / `SENTINEL_DNS_GUARD`
  are legacy no-ops; validation cannot be disabled.
- **Authorization subjects required.** Tools whose subject is not
  declared in the engagement scope are denied, including
  cloud/OSINT/interface/local-artifact tools that previously ran on
  engagement discipline alone.
- **Rate limiting always on**, with no disable switch.

### Added / changed

- **Per-action approvals + operator authentication**
  (`sentinel approvals list|show|approve|reject|add-operator`):
  persistent single-use records bound by canonical hash to the exact
  tool/subject/params/assessment, expiry, replay and
  binding-mismatch denial, full audit trail; operator tokens stored
  as salted PBKDF2 hashes. MCP/dashboard intrusive calls create a
  pending approval for operator decision and exact-operation retry
  with `approval_id`.
- **Authorization subjects for all 222 tools**
  (`sentinel authorization-subjects`, `sentinel scope
  add-subject|remove-subject`): domain/IP/CIDR/URL, cloud
  account/project, organization, username, email, repository, API
  endpoint, interface, local artifact (+ offline inline analyzers).
- **Centralized persistent rate limiting**: per-target/tool/
  assessment/global token budgets, total budgets, cooldowns,
  concurrency leases, structured denials and audit, shared across
  processes; scope-file `rate_limits` + `SENTINEL_RATE_LIMIT_*` config.
- **Mandatory DNS/outbound protection**: two compared resolutions,
  private/metadata/reserved/mixed/changed answers blocked unless
  explicitly scoped, embedded-IPv4 classification, built-in HTTP/TLS
  pinned-IP connections with redirect re-validation and explicit
  certificate-inspection mode; external-binary residual TOCTOU
  documented in SECURITY.md.
- **Tool verification framework** (`sentinel verify-tools`): honest
  Implemented / Fixture-tested / Real-binary-verified statuses, safe
  localhost probes, persisted records, generated
  `docs/VERIFICATION-MATRIX.md`. Absent binaries cap at
  Fixture-tested; there is no production-verified tier.
- **Multi-provider LLM advisor** (`sentinel llm list|status|test`,
  `--llm` opt-in): OpenAI, Anthropic, Gemini, Groq, OpenRouter,
  Ollama and custom OpenAI-compatible providers; fallback chains,
  separate orchestrator/specialist models, retries, usage/budget/cost
  accounting (unknown prices reported as null), masked key handling,
  prompt-injection defenses. No key = rule-only/MCP-only mode.
  Docs: `docs/LLM-CONFIGURATION.md` (consolidates the former
  `docs/LLM.md`).
- **Agent intelligence**: shared assessment context, structured
  messages, cross-agent task board/duplicate prevention,
  evidence-aware delegation, failure-recovery policy, global budgets,
  confidence/provenance propagation.
- **Vulnerability intelligence**: OSV client/enrichment joins
  NVD/EPSS/KEV (offline/cache-only by default, `--online` for live),
  alias-aware dedupe, fixed-version remediation actions.
- **Dashboard enterprise views** (`/enterprise`): approvals, LLM
  provider status (masked), verification status, rate-limit/budget
  monitoring, assessment history, vuln-intel and remediation
  tracking APIs. Approving never executes a tool by itself.
- Docs: README, ARCHITECTURE, SECURITY, API, CONFIGURATION (complete
  environment-variable table), DEPLOYMENT, TROUBLESHOOTING, DEVELOPER
  updated; `--dns-guard` help text now states it is a legacy
  no-op.
- Tests: 1,816 passed (unit/contract/integration/security), localhost only.

## One-command UX — 2026-12-20

UX update: keep the security gate, remove the friction.

- **`sentinel assess <domain>`** — one command. If no scope file
  exists (or the target is not in it), asks "Do you own or have
  written permission to test <domain>? [y/N]", auto-creates
  `scope.json` (apex + wildcard + www), runs the orchestrator (or
  `--workflow <name>`), writes `sentinel-report.md` + evidence DB.
  `--yes-i-am-authorized` for non-interactive use; refusal tests
  nothing and creates nothing.
- **Scope auto-discovery**: `run`/`workflow`/`agent`/`orchestrate`
  find `./scope.json` or `~/.sentinel/scope.json` when `--scope` is
  omitted; missing scope gives a friendly error with the exact fix
  command.
- **`sentinel scope init|add|list|remove`** — no manual JSON ever.
- **First-run wizard**: bare `sentinel` on a TTY opens a friendly
  menu (assess / dashboard / list tools / health / exit); non-TTY
  prints help.
- **Windows ping fixed**: health probe is platform-aware (Windows
  ping.exe has no `--version`; presence + usage = ok), and the ping
  adapter uses `-n/-w` argv + Windows output parsing on win32.

## Platform expansion — 2026-12-20

World-class platform transformation.

- **222 tools** (50 built-in + 172 external; was 178): SAST pack
  (semgrep, bandit, gitleaks, osv-scanner), compliance/file-integrity
  (lynis, openscap, inspec, aide, tripwire, hashdeep, dockle, clair),
  netcat, wapiti, ssh-audit, sslscan, Burp REST (read-only), Active
  Directory pack (6 Impacket adapters, bloodhound-python, certipy,
  kerbrute, ldapsearch, smbclient, snmpwalk, onesixtyone), wireless pack
  (airodump-ng, aireplay-ng, aircrack-ng, wifite, kismet, hcxdumptool,
  reaver), network+ (bettercap, tshark, tcpdump, hping3, zmap, zgrab2,
  ike-scan). Credential material is never emitted in findings.
- **Central policy gate** in `registry.run_tool`: known-tool → scope →
  risk/approval → rate limit → parameter safety, fail-closed, audited.
  CLI/MCP/dashboard/agent contexts require exact-True approval for
  intrusive tools (`--approve-intrusive` / `SENTINEL_APPROVE_INTRUSIVE=1`).
- **DNS-rebinding guard** (opt-in strict mode, `--dns-guard` /
  `SENTINEL_DNS_GUARD=1`): resolve, validate every answer, pin, recheck;
  metadata/private answers blocked unless explicitly in scope.
- **Prompt-injection defenses**: tool output sanitized/tagged as
  untrusted before reaching LLM clients (MCP evidence flagged).
- **12-agent orchestration** (`sentinel orchestrate`): 11 specialists +
  Orchestrator, objective/capability selection, findings-driven
  branching, execution memory, correlation, prioritization.
- **Vulnerability intelligence** (`sentinel intel`): CVE/CWE/CVSS v3.1,
  EPSS/CISA KEV/NVD clients with cache + rate limits (offline default),
  dedupe/correlation, confidence/FP indicators, contextual risk,
  lifecycle store.
- **Dashboard**: progress/agents/history/risk/assets/compare/audit/
  tool-health/config APIs, finding lifecycle, SSE events.
- **Consultancy reporting**: executive + technical, remediation library,
  OWASP/CIS/NIST mapping aid, timeline, assessment comparison;
  `consultancy`/`consultancy-html`/`consultancy-csv` formats.
- **`sentinel health`**: missing/broken/outdated detection with version
  probing.
- Tests: 1500+ (unit/contract/integration/security), localhost only.

## Tool ecosystem expansion — 2026-12-20
- 178 tools (49 built-in + 129 external):
  new forensics, mobile, stego, API and database packs; cloud-native
  read-only adapters (kubectl/aws/gcloud/az/pacu allowlists); 27 new
  built-ins (GraphQL, CSP/HSTS evaluators, DNSSEC/CAA/MTA-STS/TLS-RPT/BIMI,
  exposed files, takeover fingerprints, LDAP/SMB/NTP/SNMP/UPnP probes...).
- Autonomous assessment agent with specialist profiles, step budget,
  intrusive-tool approval gate and attack-chain recommender.
- Plugin system with manifest validation; example plugin included.
- Token-authenticated local dashboard.
- Reporting: SARIF, CSV, PDF, executive summary added.
- Hardening: rate limiter, TTL cache, concurrent pool, config profiles.
- 4 new workflows (api-security, email-hardening, web-hardening,
  container-posture); CLI gains agent/dashboard/--plugins and new formats.

## Initial platform — 2026-12-20
- Initial platform: core engine (scope, executor, registry, evidence store,
  audit log), built-in pure-Python tools, external tool adapters, workflow
  pipelines, MCP stdio server, CLI, JSON/Markdown/HTML reporting.
