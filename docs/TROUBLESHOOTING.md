# Troubleshooting

- **`tool not installed: X`** — external binary missing. Run
  `sentinel health` for the full missing/broken/outdated list and
  `sentinel verify-tools` for per-tool verification status; install
  the tool or use a built-in alternative. This is a clean structured
  error, not a crash.
- **`out of scope: …`** — target not in the scope file (or no scope).
  Check exact vs wildcard domains, URL host parsing, `allow_localhost`.
- **Subject denied / undeclared subject** — every tool's
  authorization subject must be declared in the engagement scope
  (cloud account/project, organization, username, email, repository,
  interface, local artifact, …). Declare it with
  `sentinel scope add-subject <field> <value>` (or
  `--param cloud_account=…` style subject-only params where the tool
  accepts them); audit coverage with `sentinel authorization-subjects`.
  See AUTHORIZATION-SUBJECTS.md.
- **`approval …` denial / pending approval** — intrusive tool without
  a consumed per-action approval. On the CLI add `--approve-intrusive`
  (interactive prompt per exact operation) or present
  `--approval-id <id>`. Over MCP/dashboard the call creates a pending
  record: an operator runs `sentinel approvals list --status pending`
  then `sentinel approvals approve <id>` (operator token required),
  and the client retries the exact same call with `approval_id`.
  Approvals are single-use, bound to the exact tool/subject/params/
  assessment, and expire (default 900s) — a changed param, a replay,
  or an expired record is denied; request a fresh approval instead of
  reusing one. `SENTINEL_APPROVE_INTRUSIVE=1` no longer approves
  anything (breaking change); if you see a warning about it, unset
  it.
- **Operator token rejected** — check `--operator-token` /
  `SENTINEL_OPERATOR_TOKEN` matches a registered operator
  (`sentinel approvals add-operator <id>`; the first operator needs
  no token, later ones need an existing token), or that
  `SENTINEL_OPERATOR_TOKEN_HASH` + `SENTINEL_OPERATOR_ID` provisioning
  matches the token you present.
- **`dns guard: …`** — mandatory DNS validation ( `--dns-guard` /
  `SENTINEL_DNS_GUARD` are legacy no-ops and cannot disable it)
  resolved the target to a private/metadata/reserved or
  out-of-scope address, mixed answers, or answers that changed
  between the two compared resolutions (possible rebinding). Verify
  DNS, or explicitly scope the address (exact IP/CIDR, or
  `allow_localhost` for loopback lab targets). A hostname in scope
  never by itself authorizes a private answer.
- **Rate-limit denial** — structured error with
  `code`/`dimension`/`key`/`limit`/`retry_after_seconds`. Wait out
  the cooldown/retry-after, or raise the specific budget via
  scope-file `rate_limits` / `SENTINEL_RATE_LIMIT_*` (CONFIGURATION.md).
  There is no disable switch; invalid values fail loudly at startup.
- **Dashboard 401** — token required on every route; use the URL/token
  printed at startup (`?token=…` or `X-Sentinel-Token` header).
- **LLM not used / rule-only** — `--llm` is opt-in; without it agents
  are rule-only even if a key is present. With it but nothing
  configured, SENTINEL warns and continues rule-only. Check
  `sentinel llm list|status|test`; Ollama/custom are never
  auto-selected. A config file with an embedded key must be
  `chmod 600` on POSIX. Budget exhaustion skips providers fail-closed
  (unknown price + cost budget = skipped). See LLM-CONFIGURATION.md.
- **Intel shows no EPSS/KEV/OSV** — offline/cache-only by default; run
  `sentinel intel enrich --db … --online` once to populate the cache.
  `kev.known=false` means "catalog never read", not "not listed";
  OSV stays unknown for a bare CVE with no package coordinate.
- **Burp adapter** — needs Burp Suite REST API on loopback
  (`api_base`, default http://127.0.0.1:1337) and `allow_localhost` scope.
