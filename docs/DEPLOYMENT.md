# Deployment

SENTINEL is a local operator tool, not a hosted service.

- **Workstation/Kali**: `pip install .` (Python 3.11+, no runtime
  dependencies), keep scope files per engagement, evidence DBs and
  reports treated as sensitive data. One command to assess:
  `sentinel assess example.com`.
- **State directory**: `~/.sentinel/` holds `scope.json` (optional),
  `approvals.db` (per-action approvals + hashed operator tokens),
  `rate-limit.db` (shared across CLI/MCP/dashboard processes),
  `llm.json` (optional LLM config) and `verification.json` (default
  verify-tools records). Back up / protect it like evidence; override
  locations with `SENTINEL_APPROVAL_DB`, `SENTINEL_RATE_LIMIT_DB`,
  `SENTINEL_LLM_CONFIG`. Approvals may instead live in the evidence
  DB when `--db` is passed.
- **Operator bootstrap**: register the first operator with
  `sentinel approvals add-operator <id>` (token printed once, stored
  hashed); later operators need an existing operator token. Or
  provision `SENTINEL_OPERATOR_TOKEN_HASH` + `SENTINEL_OPERATOR_ID`.
  Intrusive tools cannot run until an operator approves each exact
  operation — plan that step into engagements (default approval TTL
  900s).
- **MCP**: run `sentinel serve --scope /abs/scope.json` from your MCP
  client config (Claude Desktop/Cursor/VS Code). Deny-all without
  scope (or set `SENTINEL_SCOPE_FILE`). The former global-approval
  `SENTINEL_APPROVE_INTRUSIVE=1` global approval no longer works —
  remove it; operators approve pending records with
  `sentinel approvals approve <id>` and the client retries with
  `approval_id`.
- **Dashboard**: binds 127.0.0.1:8765 with token auth on every route,
  including the `/enterprise` views. Do not expose it to a network
  without a reverse proxy, TLS, and your own authentication in front;
  the built-in token is a local safety rail.
- **LLM (optional)**: no key = rule-only mode. Keys via environment
  (preferred) or a `chmod 600` config file; see
  [LLM-CONFIGURATION.md](LLM-CONFIGURATION.md). Set request/token/cost
  budgets before enabling `--llm` on shared machines.
- **Network placement**: DNS validation is mandatory and built-ins
  pin validated IPs, but external binaries re-resolve hostnames
  themselves (residual TOCTOU, see ../SECURITY.md). Where possible
  run external tools in a segment that cannot reach cloud-metadata
  or internal addresses.
- **Verification**: after installing external tools, run
  `sentinel verify-tools --records docs/verification-records.json
  --matrix docs/VERIFICATION-MATRIX.md` to refresh honest per-tool
  status on that machine.
- **CI**: `.github/workflows/ci.yml` runs the test suite. If pushing
  via an integration without workflow permission, add that file
  through the GitHub web UI or local git.
- **Secrets**: API keys via environment only (`NVD_API_KEY`, provider
  keys); never commit scope files with client data, evidence DBs,
  approval/rate-limit DBs, LLM config files with embedded keys, or
  reports.
