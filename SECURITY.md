# Security & Authorized Use

N0PERM SENTINEL is built for **authorized** security assessment only: systems
you own, lab environments, CTFs, and engagements where you have explicit
written permission from the asset owner.

## Safety model

- **Scope file is a hard gate.** Every network tool validates its target
  against the engagement scope (domains, IPs, CIDRs) before running.
  Default is deny-all. Out-of-scope targets are refused and audit-logged.
- **No shell execution.** External tools are invoked with argv arrays only;
  user values are validated against flag injection.
- **Sandboxed execution.** Timeouts, output caps, scrubbed environment.
- **Audit log.** Every execution is recorded with target and argv hash.
- **Capability detection.** Missing tools produce clean structured errors.
- **Read-only allowlists.** Cloud/DB adapters (kubectl, aws, gcloud, az,
  pacu, redis-cli, mysql, psql, mongosh) only accept allowlisted
  read-only verbs/queries; destructive operations are rejected in code.
- **Central policy gate.** Every execution path (CLI, MCP, dashboard,
  agents, workflows) passes one decision point in `registry.run_tool`:
  known tool → authorization subjects/scope → risk/approval → rate
  limit → parameter safety, fail-closed and audit-logged. If auditing
  an allowed decision fails, the decision is downgraded to deny. An
  LLM can never approve, widen scope, raise budgets, or add tools.
- **Per-action approvals.** Intrusive tools (credential attacks,
  exploitation, AD attack paths, wireless) require a persistent,
  single-use approval record bound by a canonical SHA-256 hash to the
  exact tool, target/subject, params and assessment ID. Presenting an
  approval for a different operation is a binding mismatch: denied,
  audit-logged, and the approval is not burned. Consumption is atomic
  and single-use (replay is rejected); records expire (default TTL
  900s, `SENTINEL_APPROVAL_TTL_SECONDS`) and every request/approve/
  reject/consume/expire/mismatch transition is audit-logged in the
  same transaction. The approval is validated at the gate but only
  consumed after all later checks pass, so a rate-limit or
  parameter-safety denial does not burn it. Entrypoints:
  `--approve-intrusive` is an interactive prompt per exact operation
  (never a blanket grant); `--approval-id <id>` presents an approved
  record; MCP/dashboard calls without one create a pending record and
  return its ID for operator decision and exact-operation retry.
  Approvals live in `$SENTINEL_APPROVAL_DB`, else the evidence DB
  (`--db`), else `~/.sentinel/approvals.db`.
- **Operator authentication.** Approval decisions require an
  operator token. Tokens are stored only as salted
  PBKDF2-HMAC-SHA256 hashes (120,000 iterations); plaintext is shown
  once at registration (`sentinel approvals add-operator <id>`; the
  first operator needs no token, later registrations need an existing
  operator token) and never stored. Alternatively provision
  out-of-band with `SENTINEL_OPERATOR_TOKEN_HASH` +
  `SENTINEL_OPERATOR_ID`; present the token via `--operator-token` or
  `SENTINEL_OPERATOR_TOKEN`. Approving in the dashboard records an
  operator decision and never executes a tool by itself.
- **Authorization subjects.** Every tool declares the subject
  type(s) it acts on (domain/IP/CIDR/URL, cloud account/project,
  organization, username, email, repository, API endpoint, interface,
  local artifact). The concrete subject must be declared in the
  engagement scope; a missing definition, missing value or undeclared
  subject is denied — there is no unscoped external execution and no
  silent fallback to another subject type. The one exception is
  offline inline-artifact analyzers (hash/JWT/password/headers), where
  the operator-supplied value is the artifact; inline is never valid
  on a network tool and values are redacted from audit output. See
  `docs/AUTHORIZATION-SUBJECTS.md`.
- **Centralized rate limits.** One persistent SQLite-backed
  service enforces per-target, per-tool, per-assessment and global
  token budgets, optional total budgets, cooldowns and concurrency
  leases (with lease expiry) on every pathway, shared across
  processes (`~/.sentinel/rate-limit.db` or
  `$SENTINEL_RATE_LIMIT_DB`). There is no disable switch; invalid
  configuration fails loudly instead of silently widening limits.
  Denials are structured and audited. Configure via scope-file
  `rate_limits` or `SENTINEL_RATE_LIMIT_*` (docs/CONFIGURATION.md).
- **DNS-rebinding guard (mandatory).** Every network tool target
  is DNS-validated before execution; this cannot be disabled
  (`--dns-guard` / `SENTINEL_DNS_GUARD` are legacy no-ops). See
  "DNS and outbound protection" below.
- **Prompt-injection defense.** Tool output, finding evidence and
  retrieved documents are untrusted data everywhere they reach a
  model: MCP results (sanitized, flagged `evidence_untrusted`), agent
  planning/delegation (finding text can only select a fixed rule,
  never a tool or target), and LLM prompts (sanitized and wrapped in
  `<untrusted_data>` blocks under a fixed advisory-only system
  policy). Instruction-override payloads, fake role markers, tool-call
  JSON and ANSI/zero-width/bidi smuggling are neutralized. Even a
  fully hijacked LLM reply can only reorder rule-approved options; it
  cannot change scope, approval, budgets or tool selection beyond
  them.
- **LLM key handling.** The LLM advisor is optional and
  advisory-only; with no provider configured SENTINEL runs rule-only.
  API keys come from the environment (preferred) or a config file
  that must not be group/other-readable on POSIX when it embeds a key
  (`chmod 600`); `api_key_env` names an env var instead of embedding
  the value. Keys travel in headers only (never URLs), redirects are
  not followed, plain-HTTP base URLs are accepted only for loopback,
  and key values never appear in logs, errors, status output or the
  dashboard — only `key_present`/`key_source`. See
  `docs/LLM-CONFIGURATION.md`.
- **Credential hygiene.** Parsers never emit credential material
  (secretsdump/AS-REP/TGS hashes, cracked keys, PINs are counted/redacted,
  not reported); argv metadata is redacted; audit stores argv hashes only.
- **No stealth/persistence/evasion.** SENTINEL contains no persistence,
  credential-theft, destructive-exploitation or evasion features.
  Wireless/AD adapters are for authorized lab/engagement use and are
  approval-gated; their interface/device subject must also
  be declared in the engagement scope (`interfaces`), in addition to
  the per-action approval.
- **Agent approval gate.** Agents enforce hard step budgets and cannot
  widen scope; scope refusal stops the branch.
- **Plugins are code.** Loading a plugin executes it; manifest validation
  is a safety rail, not a sandbox. Only load plugins you trust.
- **Dashboard auth.** Token required on every route; binds localhost by
  default. Do not expose it to a network without a reverse proxy + TLS.

## Deliberate breaking changes

- **Global env approval removed.** `SENTINEL_APPROVE_INTRUSIVE=1` no
  longer approves anything; entrypoints warn on stderr if it is set.
  `--approve-intrusive` no longer grants a whole run — it prompts per
  exact intrusive operation. Intrusive execution through MCP/dashboard
  now requires the pending-approval + exact-retry flow above.
- **Mandatory DNS validation.** DNS/outbound validation runs for every
  network tool and cannot be disabled; `--dns-guard` and
  `SENTINEL_DNS_GUARD` are legacy no-ops retained for call-site
  compatibility. Targets that resolve to private/metadata/reserved
  addresses are refused unless explicitly scoped, even if the
  hostname is in scope.
- **Intrusive requires approval, subjects required.** Every tool now
  needs a declared authorization subject in the engagement scope
  (cloud/OSINT/interface/local-artifact tools that previously ran on
  engagement discipline alone are denied until declared), and
  rate limiting is always on with no off switch.
- Library back-compat (deliberate): code that builds an
  `ExecutionContext` directly without an `approval_store` keeps the legacy
  contract (scope always enforced; intrusive approval only when
  `require_approval=True`, via an exact-`True` callback). Configuring
  an `approval_store` opts into strict per-action approvals, where a
  bare-`True` callback is denied. All CLI/MCP/dashboard entrypoints
  configure a store.

## Rules

1. Never point SENTINEL at assets you do not own or lack written
   authorization to test.
2. Keep scope files as narrow as the engagement allows.
3. Credential-testing adapters (hydra, john, hashcat, medusa, evil-winrm)
   are for authorized password audits of your own systems only.
4. Findings/evidence may contain sensitive data; store databases and
   reports accordingly.

## Reporting vulnerabilities in SENTINEL

Open a private report to the maintainer. Do not test against third-party
systems to demonstrate an issue; a local reproduction is enough.

## DNS and outbound protection

Scope authorizes a hostname; the DNS guard authorizes what that
hostname resolves to. Validation is mandatory for every network tool
with a target and runs in `registry.run_tool` before execution:

- **Two compared resolutions.** The target is resolved twice
  independently and every answer is validated; any change between
  the answer sets is treated as a DNS-rebinding attempt and refused,
  even if both sets are public. Mixed answers (one public, one
  private) are refused wholesale — the worst answer decides.
- **Blocked categories.** Private, loopback, link-local, CGNAT,
  reserved, documentation, benchmarking, multicast, unspecified and
  cloud-metadata answers (169.254.169.254, 169.254.170.2,
  fd00:ec2::254, 100.100.100.200, 192.0.0.192) are blocked unless the
  address is explicitly in the engagement scope (exact IP, CIDR, or
  `allow_localhost` for loopback). A hostname in scope never by
  itself authorizes a private answer. Lab/localhost targets keep
  working when explicitly scoped. Embedded-IPv4 forms are classified
  by the embedded address: IPv4-mapped (`::ffff:127.0.0.1`),
  IPv4-compatible (`::127.0.0.1`), NAT64 (`64:ff9b::a9fe:a9fe` is
  the metadata address), 6to4 and Teredo; deprecated site-local
  `fec0::/10` is private. CIDR targets are checked at both ends of
  the range.
- **Built-in HTTP/TLS pinning.** Built-in web tools (and the net2
  protocol probes) connect to a validated, pinned IP — they do not
  re-resolve the hostname at connect time. The original hostname is
  used for the `Host` header and TLS SNI, and ordinary requests
  enforce TLS certificate-chain and hostname verification. Every
  redirect hop is re-validated against scope + DNS guard before it
  is followed; redirects to private/metadata/out-of-scope
  destinations, non-http(s) schemes, or URLs with embedded
  credentials are refused and reported as findings, never requested.
  Pins are cached per execution context for 120 seconds.
- **Certificate inspection is explicit.** `tls_inspect` first tries a
  fully verified connection. Only if verification fails does it
  reconnect unverified to retrieve the certificate, recording the
  verification failure as evidence; that connection sends nothing
  and is never treated as trusted. No other built-in disables
  verification.
- **Pure DNS-query tools** (category `dns`, `dig`, `whois`) connect
  to a resolver rather than the target, so a target that does not
  resolve at all is tolerated for them. A target that resolves to a
  blocked/out-of-scope address, or whose answers change, is refused
  for every tool including these.

### External binaries: preflight + residual TOCTOU

External tools receive the same mandatory preflight validation
(two compared resolutions, category + scope checks) before the
binary is launched. However, the binary then resolves the hostname
again itself, outside SENTINEL's control. An attacker who controls
the target's DNS with a very low TTL could therefore return a public
answer to SENTINEL's preflight and a private/metadata answer to the
binary's own lookup (a time-of-check/time-of-use gap). SENTINEL
cannot pin external binaries to the validated address without
changing tool semantics (Host headers, SNI, virtual hosting), so
this residual risk is documented rather than claimed fixed.
Mitigations: keep scope files narrow, prefer IP-literal or
explicitly scoped targets for external tools against
attacker-controlled DNS, and run external tools in a network segment
that cannot reach metadata/internal addresses where possible.
