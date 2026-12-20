# API

## Python

```python
from sentinel.core.registry import default_registry
from sentinel.core.context import ExecutionContext
from sentinel.core.config import load_scope_file

registry = default_registry()                  # 222 tools
ctx = ExecutionContext(load_scope_file("scope.json"),
                       require_approval=True)  # intrusive = approval
result = registry.run_tool("email_auth_check", ctx, {"target": "example.com"})
print(result.ok, [f.title for f in result.findings])
```

Every `run_tool` call passes the central policy gate (known tool →
authorization subjects/scope → risk/approval → rate limit → parameter
safety), then mandatory DNS validation, fail-closed and audit-logged.
Rate limiting is always installed on the context; DNS validation
cannot be disabled (`dns_guard=False` is a legacy no-op).

Approval semantics: entrypoints (CLI/MCP/dashboard) build contexts
with `require_approval=True` **and** an `approval_store`, so intrusive
tools need a consumed per-action approval bound to the exact
tool/subject/params/assessment. A bare library context without a
store keeps the legacy contract (exact-`True` `approval_callback` when
`require_approval=True`); configuring a store opts into strict
per-action approvals, where the callback must return an approved
approval ID and bare `True` is denied.

Key modules: `sentinel.core.policy` (PolicyEngine, classify_risk),
`sentinel.core.approvals` (ApprovalStore, operator tokens),
`sentinel.core.subjects` (subject bindings/report),
`sentinel.core.ratelimit` (RateLimitService/RateLimitConfig),
`sentinel.core.dns_guard` (validate_host/validate_url/recheck),
`sentinel.core.untrusted` (sanitize_tool_output, wrap_findings_for_llm),
`sentinel.core.health` (health_report),
`sentinel.core.verification` (verify_tools, VerificationStore,
render_verification_matrix), `sentinel.llm` (LLMClient,
load_llm_config, role clients), `sentinel.intel` (VulnIntelEngine,
FindingLifecycle), `sentinel.agents.orchestrator` (OrchestratorAgent),
`sentinel.agents.intelligence` (SharedAssessmentContext),
`sentinel.reporting.consultancy`.

## MCP (stdio JSON-RPC 2.0)

`sentinel serve --scope scope.json` — protocol `2024-11-05`, methods
`initialize`, `ping`, `tools/list` (all 222 tools with typed input
schemas + meta tools `sentinel_capabilities`,
`sentinel_analyze_target`, `sentinel_run_workflow`), `tools/call`.
Notifications get no response; unknown methods return `-32601`,
unparseable lines `-32700`. Scope comes from `--scope`, else
`$SENTINEL_SCOPE_FILE`, else deny-all for network tools.

Approval flow over MCP: an intrusive `tools/call` without an approval
creates a pending per-action approval and returns an error payload
with `approval_id`, `approval_status` and `approval_instructions`.
The operator approves that exact operation out of band
(`sentinel approvals approve <id> --operator-token …`), then the
client retries the **exact same call** with `approval_id` added to
the arguments; it executes exactly once (replay and
different-operation presentation are denied). The former global-approval
`SENTINEL_APPROVE_INTRUSIVE=1` global approval is ignored with a
stderr warning; `SENTINEL_DNS_GUARD` is a legacy no-op (DNS
validation is mandatory). Evidence in results is sanitized and
flagged `evidence_untrusted`.

## Dashboard HTTP (token auth on every route)

`sentinel dashboard --scope scope.json --db evidence.db` binds
127.0.0.1:8765 by default. Every route requires the token
(`?token=…` or `X-Sentinel-Token` header, constant-time compared);
no static file serving, JSON bodies size-capped, CSP/nosniff/
frame-deny/no-store headers. See SECURITY.md before exposing.

Core routes:

- `GET /` catalogue HTML; `GET /api/tools`, `GET /api/capabilities`
- `POST /api/run` `{"tool": name, "params": {...}}` → ToolResult
  (403 out of scope / approval required, 404 unknown tool,
  400 invalid params); `POST /api/workflow`
  `{"name": workflow, "target": target}`
- `GET /api/findings` (`?severity=` / `?target=` filters),
  `GET /api/findings/<id>`, `POST /api/findings/<id>/status`,
  `POST /api/findings/bulk-status`
- `GET /api/report?format=json|md|html|sarif|csv|pdf|consultancy|consultancy-html|consultancy-csv`,
  `GET /api/summary`, `GET /api/progress`, `GET /api/agents`,
  `GET /api/history`, `GET /api/risk`, `GET /api/assets`,
  `GET /api/audit` (`?limit=&tool=`), `GET /api/health/tools`,
  `GET /api/config` (scope summary, no secrets)
- `POST /api/snapshots`, `GET /api/compare?a=<label>&b=<label>`
  (or `?split=<ISO timestamp>`)
- `GET /api/events` SSE stream (`?once=1` for a bounded snapshot)

Enterprise routes:

- `GET /enterprise` enterprise HTML (approvals/agents/LLM/…)
- `GET /api/approvals` (`?status=pending|approved|rejected|expired|consumed`),
  `POST /api/approvals` create a pending request,
  `GET /api/approvals/<id>`,
  `POST /api/approvals/<id>/approve|reject`
  `{"operator": str, "note": str}` — records an operator decision,
  never executes a tool; execution still consumes the per-action
  approval at the policy gate
- `GET /api/llm/providers` provider status, masked (never keys)
- `GET /api/verification` tool verification status
- `GET /api/ratelimit` rate-limit/budget monitoring
- `GET /api/assessments` assessment history (runs/audit/findings)
- `GET /api/intel` vulnerability-intelligence view (offline)
- `GET /api/remediation`, `POST /api/remediation/<id>`
  (status/owner/due_date/note)
- `GET /api/agents/monitoring` agent monitoring + specialists +
  shared context

Intrusive execution from the dashboard follows the same approval
flow as MCP: no global env approval exists.
