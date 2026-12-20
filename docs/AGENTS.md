# Agents

SENTINEL has two agent layers, both executing **only** through
`registry.run_tool` (central policy gate: scope, approval, rate limit,
parameter safety). No agent can bypass policy, approve its own intrusive
steps, widen scope, or invent tools.

## Orchestrator — 12 agents

11 specialists — Recon, Network, Web, VulnIntel, Cloud, API, SourceCode,
ConfigAudit, EvidenceValidation, RiskAnalysis, Reporting — plus the
Orchestrator (`sentinel/agents/orchestrator.py`, specialists in
`sentinel/agents/specialists.py`).

```bash
sentinel orchestrate --objective "web and API assessment" \
  --target https://example.com --scope scope.json --db evidence.db
sentinel orchestrate --objective "full assessment" --target example.com \
  --scope scope.json --budget 80 --approve-intrusive --json
```

Behavior: objective keywords select specialists; tools are selected by
actual registry availability (missing tools skip with recorded reasons);
findings drive branching (web ports → Web, TLS weakness → sslscan/testssl,
leaked secret → SourceCode/gitleaks, CVE → VulnIntel, SMB/LDAP → Network);
execution memory never repeats an identical (tool, params) action; one
hard global step budget; intrusive tools need a per-action approval
(`--approve-intrusive` prompts per exact operation, or present
`--approval-id <id>`; approval denial skips without re-asking and
intrusive tools are never auto-retried); scope refusal stops the branch; findings are
correlated and prioritized (P1–P4) with next-step recommendations.
An optional LLM advisor (`--llm`, see LLM-CONFIGURATION.md) may only
reorder rule-approved options; separate orchestrator/specialist
models can be configured.

## Profile agent (still supported)

```bash
sentinel agent web --target https://example.com --scope scope.json
# profiles: recon | web | cloud | active-directory | forensics
```

## Agent intelligence

`sentinel/agents/intelligence.py` adds one shared assessment context
per run: structured inter-agent messages (`AgentMessage`/`MessageBus`,
secret-redacted), a cross-agent task board (identical
tool/target/params actions are claimed once, ever; pending delegated
tasks are fulfilled by their assigned specialist), evidence-aware
planning and finding-based delegation (fixed rule table; untrusted
finding text can only select a rule, never a tool or target),
context-aware tool scoring (evidence/history/availability/budget;
the LLM may only reorder rule-approved candidates), execution-history
awareness, a deterministic failure-recovery policy (scope refusal
stops the branch, approval denial skips without re-asking, intrusive
tools are never auto-retried, transient failures retry within budget,
unavailable tools fall back to rule-table alternatives), one global
execution budget (total/per-agent/per-tool/LLM-call/time caps that can
only shrink), cross-agent correlation, and confidence scoring with
provenance propagation. The orchestrator, specialists and profile
agent all accept/return the shared context; execution still goes only
through `registry.run_tool`. Dashboard enterprise views live at
`/enterprise` plus `/api/approvals`, `/api/llm/providers`,
`/api/verification`, `/api/ratelimit`, `/api/assessments`,
`/api/intel`, `/api/remediation` and `/api/agents/monitoring`
(token-authenticated; approving records an operator decision and
never executes a tool by itself).
