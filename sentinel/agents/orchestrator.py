"""SENTINEL orchestrator agent.

``OrchestratorAgent.run(objective, target)`` selects specialists from
the objective, executes their tools through the registry/policy gate
(never around it), branches on findings, correlates and prioritizes,
and returns one consolidated dict.

Safety model (fail closed, inherited from ``agent.py`` and extended):

* Execution is only ever ``registry.run_tool`` via
  :func:`sentinel.agents.specialists.execute_steps`: scope gate,
  param validation and audit logging are inherited.
* One hard global ``step_budget`` across all specialists/branches.
  Findings, branching and the LLM cannot raise it.
* Intrusive tools  need ``approval_callback`` returning
  exactly ``True``.  The LLM is never consulted for approval.
* Execution memory: an identical ``(tool, params)`` action is never
  repeated, failed or successful, within or across ``run()`` calls.
* A scope refusal stops the branch: no further network specialists
  are probed against the gate; offline consolidation still runs.
* The optional ``llm_client`` may only reorder/select among
  rule-approved specialists, planned steps and recommendations.
  Invented tools/specialists/targets in its reply are dropped,
  garbage/exceptions fall back to rule order, and it cannot approve
  intrusive steps, widen scope or add unregistered tools.  It is
  shown names/objective only -- never finding evidence.
* Unknown/not-installed tools are skipped gracefully and recorded.
"""
from __future__ import annotations

import re
from collections import deque

from sentinel.agents.agent import MAX_STEP_BUDGET, recommend_next
from sentinel.agents.specialists import (
    OFFLINE_SPECIALISTS,
    SPECIALISTS,
    SPECIALIST_ORDER,
    TOOL_SPECIALISTS,
    EvidenceValidationAgent,
    ExecutionMemory,
    ReportingAgent,
    RiskAnalysisAgent,
    VulnIntelAgent,
    execute_steps,
    extract_cves,
    finding_text,
    finding_to_dict,
    get_specialist,
    is_intrusive_tool,
    specialist_class,
)
from sentinel.agents.intelligence import (
    GlobalExecutionBudget,
    SharedAssessmentContext,
    correlate_cross_agent,
)
from sentinel.workflows import analyze_target, derive_host_url

__all__ = ["OrchestratorAgent", "ExecutionMemory", "correlate_findings",
           "select_specialists_for_objective"]

_FULL_RE = re.compile(
    r"\b(full|comprehensive|complete|everything|all specialists|"
    r"end[- ]to[- ]end)\b", re.IGNORECASE)


def select_specialists_for_objective(objective, target="") -> list:
    """Rule-based specialist selection from objective keywords.

    Returns tool specialists in canonical order plus the offline
    consolidation trio.  A generic objective defaults to recon+web;
    an offline-only objective (e.g. "prioritize risk") selects no
    tool specialists.
    """
    text = f" {str(objective).lower()} "
    if _FULL_RE.search(text):
        selected = list(TOOL_SPECIALISTS)
    else:
        selected = []
        for name in SPECIALIST_ORDER:
            definition = SPECIALISTS[name]
            # Word-boundary matching: "repo" must not fire on "report",
            # "api" must not fire on "rapid".
            if any(re.search(r"\b" + re.escape(kw.strip()) + r"\b", text)
                   for kw in definition.keywords):
                selected.append(name)
        tool_selected = [n for n in selected if n in TOOL_SPECIALISTS]
        if not tool_selected and not selected:
            tool_selected = ["recon", "web"]
            analysis = analyze_target(str(target)) if target else {}
            if analysis.get("target_type") == "email":
                tool_selected = ["recon"]
        selected = tool_selected
    ordered = [n for n in TOOL_SPECIALISTS if n in selected]
    return ordered + list(OFFLINE_SPECIALISTS)


# ---------------------------------------------------------------------------
# Cross-tool correlation
# ---------------------------------------------------------------------------

def _tokens(title: str) -> set:
    stop = {"the", "a", "an", "on", "in", "of", "for", "is", "to"}
    return {t for t in re.split(r"[^a-z0-9]+", title.lower())
            if t and t not in stop}


def correlate_findings(findings) -> list:
    """Group findings by asset + title similarity / shared CVE.

    Returns clusters of >=2: ``{asset, finding_count, tools, titles,
    max_severity, shared_cves}``.  Pure/offline, deterministic.
    """
    items = [finding_to_dict(f) for f in findings or []]
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[max(ri, rj)] = min(ri, rj)

    assets = [derive_host_url(f["target"])[0].lower() if f["target"]
              else "" for f in items]
    token_sets = [_tokens(f["title"]) for f in items]
    cve_sets = [set(extract_cves(f)) for f in items]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if assets[i] != assets[j]:
                continue
            if cve_sets[i] & cve_sets[j]:
                union(i, j)
                continue
            union_tokens = token_sets[i] | token_sets[j]
            if not union_tokens:
                continue
            jaccard = len(token_sets[i] & token_sets[j]) / len(union_tokens)
            if jaccard >= 0.6:
                union(i, j)

    groups: dict[int, list[int]] = {}
    for i in range(len(items)):
        groups.setdefault(find(i), []).append(i)
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    clusters = []
    for indices in groups.values():
        if len(indices) < 2:
            continue
        members = [items[i] for i in indices]
        shared = set.intersection(
            *[cve_sets[i] for i in indices]) if indices else set()
        clusters.append({
            "asset": assets[indices[0]],
            "finding_count": len(members),
            "tools": sorted({m["tool"] for m in members}),
            "titles": sorted({m["title"] for m in members}),
            "max_severity": max(members,
                                key=lambda m: rank[m["severity"]])["severity"],
            "shared_cves": sorted(shared),
        })
    clusters.sort(key=lambda c: (-c["finding_count"], c["asset"],
                                 c["titles"]))
    return clusters


# ---------------------------------------------------------------------------
# Findings-driven branching rules
# (rule_id, regex over finding text, specialist, tool_filter|None, why)
# ---------------------------------------------------------------------------

_BRANCH_RULES = [
    ("web-ports",
     r"\b(80/tcp|443/tcp|8080/tcp|8443/tcp|http service|https service|"
     r"web server|port (80|443|8080|8443) open)\b",
     "web", None, "open web port/service: run web specialist"),
    ("tls-weakness",
     r"\b(tls|ssl|certificate)\b.*\b(expired|weak|self-signed|deprecated|"
     r"invalid)\b|\b(expired|weak|self-signed)\b.*\b(tls|ssl|certificate)\b",
     "web", ["sslscan", "testssl", "sslyze", "tls_inspect"],
     "TLS weakness: deep TLS audit (sslscan/testssl)"),
    ("leaked-secret",
     r"leaked (secret|credential|api[ -]?key|token|password)|"
     r"hardcoded (secret|password|api[ -]?key)|exposed (secret|api[ -]?key)|"
     r"secret (found|detected|in (code|repo))",
     "source_code", ["gitleaks", "trufflehog", "detect-secrets"],
     "leaked-secret signal: secret scanning (gitleaks)"),
    ("cve", r"CVE-\d{4}-\d{4,7}",
     "vuln_intel", None, "CVE in findings: vulnerability intelligence"),
    ("ad-services",
     r"\b(smb|microsoft-ds|ldap|kerberos|active directory|"
     r"domain controller|445/tcp|389/tcp|88/tcp)\b",
     "network", None, "SMB/LDAP/Kerberos exposed: network/AD specialist"),
    ("cloud-signal",
     r"\b(aws|s3 bucket|azure|gcp|kubernetes|k8s|docker|"
     r"container image)\b",
     "cloud", None, "cloud/container signal: cloud specialist"),
    ("api-signal",
     r"\b(graphql|api endpoint|rest api|openapi|swagger|/api/)\b",
     "api", None, "API signal: API specialist"),
    ("ssh-service", r"\b(ssh|22/tcp|port 22)\b",
     "network", ["ssh-audit"],
     "SSH exposed: SSH configuration audit (ssh-audit)"),
]
_COMPILED_BRANCHES = [(rid, re.compile(pat, re.IGNORECASE), spec,
                       tools, why)
                      for rid, pat, spec, tools, why in _BRANCH_RULES]


class OrchestratorAgent:
    """Coordinate the 11 specialists under one budget/memory."""

    def __init__(self, registry, ctx, approval_callback=None,
                 llm_client=None, step_budget=50, intel_engine=None,
                 extra_params=None, shared_context=None,
                 per_agent_budget=None, per_tool_budget=None,
                 llm_call_budget=None, max_seconds=None,
                 recovery_policy=None):
        if registry is None or not callable(
                getattr(registry, "run_tool", None)):
            raise ValueError("registry must provide run_tool()")
        if ctx is None:
            raise ValueError("ctx is required (scope gate lives there)")
        if isinstance(step_budget, bool) \
                or not isinstance(step_budget, int) \
                or not (0 <= step_budget <= MAX_STEP_BUDGET):
            raise ValueError(
                f"step_budget must be an integer in [0, {MAX_STEP_BUDGET}]")
        if approval_callback is not None \
                and not callable(approval_callback):
            raise ValueError("approval_callback must be callable or None")
        if llm_client is not None and not callable(llm_client):
            raise ValueError("llm_client must be callable or None")
        if intel_engine is not None and not (
                callable(intel_engine)
                or callable(getattr(intel_engine, "enrich", None))):
            raise ValueError(
                "intel_engine must be callable or provide enrich()")
        self.registry = registry
        self.ctx = ctx
        self.approval_callback = approval_callback
        self.llm_client = llm_client
        self.step_budget = step_budget
        self.intel_engine = intel_engine
        self.extra_params = dict(extra_params or {})
        self.memory = ExecutionMemory()
        # Agent intelligence: one shared context/budget/task board
        # across all specialists (created per run when not supplied).
        self.shared_context = shared_context
        self._budget_caps = {
            "per_agent": per_agent_budget, "per_tool": per_tool_budget,
            "llm_calls": llm_call_budget, "max_seconds": max_seconds}
        self.recovery_policy = recovery_policy
        self._run_context = None

    # -- LLM: reorder/select among rule-approved options only -----------

    def _llm_rank(self, approved, kind, objective=""):
        """Return ``approved`` reordered/subset per the LLM, or as-is.

        Only names already in ``approved`` can appear in the result;
        invented names, approval claims and targets in the reply are
        ignored.  Garbage/exception/non-str -> rule order unchanged.
        """
        if self.llm_client is None or len(approved) < 2:
            return list(approved)
        context = self._run_context or self.shared_context
        if context is not None and not context.budget.consume_llm_call():
            return list(approved)  # LLM budget spent: rule order
        listing = "\n".join(f"{i + 1}. {name}"
                            for i, name in enumerate(approved))
        prompt = (
            f"Rank these authorized-assessment {kind} by likely value "
            f"for the objective. Reply with names only, one per line, "
            f"most valuable first. Do not add names that are not "
            f"listed; you cannot approve anything.\n"
            f"Objective: {objective}\n{listing}")
        try:
            reply = self.llm_client(prompt)
        except Exception:
            return list(approved)
        if not isinstance(reply, str):
            return list(approved)
        approved_set = set(approved)
        ranked, seen = [], set()
        for token in re.split(r"[^A-Za-z0-9_-]+", reply):
            if token in approved_set and token not in seen:
                seen.add(token)
                ranked.append(token)
        if not ranked:
            return list(approved)
        return ranked

    def _select_specialists(self, objective, target) -> list:
        selected = select_specialists_for_objective(objective, target)
        tool_selected = [n for n in selected if n in TOOL_SPECIALISTS]
        if tool_selected:
            ranked = self._llm_rank(tool_selected, "specialists",
                                    objective)
            # LLM may select a subset, but never empty the plan and
            # never drop offline consolidation.
            if ranked:
                tool_selected = ranked
        return tool_selected + list(OFFLINE_SPECIALISTS)

    # -- branching --------------------------------------------------------

    def _branch_actions(self, findings, fired) -> list:
        """New (rule_id, specialist, tool_filter, rationale) branches."""
        actions = []
        for finding in findings:
            text = finding_text(finding)
            for rule_id, pattern, specialist, tools, why in \
                    _COMPILED_BRANCHES:
                key = (rule_id, specialist,
                       tuple(tools) if tools else None)
                if key in fired or not pattern.search(text):
                    continue
                fired.add(key)
                actions.append((rule_id, specialist, tools, why))
        return actions

    # -- main entry point ---------------------------------------------------

    def run(self, objective, target, extra_params=None) -> dict:
        objective = str(objective or "").strip()
        target = str(target or "").strip()
        if not objective:
            raise ValueError("objective is required")
        if not target:
            raise ValueError("target is required")
        extra = {**self.extra_params, **dict(extra_params or {})}

        context = self.shared_context
        if context is None:
            context = SharedAssessmentContext(
                objective=objective, target=target,
                budget=GlobalExecutionBudget(
                    self.step_budget, **self._budget_caps),
                recovery_policy=self.recovery_policy)
        else:
            if not context.objective:
                context.objective = objective
            if not context.target:
                context.target = target
            if context.budget.total_steps > self.step_budget:
                context.budget.shrink(self.step_budget)
        self._run_context = context
        context.register_agent("orchestrator", "Orchestrator")
        delegations: list[dict] = []
        recovery_decisions: list[dict] = []
        recovery_queued: set = set()

        selected = self._select_specialists(objective, target)
        context.send("plan", "orchestrator", "*",
                     {"objective": objective, "target": target,
                      "specialists": selected,
                      "step_budget": self.step_budget})
        queue = deque((name, None, "objective selection")
                      for name in selected if name in TOOL_SPECIALISTS)
        queued_or_done = {name for name, _, _ in queue}

        plan: list[dict] = []
        steps: list[dict] = []
        findings: list[dict] = []
        agents_used: list[str] = []
        branch_recommendations: list[dict] = []
        fired_branches: set = set()
        executed_total = 0
        scope_refused = False

        while queue:
            specialist_name, tool_filter, why = queue.popleft()
            if scope_refused:
                steps.append({
                    "specialist": specialist_name, "tool": None,
                    "params": {}, "intrusive": False, "rationale": why,
                    "status": "skipped", "ok": False, "error": None,
                    "reason": "scope refusal stopped branch",
                    "findings": []})
                continue
            context.register_agent(
                specialist_name, SPECIALISTS[specialist_name].title)
            specialist = specialist_class(specialist_name)(
                self.registry, self.ctx,
                approval_callback=self.approval_callback,
                intel_engine=self.intel_engine, extra_params=extra)
            planned = specialist.plan(target, extra_params=extra,
                                      tool_filter=tool_filter)
            # LLM may reorder planned steps; it cannot add tools,
            # change params/targets, or approve intrusive steps.
            order = self._llm_rank([s["tool"] for s in planned],
                                   "tools", objective)
            if order and len(order) == len(planned):
                by_tool = {s["tool"]: s for s in planned}
                planned = [by_tool[t] for t in order]
            elif order:
                # Subset selection: keep chosen first, rest after --
                # dropping planned steps is a budget decision for the
                # rules, not the LLM.
                chosen = [s for s in planned if s["tool"] in set(order)]
                rest = [s for s in planned if s["tool"] not in set(order)]
                chosen.sort(key=lambda s: order.index(s["tool"]))
                planned = chosen + rest

            plan.append({
                "specialist": specialist_name,
                "title": SPECIALISTS[specialist_name].title,
                "objective": SPECIALISTS[specialist_name].objective,
                "rationale": why,
                "tools": [{
                    "tool": s["tool"], "available": s["available"],
                    "reason": s["reason"], "intrusive": s["intrusive"],
                    "params": s["params"],
                } for s in planned],
            })
            if specialist_name not in agents_used:
                agents_used.append(specialist_name)

            # Context-aware ordering: evidence/history/budget scoring
            # reorders the rule-approved plan (LLM already ranked
            # above; scoring never adds or removes tools).
            scored = {entry["tool"]: entry["score"] for entry in
                      context.select_tools(planned,
                                           specialist=specialist_name)}
            planned = sorted(planned,
                             key=lambda step: -scored.get(step["tool"], 0))
            context.send("plan", specialist_name, "orchestrator",
                         {"tools": [step["tool"] for step in planned],
                          "rationale": why})
            remaining = self.step_budget - executed_total
            records, new_findings, executed, refused = execute_steps(
                self.registry, self.ctx, planned,
                specialist=specialist_name, budget=max(0, remaining),
                memory=self.memory,
                approval_callback=self.approval_callback,
                task_board=context.tasks, global_budget=context.budget)
            executed_total += executed
            steps.extend(records)
            findings.extend(new_findings)
            for record in records:
                decision = context.record_step(record)
                if decision is not None:
                    recovery_decisions.append(
                        {"tool": record["tool"], "specialist": specialist_name,
                         **decision.to_dict()})
                    # Failure recovery: queue rule-table alternatives
                    # once, through the same gated path (never a retry
                    # of the identical action, never self-approval).
                    if decision.action in ("use_alternative", "retry") \
                            and decision.alternatives \
                            and not refused \
                            and executed_total < self.step_budget:
                        key = (specialist_name,
                               tuple(decision.alternatives))
                        if key not in recovery_queued:
                            recovery_queued.add(key)
                            queue.append((specialist_name,
                                          list(decision.alternatives),
                                          f"recovery alternative for "
                                          f"{record['tool']}: "
                                          f"{decision.rationale}"))
            for finding in new_findings:
                context.add_finding(finding, agent=specialist_name)
            if new_findings and not refused:
                # Finding-based delegation: evidence -> claimed tasks
                # + structured messages (deduped across agents).
                available = None
                all_adapters = getattr(self.registry, "all", None)
                if callable(all_adapters):
                    try:
                        available = [a.spec.name for a in all_adapters()]
                    except Exception:
                        available = None

                def _params_for(tool, spec_name, _extra=extra):
                    plan = specialist_class(spec_name)(
                        self.registry, self.ctx,
                        extra_params=_extra).plan(
                            target, extra_params=_extra,
                            tool_filter=[tool])
                    return dict(plan[0]["params"]) if plan else {}

                delegations.extend(context.delegate(
                    new_findings, sender=specialist_name,
                    available_tools=available, params_for=_params_for))
            if refused:
                scope_refused = True
                continue

            # Findings-driven branching (rule-approved additions only).
            for rule_id, branch_spec, branch_tools, branch_why in \
                    self._branch_actions(findings, fired_branches):
                branch_recommendations.append({
                    "tool": (branch_tools[0] if branch_tools
                             else branch_spec),
                    "specialist": branch_spec,
                    "rationale": branch_why, "branch": rule_id})
                if branch_tools is None \
                        and branch_spec in queued_or_done:
                    continue  # specialist already ran/queued in full
                if executed_total >= self.step_budget:
                    continue  # recorded as a recommendation instead
                queued_or_done.add(branch_spec)
                queue.append((branch_spec, branch_tools, branch_why))

        # Offline consolidation: validate -> enrich -> prioritize ->
        # report.  Runs even after a scope refusal / budget exhaustion.
        for name in OFFLINE_SPECIALISTS:
            if name not in agents_used:
                agents_used.append(name)
        validation = EvidenceValidationAgent().validate(findings)
        enriched = VulnIntelAgent(
            intel_engine=self.intel_engine).enrich_findings(findings)
        prioritized = RiskAnalysisAgent(
            intel_engine=self.intel_engine).prioritize(
                enriched, validated=validation)
        correlations = correlate_cross_agent(context.findings()) \
            or correlate_findings(enriched)

        next_steps = self._next_steps(
            enriched, branch_recommendations, objective)
        summary = ReportingAgent().summarize(
            objective=objective, target=target, steps=steps,
            findings=enriched, prioritized=prioritized,
            next_steps=next_steps, agents_used=agents_used,
            validation=validation, scope_refused=scope_refused,
            step_budget=self.step_budget,
            steps_executed=executed_total)
        summary["budget_exhausted"] = \
            executed_total >= self.step_budget and any(
                s["status"] == "skipped"
                and s["reason"] == "step budget exhausted"
                for s in steps)

        return {
            "objective": objective,
            "target": target,
            "plan": plan,
            "steps": steps,
            "findings": enriched,
            "prioritized": prioritized,
            "next_steps": next_steps,
            "summary": summary,
            "agents_used": agents_used,
            "validation": validation,
            "correlations": correlations,
            # V4 agent intelligence (additive).
            "shared_context": context.snapshot(),
            "messages": [m.to_dict() for m in context.bus.messages()],
            "tasks": [t.to_dict() for t in context.tasks.tasks()],
            "task_summary": context.tasks.summary(),
            "budget": context.budget.snapshot(),
            "delegations": delegations,
            "recovery_decisions": recovery_decisions,
            "history": context.history.summary(),
        }

    # -- recommendations ----------------------------------------------------

    def _next_steps(self, findings, branch_recommendations, objective):
        attempted = self.memory.attempted_tools()
        recs = recommend_next(findings, exclude=attempted,
                              registry=self.registry)
        out, seen = [], set()
        for rec in recs:
            tool = rec["tool"]
            seen.add(tool.lower())
            out.append({
                "tool": tool, "rationale": rec["rationale"],
                "intrusive": is_intrusive_tool(tool),
                "available": rec["available"],
            })
        for branch in branch_recommendations:
            tool = branch["tool"]
            if tool.lower() in seen or tool.lower() in attempted:
                continue
            # Only surface branch recs that did not already run: a
            # specialist name means it was queued/executed.
            if tool in SPECIALISTS:
                continue
            seen.add(tool.lower())
            get = getattr(self.registry, "get", None)
            out.append({
                "tool": tool, "specialist": branch["specialist"],
                "rationale": branch["rationale"],
                "intrusive": is_intrusive_tool(tool),
                "available": bool(get(tool)) if callable(get) else None,
            })
        order = self._llm_rank([r["tool"] for r in out],
                               "next steps", objective)
        if order:
            chosen = [r for r in out if r["tool"] in set(order)]
            rest = [r for r in out if r["tool"] not in set(order)]
            chosen.sort(key=lambda r: order.index(r["tool"]))
            out = chosen + rest
        return out
