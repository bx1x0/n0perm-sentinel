"""Autonomous assessment agent: plan -> execute -> observe -> recommend.

Safety model (fail closed everywhere):

* Every execution goes through ``registry.run_tool``, so the scope gate,
  parameter validation and audit logging are inherited, never bypassed.
* A hard ``step_budget`` caps the number of ``run_tool`` calls. Findings,
  recommendations and the optional LLM cannot raise it.
* Intrusive tools (credential attacks, exploitation, spoofing, ...) run
  only when ``approval_callback(tool, params)`` returns exactly ``True``.
  No callback, a falsy/non-bool answer, or a callback that raises all
  mean *skip*. The callback receives a copy of the params, so mutating
  them cannot redirect the approved execution.
* A scope refusal stops the branch: remaining queued steps for the
  target are skipped rather than retried against the gate.
* The optional ``llm_client`` may only *reorder* rule-based
  recommendations. It cannot add tools, approve intrusive steps, or
  change the budget; garbage/exceptions fall back to rule order.
* Unknown/unavailable tools (not in the registry, external binary not
  installed, required params unsatisfiable) are skipped gracefully and
  recorded, never raised.
"""
from __future__ import annotations

import copy
import re

from sentinel.workflows import analyze_target, derive_host_url

__all__ = [
    "AssessmentAgent", "SPECIALIST_PROFILES", "PROFILES",
    "INTRUSIVE_TOOLS", "INTRUSIVE_PREFIXES", "is_intrusive",
    "recommend_next", "build_findings_graph", "MAX_STEP_BUDGET",
]

MAX_STEP_BUDGET = 500

# ---------------------------------------------------------------------------
# Specialist profiles. Tool names reference the registry; names that
# are not (yet) registered are skipped gracefully at plan/run time.
# ---------------------------------------------------------------------------

SPECIALIST_PROFILES: dict[str, dict] = {
    "recon": {
        "description": "DNS, subdomains, HTTP presence, ports and banners.",
        "tools": [
            "dns_records", "email_auth_check", "subdomain_enum", "whois",
            "reverse_dns", "dns_zone_transfer_check", "http_probe",
            "robots_sitemap", "tcp_port_scan", "banner_grabber",
            "subfinder", "amass", "httpx", "nmap", "theharvester",
            "waybackurls", "gau", "wafw00f",
        ],
    },
    "web": {
        "description": "Web application assessment and content discovery.",
        "tools": [
            "http_probe", "security_headers_audit", "tls_inspect",
            "cookie_audit", "cors_check", "http_methods_check",
            "open_redirect_check", "robots_sitemap", "url_analyzer",
            "directory_discovery", "wafw00f", "katana", "httpx",
            "nikto", "nuclei", "gobuster", "ffuf", "feroxbuster",
            "dirsearch", "arjun", "wpscan", "testssl", "sslyze",
            "dalfox", "sqlmap",
        ],
    },
    "cloud": {
        "description": "Cloud / container / Kubernetes posture.",
        "tools": [
            "dns_records", "tls_inspect", "security_headers_audit",
            "http_probe", "prowler", "scoutsuite", "trivy", "checkov",
            "terrascan", "kube-bench", "kube-hunter",
            "docker-bench-security", "cloud_enum", "s3_bucket_check",
        ],
    },
    "active-directory": {
        "description": "SMB/LDAP/Kerberos enumeration and AD attack paths.",
        "tools": [
            "tcp_port_scan", "banner_grabber", "dns_records", "nmap",
            "enum4linux-ng", "smbmap", "rpcclient", "netexec",
            "ldapsearch", "bloodhound-python", "responder-detect",
            "impacket-getnpusers", "impacket-secretsdump",
            "impacket-psexec", "impacket-smbexec", "hydra", "evil-winrm",
        ],
    },
    "forensics": {
        "description": "Offline file/hash analysis (needs file/hash params).",
        "tools": [
            "hash_identifier", "hash-identifier", "strings", "exiftool",
            "binwalk", "checksec", "objdump", "yara", "foremost",
            "steghide", "volatility3", "radare2", "gdb", "john", "hashcat",
        ],
    },
}

# Backwards-friendly alias.
PROFILES = SPECIALIST_PROFILES

# Tools that attack rather than observe. Prefixes cover tool families.
INTRUSIVE_TOOLS = frozenset({
    "sqlmap", "hydra", "medusa", "evil-winrm", "responder",
    "responder-detect", "aireplay-ng", "aircrack-ng", "hashcat", "john",
    "dalfox", "netexec", "masscan", "bloodhound-python",
    "kube-hunter", "gobuster", "ffuf", "feroxbuster",
})
INTRUSIVE_PREFIXES = ("impacket-", "responder")


def is_intrusive(tool: str) -> bool:
    name = str(tool).strip().lower()
    return name in INTRUSIVE_TOOLS or name.startswith(INTRUSIVE_PREFIXES)


# ---------------------------------------------------------------------------
# Attack-chain recommender (rule based; LLM may only reorder)
# ---------------------------------------------------------------------------

# (regex over finding text, [(tool, rationale), ...])
_RULES = [
    (r"\b(smb|microsoft-ds|netbios|445/tcp|port 445)\b",
     [("enum4linux-ng", "SMB exposed: enumerate shares/users/policy"),
      ("smbmap", "SMB exposed: map share permissions"),
      ("netexec", "SMB exposed: validate access / relay checks (intrusive)")]),
    (r"\b(ldap|kerberos|active directory|domain controller|389/tcp|88/tcp)\b",
     [("enum4linux-ng", "AD services exposed: enumerate domain"),
      ("impacket-getnpusers", "Kerberos exposed: AS-REP roasting check"),
      ("bloodhound-python", "AD exposed: collect attack-path graph")]),
    (r"wordpress|wp-content|wp-login|wp-admin",
     [("wpscan", "WordPress detected: enumerate plugins/users/vulns")]),
    (r"\bjwt\b|json web token",
     [("jwt_weakness_check", "JWT observed: check alg/secret weaknesses"),
      ("jwt_analyzer", "JWT observed: decode and inspect claims")]),
    (r"\b(ssh|22/tcp|port 22)\b",
     [("hydra", "SSH exposed: credential attack (intrusive, needs creds)")]),
    (r"\b(ftp|21/tcp|telnet|23/tcp|rdp|3389/tcp)\b",
     [("hydra", "Remote-login service exposed: credential attack (intrusive)"),
      ("netexec", "Remote-login service exposed: access validation")]),
    (r"sql injection|sqli|mysql|3306/tcp|postgresql|5432/tcp|mssql|1433/tcp",
     [("sqlmap", "Database/SQLi signal: automated injection testing")]),
    (r"\bxss\b|cross-site scripting|reflected input",
     [("dalfox", "XSS signal: automated XSS verification")]),
    (r"\b(tls|ssl|certificate)\b.*\b(expired|weak|self-signed|deprecated)\b|"
     r"\b(expired|weak|self-signed)\b.*\b(tls|ssl|certificate)\b",
     [("testssl", "TLS weakness: deep TLS configuration audit"),
      ("sslyze", "TLS weakness: cipher/protocol scan")]),
    (r"missing.*(header|content-security-policy|csp|hsts)|"
     r"(header|csp|hsts).*missing",
     [("security_headers_audit", "Missing security headers: full header audit")]),
    (r"\b(spf|dmarc|dkim)\b",
     [("email_auth_check", "Email-auth signal: SPF/DKIM/DMARC audit")]),
    (r"zone transfer|axfr",
     [("dns_zone_transfer_check", "DNS signal: zone-transfer check")]),
    (r"\bcors\b|access-control-allow-origin",
     [("cors_check", "CORS signal: origin-reflection check")]),
    (r"\bcookie\b.*\b(httponly|secure|samesite)\b|"
     r"\b(httponly|secure|samesite)\b.*\bcookie\b",
     [("cookie_audit", "Cookie flag signal: cookie audit")]),
    (r"open redirect|redirect parameter",
     [("open_redirect_check", "Redirect signal: open-redirect check")]),
    (r"\b(aws|s3 bucket|azure|gcp|google cloud)\b",
     [("prowler", "Cloud signal: cloud posture audit"),
      ("scoutsuite", "Cloud signal: multi-cloud posture audit")]),
    (r"\b(kubernetes|k8s)\b",
     [("kube-bench", "Kubernetes signal: CIS benchmark checks"),
      ("kube-hunter", "Kubernetes signal: cluster attack-surface scan")]),
    (r"\bdocker\b|container image",
     [("docker-bench-security", "Docker signal: host benchmark checks"),
      ("trivy", "Container signal: image vulnerability scan")]),
    (r"\b(md5|sha-?1|sha-?256|ntlm|hash)\b",
     [("hash_identifier", "Hash observed: identify hash type"),
      ("hashcat", "Hash observed: offline cracking (intrusive)")]),
    (r"login (page|form|portal)|admin (page|panel|login)",
     [("directory_discovery", "Login/admin surface: content discovery"),
      ("hydra", "Login surface: credential attack (intrusive, needs creds)")]),
    (r"\b(apache|nginx|iis|tomcat|web server|http service|80/tcp|443/tcp|"
     r"8080/tcp|8443/tcp)\b",
     [("nikto", "Web server detected: web server scan"),
      ("nuclei", "Web server detected: template vulnerability scan"),
      ("directory_discovery", "Web server detected: content discovery"),
      ("wafw00f", "Web server detected: WAF fingerprinting")]),
    (r"subdomain",
     [("httpx", "Subdomains found: probe which serve HTTP"),
      ("http_probe", "Subdomains found: HTTP presence check")]),
    (r"open port|port \d+ open",
     [("banner_grabber", "Open ports: grab service banners"),
      ("nmap", "Open ports: service/version detection")]),
]
_COMPILED_RULES = [(re.compile(pat, re.IGNORECASE), recs)
                   for pat, recs in _RULES]


def _finding_text(finding) -> str:
    if isinstance(finding, dict):
        parts = [finding.get(k, "") for k in
                 ("tool", "title", "description", "evidence")]
    else:
        parts = [getattr(finding, k, "") for k in
                 ("tool", "title", "description", "evidence")]
    return " ".join(str(p) for p in parts)


def recommend_next(findings, exclude=None, registry=None) -> list:
    """Rule-based next-tool recommendations from findings.

    Returns ``[{tool, rationale, intrusive, available}]`` deduplicated in
    rule order. ``exclude`` (tool names already run/queued/skipped) are
    omitted. ``available`` is registry membership when a registry is
    given, else ``None`` (unknown).
    """
    excluded = {str(t).lower() for t in (exclude or [])}
    seen: set[str] = set()
    recommendations = []
    for finding in findings or []:
        text = _finding_text(finding)
        for pattern, recs in _COMPILED_RULES:
            if not pattern.search(text):
                continue
            for tool, rationale in recs:
                if tool in seen or tool.lower() in excluded:
                    continue
                seen.add(tool)
                available = None
                if registry is not None:
                    get = getattr(registry, "get", None)
                    available = bool(get(tool)) if callable(get) else None
                recommendations.append({
                    "tool": tool,
                    "rationale": rationale,
                    "intrusive": is_intrusive(tool),
                    "available": available,
                })
    return recommendations


def build_findings_graph(findings, target="") -> dict:
    """Nodes/edges graph: target -> tool -> finding (+ severity)."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    edge_keys: set[tuple] = set()

    def add_node(node_id, node_type, label, **extra):
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "type": node_type,
                              "label": label, **extra}

    def add_edge(source, target_id, relation):
        key = (source, target_id, relation)
        if key not in edge_keys:
            edge_keys.add(key)
            edges.append({"source": source, "target": target_id,
                          "relation": relation})

    for finding in findings or []:
        if isinstance(finding, dict):
            tool = str(finding.get("tool", ""))
            f_target = str(finding.get("target", "") or target)
            title = str(finding.get("title", ""))
            severity = str(finding.get("severity", "info"))
            fingerprint = str(finding.get("fingerprint", "")) or \
                f"{tool}|{f_target}|{title}"
        else:
            tool = str(getattr(finding, "tool", ""))
            f_target = str(getattr(finding, "target", "") or target)
            title = str(getattr(finding, "title", ""))
            sev = getattr(finding, "severity", "info")
            severity = str(getattr(sev, "value", sev))
            fingerprint = str(getattr(finding, "fingerprint", "")) or \
                f"{tool}|{f_target}|{title}"
        target_id = f"target:{f_target}"
        tool_id = f"tool:{tool}"
        finding_id = f"finding:{fingerprint[:16]}"
        add_node(target_id, "target", f_target)
        add_node(tool_id, "tool", tool)
        add_node(finding_id, "finding", title, severity=severity)
        add_edge(target_id, tool_id, "assessed_by")
        add_edge(tool_id, finding_id, "produced")
    return {"nodes": list(nodes.values()), "edges": edges}


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

class AssessmentAgent:
    """Plan/execute/observe loop for one specialist profile.

    ``profile`` is a specialist name (``recon``, ``web``, ``cloud``,
    ``active-directory``, ``forensics``), a list of tool names, or a
    ``{"tools": [...]}`` dict. ``extra_params`` supplies values the
    target alone cannot (e.g. ``file``, ``username``); only params a
    tool declares are ever passed to it.
    """

    def __init__(self, registry, ctx, profile, step_budget=25,
                 approval_callback=None, llm_client=None,
                 extra_params=None, rate_limiter=None,
                 shared_context=None):
        if registry is None or not callable(getattr(registry, "run_tool", None)):
            raise ValueError("registry must provide run_tool()")
        if ctx is None:
            raise ValueError("ctx is required (scope gate lives there)")
        if isinstance(step_budget, bool) or not isinstance(step_budget, int) \
                or not (0 <= step_budget <= MAX_STEP_BUDGET):
            raise ValueError(
                f"step_budget must be an integer in [0, {MAX_STEP_BUDGET}]")
        if approval_callback is not None and not callable(approval_callback):
            raise ValueError("approval_callback must be callable or None")
        if llm_client is not None and not callable(llm_client):
            raise ValueError("llm_client must be callable or None")
        self.registry = registry
        self.ctx = ctx
        self.step_budget = step_budget
        self.approval_callback = approval_callback
        self.llm_client = llm_client
        self.extra_params = dict(extra_params or {})
        self.rate_limiter = rate_limiter
        # Optional SharedAssessmentContext (agents.intelligence):
        # cross-agent duplicate prevention, global budget, history,
        # structured messages.  Policy gate is unchanged.
        self.shared_context = shared_context
        self.profile_name, self.tools = self._resolve_profile(profile)
        # State from the most recent run (also returned by run()).
        self.findings: list = []
        self.graph: dict = {"nodes": [], "edges": []}

    @staticmethod
    def _resolve_profile(profile):
        if isinstance(profile, str):
            key = profile.strip().lower()
            if key not in SPECIALIST_PROFILES:
                raise ValueError(
                    f"unknown profile: {profile!r} (available: "
                    f"{', '.join(sorted(SPECIALIST_PROFILES))})")
            return key, list(SPECIALIST_PROFILES[key]["tools"])
        if isinstance(profile, dict):
            tools = profile.get("tools")
            name = str(profile.get("name", "custom"))
        elif isinstance(profile, (list, tuple)):
            tools, name = list(profile), "custom"
        else:
            raise ValueError("profile must be a name, tool list, or dict")
        if not tools or not all(isinstance(t, str) and t for t in tools):
            raise ValueError("profile tools must be a non-empty list of names")
        # Dedupe, preserve order: a duplicated tool must not burn budget.
        return name, list(dict.fromkeys(tools))

    # -- planning -----------------------------------------------------------

    def _adapter(self, tool):
        get = getattr(self.registry, "get", None)
        if not callable(get):
            return None
        try:
            return get(tool)
        except Exception:
            return None

    def _availability(self, tool):
        """(available, reason). Unknown tool / missing binary = unavailable."""
        adapter = self._adapter(tool)
        if adapter is None:
            return False, "unknown tool (not in registry)"
        spec = getattr(adapter, "spec", None)
        if spec is not None and getattr(spec, "kind", "") == "external" \
                and getattr(spec, "binary", None):
            executor = getattr(self.ctx, "executor", None)
            try:
                available = executor.available(spec.binary) \
                    if executor is not None else None
            except Exception:
                available = None
            if available is False:
                return False, f"tool not installed: {spec.binary}"
        return True, ""

    def _params_for(self, tool, target, analysis, extra):
        """Build params for ``tool`` or return (None, missing_names)."""
        adapter = self._adapter(tool)
        if adapter is None:
            return None, ["<unknown tool>"]
        spec = getattr(adapter, "spec", None)
        declared = {p.name: p for p in getattr(spec, "params", []) or []}
        target_type = analysis["target_type"]
        host, url = derive_host_url(target)
        fill = {}
        if target_type == "email":
            fill = {"email": target, "target": host, "host": host,
                    "hostname": host, "domain": host, "url": url}
        elif target_type == "hash":
            fill = {"hash": target, "target": target}
        elif target_type in ("domain", "ip", "url"):
            category = str(getattr(spec, "category", "")).lower()
            fill = {"target": url if category == "web" else host,
                    "host": host, "hostname": host, "domain": host,
                    "url": url, "ip": host}
        params = {}
        for name in declared:
            if name in extra:
                params[name] = extra[name]
            elif name in fill:
                params[name] = fill[name]
        target_param = getattr(spec, "target_param", None)
        if target_param and target_param not in params:
            if target_param in extra:
                params[target_param] = extra[target_param]
            elif target_param in fill:
                params[target_param] = fill[target_param]
        missing = [name for name, p in declared.items()
                   if getattr(p, "required", False) and name not in params]
        if missing:
            return None, missing
        return params, []

    def plan(self, target, extra_params=None) -> list:
        """Deterministic rule-based plan for ``target``.

        Returns steps ``{tool, params, rationale, intrusive, available,
        reason}`` in profile order. Unavailable/unsatisfiable tools are
        included with ``available=False`` and a reason so the plan is
        auditable; :meth:`run` skips them without consuming budget.
        """
        target = str(target)
        analysis = analyze_target(target)
        extra = {**self.extra_params, **dict(extra_params or {})}
        steps = []
        for tool in self.tools:
            available, reason = self._availability(tool)
            params = {}
            if available:
                built, missing = self._params_for(tool, target, analysis, extra)
                if built is None:
                    available = False
                    reason = ("missing required params: "
                              + ", ".join(missing))
                else:
                    params = built
            steps.append({
                "tool": tool,
                "params": params,
                "rationale": f"{self.profile_name} profile step for "
                             f"{analysis['target_type']} target",
                "intrusive": is_intrusive(tool),
                "available": available,
                "reason": reason,
            })
        return steps

    # -- recommendation -------------------------------------------------------

    def recommend_next(self, findings, exclude=None) -> list:
        """Attack-chain recommendations, optionally LLM-ranked.

        The LLM sees only tool names + rationales and may reorder them;
        names it invents are dropped, and any failure keeps rule order.
        """
        recs = recommend_next(findings, exclude=exclude,
                              registry=self.registry)
        if self.llm_client is None or len(recs) < 2:
            return recs
        listing = "\n".join(
            f"{i + 1}. {r['tool']} - {r['rationale']}"
            for i, r in enumerate(recs))
        prompt = (
            "Rank these authorized-assessment next steps by likely value. "
            "Reply with tool names only, one per line, most valuable first. "
            "Do not add tools that are not listed.\n" + listing)
        try:
            reply = self.llm_client(prompt)
        except Exception:
            return recs
        if not isinstance(reply, str):
            return recs
        by_tool = {r["tool"]: r for r in recs}
        ranked, seen = [], set()
        for token in re.split(r"[^A-Za-z0-9_-]+", reply):
            if token in by_tool and token not in seen:
                seen.add(token)
                ranked.append(by_tool[token])
        # Anything the LLM omitted keeps its rule order at the end.
        ranked.extend(r for r in recs if r["tool"] not in seen)
        return ranked

    # -- execution ------------------------------------------------------------

    def _approved(self, tool, params) -> tuple[bool, str]:
        if not is_intrusive(tool):
            return True, ""
        if self.approval_callback is None:
            return False, "intrusive tool requires approval (no callback)"
        try:
            decision = self.approval_callback(tool, copy.deepcopy(params))
        except Exception as exc:
            return False, (f"approval callback raised "
                           f"{type(exc).__name__}: denied")
        if decision is True:
            return True, ""
        return False, "intrusive tool not approved"

    def run(self, target, extra_params=None) -> dict:
        """Execute the plan, observing findings and chaining next steps.

        Never raises for tool-level failures. Returns a dict with the
        plan, per-step results, findings, skipped steps (with reasons),
        final recommendations, the findings graph and a summary.
        """
        target = str(target)
        analysis = analyze_target(target)
        extra = {**self.extra_params, **dict(extra_params or {})}
        plan = self.plan(target, extra_params=extra)
        shared = self.shared_context
        if shared is not None:
            shared.register_agent(self.profile_name)
            if not shared.target:
                shared.target = target
            shared.send("plan", self.profile_name, "orchestrator",
                        {"target": target,
                         "tools": [s["tool"] for s in plan]})

        queue: list[dict] = []
        skipped: list[dict] = []
        seen_tools: set[str] = set()
        for step in plan:
            seen_tools.add(step["tool"])
            if step["available"]:
                queue.append(step)
            else:
                skipped.append({"tool": step["tool"],
                                "reason": step["reason"] or "unavailable",
                                "intrusive": step["intrusive"]})

        results: list[dict] = []
        findings: list = []
        executed = 0
        stopped_reason = ""
        scope_refused = False

        while queue:
            if executed >= self.step_budget:
                stopped_reason = "step budget exhausted"
                for step in queue:
                    skipped.append({"tool": step["tool"],
                                    "reason": "step budget exhausted",
                                    "intrusive": step["intrusive"]})
                queue = []
                break
            step = queue.pop(0)
            tool, params = step["tool"], dict(step["params"])

            if shared is not None:
                from sentinel.agents.intelligence import AgentTask
                _task, allowed, dup_reason = \
                    shared.tasks.claim_for_execution(AgentTask(
                        tool=tool,
                        target=str(params.get("target") or target),
                        params=params, assigned_agent=self.profile_name,
                        requested_by=self.profile_name,
                        rationale=step.get("rationale", "")))
                if not allowed:
                    skipped.append({"tool": tool, "reason": dup_reason,
                                    "intrusive": step["intrusive"]})
                    shared.record_step({
                        "specialist": self.profile_name, "tool": tool,
                        "params": params, "status": "skipped", "ok": False,
                        "error": None, "reason": dup_reason,
                        "findings": []})
                    continue
            approved, why = self._approved(tool, params)
            if not approved:
                skipped.append({"tool": tool, "reason": why,
                                "intrusive": True})
                if shared is not None:
                    shared.record_step({
                        "specialist": self.profile_name, "tool": tool,
                        "params": params, "status": "skipped", "ok": False,
                        "error": None, "reason": why, "findings": []})
                continue

            if self.rate_limiter is not None:
                try:
                    allowed = self.rate_limiter.try_acquire(target)
                except Exception:
                    allowed = False
                if not allowed:
                    skipped.append({"tool": tool,
                                    "reason": "rate limited for target",
                                    "intrusive": step["intrusive"]})
                    if shared is not None:
                        shared.record_step({
                            "specialist": self.profile_name, "tool": tool,
                            "params": params, "status": "skipped",
                            "ok": False, "error": None,
                            "reason": "rate limited for target",
                            "findings": []})
                    continue

            if shared is not None and not shared.budget.try_consume(
                    agent=self.profile_name, tool=tool):
                reason = (shared.budget.check(self.profile_name, tool)
                          or "global step budget exhausted")
                skipped.append({"tool": tool, "reason": reason,
                                "intrusive": step["intrusive"]})
                shared.record_step({
                    "specialist": self.profile_name, "tool": tool,
                    "params": params, "status": "skipped", "ok": False,
                    "error": None, "reason": reason, "findings": []})
                continue
            executed += 1  # every run_tool call counts against the budget
            try:
                result = self.registry.run_tool(tool, self.ctx, params)
            except Exception as exc:  # registry contract: never raise
                from sentinel.core.models import ToolResult
                result = ToolResult(tool=tool, target=target, ok=False,
                                    error=f"{type(exc).__name__}: {exc}")
            result_dict = result.to_dict() if hasattr(result, "to_dict") \
                else {"tool": tool, "ok": False, "error": "invalid result",
                      "findings": []}
            result_dict["intrusive"] = step["intrusive"]
            results.append(result_dict)
            if shared is not None:
                shared.record_step({
                    "specialist": self.profile_name, "tool": tool,
                    "params": params,
                    "status": ("executed" if result_dict.get("ok")
                               else "failed"),
                    "ok": bool(result_dict.get("ok")),
                    "error": result_dict.get("error"), "reason": "",
                    "findings": result_dict.get("findings") or []})
                for _finding in getattr(result, "findings", []) or []:
                    shared.add_finding(_finding, agent=self.profile_name)

            error = str(result_dict.get("error") or "")
            if not result_dict.get("ok") and error.startswith("out of scope"):
                # Scope refusal stops this branch; do not keep probing
                # the gate with the remaining queued tools.
                scope_refused = True
                stopped_reason = "scope refusal"
                for pending in queue:
                    skipped.append({"tool": pending["tool"],
                                    "reason": "scope refusal stopped branch",
                                    "intrusive": pending["intrusive"]})
                queue = []
                break

            new_findings = list(getattr(result, "findings", []) or [])
            findings.extend(new_findings)
            if not new_findings:
                continue
            # Observe -> recommend -> enqueue satisfiable, available,
            # not-yet-seen tools (each tool runs at most once per run).
            for rec in self.recommend_next(new_findings, exclude=seen_tools):
                rec_tool = rec["tool"]
                seen_tools.add(rec_tool)
                available, reason = self._availability(rec_tool)
                if not available:
                    skipped.append({"tool": rec_tool, "reason": reason,
                                    "intrusive": rec["intrusive"]})
                    continue
                built, missing = self._params_for(rec_tool, target,
                                                  analysis, extra)
                if built is None:
                    skipped.append({
                        "tool": rec_tool,
                        "reason": "missing required params: "
                                  + ", ".join(missing),
                        "intrusive": rec["intrusive"]})
                    continue
                queue.append({"tool": rec_tool, "params": built,
                              "rationale": rec["rationale"],
                              "intrusive": rec["intrusive"],
                              "available": True, "reason": ""})

        if not stopped_reason:
            stopped_reason = "plan complete"
        by_severity: dict[str, int] = {}
        for finding in findings:
            sev = getattr(finding, "severity", "info")
            value = str(getattr(sev, "value", sev)).lower()
            by_severity[value] = by_severity.get(value, 0) + 1

        self.findings = findings
        self.graph = build_findings_graph(findings, target=target)
        return {
            "target": target,
            "profile": self.profile_name,
            "target_analysis": analysis,
            "plan": plan,
            "results": results,
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f
                         for f in findings],
            "skipped": skipped,
            "recommendations": self.recommend_next(
                findings, exclude=seen_tools),
            "graph": self.graph,
            "shared_context": (shared.snapshot()
                               if shared is not None else None),
            "summary": {
                "steps_executed": executed,
                "step_budget": self.step_budget,
                "budget_exhausted": executed >= self.step_budget
                                    and bool(skipped),
                "scope_refused": scope_refused,
                "stopped_reason": stopped_reason,
                "findings": len(findings),
                "by_severity": by_severity,
                "skipped": len(skipped),
            },
        }
