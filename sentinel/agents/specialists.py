"""SENTINEL specialist agents.

Eleven specialists as data (:data:`SPECIALISTS`) plus thin classes.
Tool-running specialists compose :class:`AssessmentAgent` for planning
(param building, availability) but execution goes through
:func:`execute_steps`, which enforces the safety rules on top of the
registry/policy gate:

* every execution is ``registry.run_tool`` -- scope, param validation
  and audit are inherited, never bypassed;
* intrusive tools (the base set *plus* additions in
  :data:`EXTRA_INTRUSIVE_TOOLS`, e.g. AD/wireless attack tools, burp,
  wapiti) run only when ``approval_callback(tool, params)`` returns
  exactly ``True``; no callback / falsy / raising callback = skip.
  The callback gets a deep copy, so it cannot redirect execution;
* a hard step budget counts every ``run_tool`` call;
* :class:`ExecutionMemory` never repeats an identical
  ``(tool, params)`` action, failed or successful;
* a scope refusal stops the branch instead of probing the gate again;
* unknown / not-installed / unsatisfiable tools are skipped and
  recorded, never raised.

Offline specialists (EvidenceValidation, RiskAnalysis, Reporting, and
the enrichment half of VulnIntel) do no network I/O.  Threat-intel
enrichment is injected: pass any object with a callable ``enrich``
(duck-typed) or a plain callable.  ``enrich(finding_dict)`` may return
a dict of metadata to merge (``tool``/``target``/``title`` keys are
stripped -- enrichment can never rewrite a finding's identity) or
``None``.  Exceptions are ignored: enrichment is best-effort.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass

from sentinel.agents.agent import (
    MAX_STEP_BUDGET,
    AssessmentAgent,
    is_intrusive as _is_intrusive_base,
)

__all__ = [
    "SPECIALISTS", "SPECIALIST_ORDER", "SPECIALIST_ALIASES",
    "EXTRA_INTRUSIVE_TOOLS", "GENERIC_CLI_TOOLS", "is_intrusive_tool",
    "SpecialistDefinition", "SpecialistAgent", "ExecutionMemory",
    "execute_steps", "finding_to_dict", "normalize_finding",
    "get_specialist", "specialist_class",
    "ReconAgent", "NetworkAgent", "WebAgent", "VulnIntelAgent",
    "CloudAgent", "APIAgent", "SourceCodeAgent", "ConfigAuditAgent",
    "EvidenceValidationAgent", "RiskAnalysisAgent", "ReportingAgent",
]

# ---------------------------------------------------------------------------
# Intrusive classification
# ---------------------------------------------------------------------------

EXTRA_INTRUSIVE_TOOLS = frozenset({
    # Web active scanners / exploitation
    "wapiti", "burp", "burpsuite", "zap-active-scan", "xsstrike",
    "commix", "tplmap", "nosqlmap",
    # AD / Windows attack paths
    "bloodhound", "bloodhound-python", "crackmapexec", "kerbrute",
    "mitm6", "responder", "ntlmrelayx", "secretsdump", "psexec",
    "smbexec", "wmiexec", "evil-winrm", "enum4linux",  # enum4linux-ng is enum-only
    # Wireless attack
    "aircrack-ng", "aireplay-ng", "airmon-ng", "bettercap", "wifite",
    "wifite2", "hcxdumptool", "mdk4", "reaver", "bully", "pixiewps",
    # Credential / brute force families
    "ncrack", "crowbar", "patator", "medusa", "hydra",
    # Active network attack / spoofing
    "ettercap", "arpspoof", "dsniff", "yersinia",
    # Cloud exploitation
    "pacu", "kube-hunter",
    # Active web probes (send crafted requests)
    "cache_poisoning_probe", "http_method_tampering_check",
    "rate_limit_probe",
})

# Generic CLI wrappers: never pulled in by capability discovery --
# they take free-form command params and have no scope target_param,
# so only an explicit, reviewed preference may ever run them.
GENERIC_CLI_TOOLS = frozenset({
    "aws", "az", "gcloud", "kubectl", "mongosh", "mysql", "psql",
    "redis-cli", "adb", "docker", "helm", "terraform",
})
_INTRUSIVE_PREFIXES_V3 = ("impacket-", "responder")


def is_intrusive_tool(tool) -> bool:
    """True if ``tool`` attacks rather than observes."""
    name = str(tool).strip().lower()
    return (_is_intrusive_base(name) or name in EXTRA_INTRUSIVE_TOOLS
            or name.startswith(_INTRUSIVE_PREFIXES_V3))


# ---------------------------------------------------------------------------
# Specialist definitions (data)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SpecialistDefinition:
    name: str                 # canonical id, e.g. "source_code"
    title: str                # display name, e.g. "SourceCode"
    objective: str
    keywords: tuple = ()      # objective-parsing keywords/phrases
    categories: tuple = ()    # preferred registry categories
    capabilities: tuple = ()  # capability tokens matched in tool names
    tools: tuple = ()         # preferred tools, in order (may be unregistered)
    inputs: tuple = ("target",)
    outputs: tuple = ("findings",)
    offline: bool = False     # True = never touches the network/tools

    def to_dict(self) -> dict:
        return {
            "name": self.name, "title": self.title,
            "objective": self.objective,
            "keywords": list(self.keywords),
            "categories": list(self.categories),
            "capabilities": list(self.capabilities),
            "tools": list(self.tools),
            "intrusive_tools": [t for t in self.tools if is_intrusive_tool(t)],
            "inputs": list(self.inputs), "outputs": list(self.outputs),
            "offline": self.offline,
        }


def _def(**kw) -> SpecialistDefinition:
    for key in ("keywords", "categories", "capabilities", "tools",
                "inputs", "outputs"):
        if key in kw:
            kw[key] = tuple(kw[key])
    return SpecialistDefinition(**kw)


SPECIALISTS: dict[str, SpecialistDefinition] = {d.name: d for d in [
    _def(
        name="recon", title="Recon",
        objective="Map the external footprint: DNS, subdomains, email "
                  "authentication, HTTP presence and OSINT.",
        keywords=["recon", "reconnaissance", "footprint", "subdomain",
                  "dns", "osint", "discovery", "enumerate domain",
                  "email impersonation", "spf", "dmarc", "whois"],
        categories=["dns", "osint", "email"],
        capabilities=["dns", "subdomain", "whois", "osint", "enum"],
        tools=["dns_records", "email_auth_check", "subdomain_enum",
               "whois", "reverse_dns", "dns_zone_transfer_check",
               "dnssec_check", "caa_check", "http_probe",
               "robots_sitemap", "subfinder", "amass", "httpx",
               "theharvester", "waybackurls", "gau", "dnsenum",
               "fierce", "shodan", "censys", "recon-ng", "spiderfoot",
               "wafw00f"],
        inputs=["target"],
        outputs=["findings", "assets", "next_steps"],
    ),
    _def(
        name="network", title="Network",
        objective="Network services, TLS/SSH posture, SMB/LDAP/AD and "
                  "wireless surface. Attack-path tools are intrusive "
                  "and approval-gated.",
        keywords=["network", "port scan", "ports", "smb", "ldap",
                  "kerberos", "active directory", " ad ", "domain controller",
                  "wireless", "wifi", "wi-fi", "ssh", "tls", "ssl",
                  "banner", "service enumeration"],
        categories=["network"],
        capabilities=["port", "banner", "smb", "ldap", "ssh", "ssl",
                      "tls", "snmp"],
        tools=["tcp_port_scan", "banner_grabber", "ping", "traceroute",
               "dig", "nmap", "rustscan", "sslscan", "ssh-audit",
               "testssl", "sslyze", "enum4linux-ng", "smbmap",
               "smb_signing_check", "rpcclient", "ldapsearch",
               "ldap_anonymous_bind_check", "snmp_community_check",
               "kismet", "masscan",
               # AD attack paths (intrusive)
               "netexec", "bloodhound-python", "impacket-getnpusers",
               "impacket-secretsdump", "impacket-psexec",
               "impacket-smbexec", "impacket-ntlmrelayx", "kerbrute",
               "evil-winrm", "responder", "responder-detect", "hydra",
               # Wireless attack (intrusive)
               "aircrack-ng", "aireplay-ng", "bettercap", "wifite"],
        inputs=["target"],
        outputs=["findings", "services", "next_steps"],
    ),
    _def(
        name="web", title="Web",
        objective="Web application assessment: headers, TLS, cookies, "
                  "CORS, content discovery and active web scanning "
                  "(active scanners are intrusive).",
        keywords=["web", "website", "http", "https", "headers", "xss",
                  "sql injection", "sqli", "wordpress", "cookie",
                  "cors", "csp", "hsts", "web app", "webapp"],
        categories=["web"],
        capabilities=["http", "header", "cookie", "cors", "tls",
                      "redirect", "directory"],
        tools=["http_probe", "security_headers_audit", "tls_inspect",
               "cookie_audit", "cors_check", "http_methods_check",
               "open_redirect_check", "robots_sitemap", "url_analyzer",
               "csp_evaluator", "hsts_check", "clickjacking_check",
               "mixed_content_check", "sri_check", "exposed_files_check",
               "directory_listing_check", "directory_discovery",
               "wafw00f", "katana", "httpx", "nikto", "nuclei",
               "sslscan", "testssl", "sslyze", "arjun", "dirsearch",
               "wpscan", "zap", "wapiti", "dalfox", "burp",
               "gobuster", "ffuf", "feroxbuster", "sqlmap"],
        inputs=["target"],
        outputs=["findings", "next_steps"],
    ),
    _def(
        name="vuln_intel", title="VulnIntel",
        objective="Vulnerability intelligence: CVE identification, "
                  "known-exploited/EPSS/CVSS enrichment via the "
                  "injected intel engine, and vuln scanners.",
        keywords=["vulnerability", "vulnerabilities", "cve", "kev",
                  "epss", "cvss", "threat intel", "intel", "exploited",
                  "patch", "known exploited"],
        categories=["vuln", "intel"],
        capabilities=["vuln", "cve", "intel", "scan"],
        tools=["ip_intel_offline", "nuclei", "trivy", "grype",
               "osv-scanner", "nikto", "wpscan", "shodan", "censys"],
        inputs=["target", "findings"],
        outputs=["findings", "enriched_findings", "next_steps"],
    ),
    _def(
        name="cloud", title="Cloud",
        objective="Cloud, container and Kubernetes posture.",
        keywords=["cloud", "aws", "azure", "gcp", "kubernetes", "k8s",
                  "docker", "container", "s3", "bucket", "terraform",
                  "iac"],
        categories=["cloud"],
        capabilities=["cloud", "kube", "docker", "container", "s3"],
        tools=["dns_records", "tls_inspect", "security_headers_audit",
               "http_probe", "prowler", "scoutsuite", "cloudsploit",
               "trivy", "grype", "syft", "checkov", "terrascan",
               "tfsec", "kube-bench", "kubeaudit", "kubescape",
               "polaris", "docker-bench-security", "dockle",
               "hadolint", "cloud_enum", "s3_bucket_check",
               "kube-hunter", "pacu"],
        inputs=["target"],
        outputs=["findings", "next_steps"],
    ),
    _def(
        name="api", title="API",
        objective="API security: endpoint/GraphQL discovery, auth and "
                  "JWT checks, CORS/methods, API scanners.",
        keywords=["api", "graphql", "rest", "endpoint", "jwt",
                  "openapi", "swagger", "grpc"],
        categories=["api"],
        capabilities=["api", "graphql", "jwt", "endpoint"],
        tools=["http_probe", "api_endpoint_discovery",
               "graphql_introspection_check", "cors_check",
               "http_methods_check", "security_headers_audit",
               "jwt_analyzer", "jwt_weakness_check", "arjun",
               "graphql-cop", "clairvoyance", "kiterunner",
               "grpc_reflection_probe", "cache_poisoning_probe",
               "http_method_tampering_check", "newman", "zap"],
        inputs=["target"],
        outputs=["findings", "next_steps"],
    ),
    _def(
        name="source_code", title="SourceCode",
        objective="Static analysis and secret/dependency scanning of "
                  "source code (needs a path/repo param).",
        keywords=["source code", "sourcecode", "code review", "sast",
                  "secret", "secrets", "leaked", "repository", "repo",
                  "dependency", "dependencies", "static analysis"],
        categories=["code", "sast", "source"],
        capabilities=["sast", "secret", "dependency", "code"],
        tools=["semgrep", "bandit", "gitleaks", "osv-scanner",
               "trufflehog", "detect-secrets", "trivy", "grype",
               "syft", "checkov", "hadolint", "codeql", "brakeman",
               "njsscan", "gosec"],
        inputs=["target", "path"],
        outputs=["findings", "next_steps"],
    ),
    _def(
        name="config_audit", title="ConfigAudit",
        objective="Host/container configuration and integrity audit "
                  "(CIS-style benchmarks, file integrity).",
        keywords=["config", "configuration", "hardening", "cis",
                  "benchmark", "compliance", "audit host", "integrity",
                  "baseline"],
        categories=["config", "host", "compliance"],
        capabilities=["audit", "benchmark", "integrity", "cis"],
        tools=["lynis", "openscap", "inspec", "aide", "hashdeep",
               "dockle", "kube-bench", "docker-bench-security",
               "checkov", "terrascan", "tfsec", "trivy", "polaris",
               "kubeaudit", "hadolint"],
        inputs=["target", "path"],
        outputs=["findings", "next_steps"],
    ),
    _def(
        name="evidence_validation", title="EvidenceValidation",
        objective="Re-check findings offline: evidence presence, "
                  "duplicates, conflicts and confidence scoring.",
        keywords=["validate evidence", "evidence validation",
                  "dedupe", "deduplicate", "confidence"],
        categories=[], capabilities=[], tools=[],
        inputs=["findings"], outputs=["validated_findings"],
        offline=True,
    ),
    _def(
        name="risk_analysis", title="RiskAnalysis",
        objective="Prioritize findings by severity, evidence/"
                  "confidence and KEV/EPSS/CVSS metadata when present.",
        keywords=["risk", "prioritize", "prioritise", "priority",
                  "triage"],
        categories=[], capabilities=[], tools=[],
        inputs=["findings"], outputs=["prioritized_findings"],
        offline=True,
    ),
    _def(
        name="reporting", title="Reporting",
        objective="Consolidated summary of an assessment (dict only; "
                  "no file writing).",
        keywords=["report", "reporting", "summary", "summarize",
                  "summarise"],
        categories=[], capabilities=[], tools=[],
        inputs=["findings", "steps"], outputs=["summary"],
        offline=True,
    ),
]}

SPECIALIST_ORDER = list(SPECIALISTS)  # canonical execution order
TOOL_SPECIALISTS = [n for n, d in SPECIALISTS.items() if not d.offline]
OFFLINE_SPECIALISTS = [n for n, d in SPECIALISTS.items() if d.offline]

SPECIALIST_ALIASES = {
    "vulnintel": "vuln_intel", "vuln-intel": "vuln_intel",
    "sourcecode": "source_code", "source-code": "source_code",
    "configaudit": "config_audit", "config-audit": "config_audit",
    "evidencevalidation": "evidence_validation",
    "evidence-validation": "evidence_validation",
    "riskanalysis": "risk_analysis", "risk-analysis": "risk_analysis",
    "ad": "network", "active-directory": "network",
    "wireless": "network",
}


def get_specialist(name) -> SpecialistDefinition:
    key = str(name).strip().lower().replace(" ", "_")
    key = SPECIALIST_ALIASES.get(key, key)
    if key not in SPECIALISTS:
        raise ValueError(
            f"unknown specialist: {name!r} (available: "
            f"{', '.join(SPECIALIST_ORDER)})")
    return SPECIALISTS[key]


# ---------------------------------------------------------------------------
# Finding normalization helpers
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3,
                  "critical": 4}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def finding_to_dict(finding) -> dict:
    """Normalize a Finding/dict to a plain dict, preserving extra keys."""
    if isinstance(finding, dict):
        out = dict(finding)
    elif hasattr(finding, "to_dict"):
        out = dict(finding.to_dict())
    else:
        out = {k: getattr(finding, k, "") for k in
               ("tool", "target", "title", "severity", "description",
                "evidence", "references")}
    sev = out.get("severity", "info")
    out["severity"] = str(getattr(sev, "value", sev)).lower()
    if out["severity"] not in _SEVERITY_RANK:
        out["severity"] = "info"
    for key in ("tool", "target", "title", "description", "evidence"):
        out[key] = str(out.get(key) or "")
    if not isinstance(out.get("references"), list):
        out["references"] = []
    return out


normalize_finding = finding_to_dict


def finding_text(finding: dict) -> str:
    return " ".join(str(finding.get(k, "")) for k in
                    ("tool", "title", "description", "evidence"))


def extract_cves(finding: dict) -> list:
    seen, out = set(), []
    for match in CVE_RE.findall(finding_text(finding)):
        cve = match.upper()
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
    return out


def enrich_finding(finding: dict, intel_engine) -> dict:
    """Best-effort intel enrichment; identity keys cannot be rewritten."""
    out = dict(finding)
    cves = extract_cves(out)
    if cves:
        out.setdefault("cve_ids", cves)
    text = finding_text(out).lower()
    if "known exploited" in text or re.search(r"\bkev\b", text):
        out.setdefault("kev", True)
    if intel_engine is None:
        return out
    enrich = getattr(intel_engine, "enrich", None)
    if not callable(enrich):
        enrich = intel_engine if callable(intel_engine) else None
    if enrich is None:
        return out
    try:
        extra = enrich(copy.deepcopy(out))
    except Exception:
        return out
    if isinstance(extra, dict):
        for key, value in extra.items():
            if key in ("tool", "target", "title"):
                continue  # enrichment never rewrites identity/scope
            out[key] = value
    return out


# ---------------------------------------------------------------------------
# Execution memory + gated step execution
# ---------------------------------------------------------------------------

class ExecutionMemory:
    """Identical ``(tool, params)`` actions are never repeated."""

    def __init__(self):
        self._attempted: dict[tuple, dict] = {}

    @staticmethod
    def key(tool, params) -> tuple:
        try:
            frozen = json.dumps(params or {}, sort_keys=True,
                                default=str)
        except (TypeError, ValueError):
            frozen = repr(sorted((params or {}).items()))
        return (str(tool).strip().lower(), frozen)

    def seen(self, tool, params):
        """Previous record for this exact action, or None."""
        return self._attempted.get(self.key(tool, params))

    def skip_reason(self, tool, params):
        prev = self.seen(tool, params)
        if prev is None:
            return None
        outcome = "succeeded" if prev["ok"] else "failed"
        return f"already {outcome} identical action (execution memory)"

    def record(self, tool, params, ok, error=None):
        self._attempted[self.key(tool, params)] = {
            "tool": str(tool), "ok": bool(ok), "error": error}

    def attempted_tools(self) -> set:
        return {tool for tool, _ in self._attempted}

    def __len__(self):
        return len(self._attempted)


def _approved(tool, params, approval_callback) -> tuple[bool, str]:
    if not is_intrusive_tool(tool):
        return True, ""
    if approval_callback is None:
        return False, "intrusive tool requires approval (no callback)"
    try:
        decision = approval_callback(tool, copy.deepcopy(params))
    except Exception as exc:
        return False, f"approval callback raised {type(exc).__name__}: denied"
    if decision is True:
        return True, ""
    return False, "intrusive tool not approved"


def execute_steps(registry, ctx, steps, *, specialist="",
                  budget=0, memory=None, approval_callback=None,
                  task_board=None, global_budget=None):
    """Execute planned steps through the registry gate.

    ``steps`` are plan dicts ``{tool, params, available, reason,
    intrusive, rationale}``.  Returns ``(records, findings, executed,
    scope_refused)``; records cover executed, failed and skipped steps.
    Only ``run_tool`` calls consume ``budget``.

    With ``task_board`` (agents.intelligence.TaskBoard) an
    identical action claimed by any other agent -- or already
    completed/failed -- is skipped as a duplicate before any approval
    prompt; a pending task delegated to this specialist is fulfilled.
    With ``global_budget`` each ``run_tool`` call also consumes the
    shared cross-agent budget (per-agent/per-tool/time caps).
    """
    memory = memory if memory is not None else ExecutionMemory()
    records, findings = [], []
    executed = 0
    scope_refused = False

    for index, step in enumerate(steps):
        tool = str(step["tool"])
        params = dict(step.get("params") or {})
        record = {
            "specialist": specialist or step.get("specialist", ""),
            "tool": tool, "params": params,
            "intrusive": is_intrusive_tool(tool),
            "rationale": step.get("rationale", ""),
            "status": "skipped", "ok": False, "error": None,
            "reason": "", "findings": [],
        }
        if scope_refused:
            record["reason"] = "scope refusal stopped branch"
            records.append(record)
            continue
        if not step.get("available", True):
            record["reason"] = step.get("reason") or "unavailable"
            records.append(record)
            continue
        repeat = memory.skip_reason(tool, params)
        if repeat:
            record["reason"] = repeat
            records.append(record)
            continue
        if executed >= budget:
            record["reason"] = "step budget exhausted"
            records.append(record)
            continue
        if task_board is not None:
            from sentinel.agents.intelligence import AgentTask
            _task, allowed, dup_reason = task_board.claim_for_execution(
                AgentTask(tool=tool,
                          target=str(params.get("target") or ""),
                          params=params, assigned_agent=specialist,
                          requested_by=specialist,
                          rationale=step.get("rationale", "")))
            if not allowed:
                record["reason"] = dup_reason
                records.append(record)
                continue
        approved, why = _approved(tool, params, approval_callback)
        if not approved:
            record["reason"] = why
            records.append(record)
            continue
        if global_budget is not None and not global_budget.try_consume(
                agent=specialist, tool=tool):
            record["reason"] = (global_budget.check(specialist, tool)
                                or "global step budget exhausted")
            records.append(record)
            continue

        executed += 1
        try:
            result = registry.run_tool(tool, ctx, params)
        except Exception as exc:  # registry contract: never raise
            from sentinel.core.models import ToolResult
            result = ToolResult(tool=tool, ok=False,
                                error=f"{type(exc).__name__}: {exc}")
        ok = bool(getattr(result, "ok", False))
        error = getattr(result, "error", None)
        step_findings = [finding_to_dict(f) for f in
                         (getattr(result, "findings", []) or [])]
        memory.record(tool, params, ok, error)
        record.update({
            "status": "executed" if ok else "failed",
            "ok": ok, "error": error, "findings": step_findings,
        })
        if not ok and str(error or "").startswith("out of scope"):
            record["status"] = "scope_refused"
            scope_refused = True
        records.append(record)
        findings.extend(step_findings)
    return records, findings, executed, scope_refused


# ---------------------------------------------------------------------------
# Specialist classes
# ---------------------------------------------------------------------------

class SpecialistAgent:
    """One specialist: plan via AssessmentAgent composition, execute
    via :func:`execute_steps` (intrusive set + memory + budget)."""

    definition_name = "recon"

    def __init__(self, registry=None, ctx=None, *, definition=None,
                 approval_callback=None, llm_client=None,
                 intel_engine=None, extra_params=None):
        self.definition = (definition if isinstance(
            definition, SpecialistDefinition)
            else get_specialist(definition or self.definition_name))
        self.name = self.definition.name
        self.registry = registry
        self.ctx = ctx
        self.approval_callback = approval_callback
        self.llm_client = llm_client
        self.intel_engine = intel_engine
        self.extra_params = dict(extra_params or {})

    # -- planning -----------------------------------------------------

    def _discovered_tools(self, registry) -> list:
        """Registry tools matching this specialist's categories that are
        not already preferred.  Non-intrusive only: capability
        discovery must never smuggle in an attack tool."""
        if registry is None or not self.definition.categories:
            return []
        preferred = {t.lower() for t in self.definition.tools}
        found = []
        by_category = getattr(registry, "by_category", None)
        grouped = {}
        if callable(by_category):
            try:
                grouped = by_category() or {}
            except Exception:
                grouped = {}
        for category in self.definition.categories:
            for adapter in grouped.get(category, []) or []:
                spec = getattr(adapter, "spec", None)
                name = getattr(spec, "name", "")
                if not name or name.lower() in preferred \
                        or is_intrusive_tool(name) \
                        or name.lower() in GENERIC_CLI_TOOLS:
                    continue
                param_names = {p.name for p in
                               getattr(spec, "params", []) or []}
                if param_names & {"command", "verb", "action"}:
                    continue  # generic command wrapper, see above
                found.append(name)
        return sorted(dict.fromkeys(found))[:15]

    def plan(self, target, registry=None, ctx=None,
             extra_params=None, tool_filter=None) -> list:
        """Deterministic plan steps annotated with this specialist.

        Unavailable tools stay in the plan with a reason (auditable);
        execution skips them without consuming budget.
        """
        registry = registry if registry is not None else self.registry
        ctx = ctx if ctx is not None else self.ctx
        if self.definition.offline or not self.definition.tools:
            return []
        if registry is None or ctx is None:
            raise ValueError("registry and ctx are required to plan")
        tools = list(self.definition.tools)
        tools += [t for t in self._discovered_tools(registry)
                  if t not in tools]
        if tool_filter is not None:
            wanted = {str(t).lower() for t in tool_filter}
            tools = [t for t in tools if t.lower() in wanted]
            # Filtered branch tools the specialist does not prefer
            # (e.g. gitleaks under SourceCode is preferred; sslscan
            # under Web is preferred) -- keep filter order for any
            # explicitly requested tool not in the preference list.
            for tool in tool_filter:
                if str(tool).lower() not in {t.lower() for t in tools}:
                    tools.append(str(tool))
        if not tools:
            return []
        extra = {**self.extra_params, **dict(extra_params or {})}
        planner = AssessmentAgent(
            registry, ctx, {"name": self.name, "tools": tools},
            step_budget=0, extra_params=extra)
        steps = planner.plan(str(target), extra_params=extra)
        for step in steps:
            step["specialist"] = self.name
            step["intrusive"] = is_intrusive_tool(step["tool"])
            step["rationale"] = (
                f"{self.definition.title}: {self.definition.objective}")
        return steps

    # -- execution ------------------------------------------------------

    def run(self, target, *, step_budget=25, memory=None,
            extra_params=None, tool_filter=None,
            shared_context=None) -> dict:
        if isinstance(step_budget, bool) \
                or not isinstance(step_budget, int) \
                or not (0 <= step_budget <= MAX_STEP_BUDGET):
            raise ValueError(
                f"step_budget must be an integer in [0, {MAX_STEP_BUDGET}]")
        steps = self.plan(target, extra_params=extra_params,
                          tool_filter=tool_filter)
        if shared_context is not None:
            shared_context.register_agent(self.name, self.definition.title)
            if not shared_context.target:
                shared_context.target = str(target)
        records, findings, executed, refused = execute_steps(
            self.registry, self.ctx, steps, specialist=self.name,
            budget=step_budget, memory=memory,
            approval_callback=self.approval_callback,
            task_board=(shared_context.tasks
                        if shared_context is not None else None),
            global_budget=(shared_context.budget
                           if shared_context is not None else None))
        recovery = []
        if shared_context is not None:
            for record in records:
                decision = shared_context.record_step(record)
                if decision is not None:
                    recovery.append({"tool": record["tool"],
                                     **decision.to_dict()})
            for finding in findings:
                shared_context.add_finding(finding, agent=self.name)
        return {
            "specialist": self.name, "target": str(target),
            "plan": steps, "steps": records, "findings": findings,
            "recovery_decisions": recovery,
            "shared_context": (shared_context.snapshot()
                               if shared_context is not None else None),
            "summary": {
                "steps_executed": executed, "step_budget": step_budget,
                "scope_refused": refused, "findings": len(findings),
                "skipped": sum(1 for r in records
                               if r["status"] == "skipped"),
            },
        }


class ReconAgent(SpecialistAgent):
    definition_name = "recon"


class NetworkAgent(SpecialistAgent):
    definition_name = "network"


class WebAgent(SpecialistAgent):
    definition_name = "web"


class CloudAgent(SpecialistAgent):
    definition_name = "cloud"


class APIAgent(SpecialistAgent):
    definition_name = "api"


class SourceCodeAgent(SpecialistAgent):
    definition_name = "source_code"


class ConfigAuditAgent(SpecialistAgent):
    definition_name = "config_audit"


class VulnIntelAgent(SpecialistAgent):
    definition_name = "vuln_intel"

    def enrich_findings(self, findings, intel_engine=None) -> list:
        """Annotate findings with CVE ids / KEV flags / intel metadata.

        Offline: the only external call is the injected intel engine,
        whose failures are ignored and which cannot rewrite a
        finding's tool/target/title.
        """
        engine = intel_engine if intel_engine is not None \
            else self.intel_engine
        return [enrich_finding(finding_to_dict(f), engine)
                for f in findings or []]


# ---------------------------------------------------------------------------
# Offline specialists
# ---------------------------------------------------------------------------

def _normalized_title(title: str) -> str:
    return re.sub(r"[^a-z0-9 ]+", " ", title.lower()).strip()


class EvidenceValidationAgent(SpecialistAgent):
    definition_name = "evidence_validation"

    def validate(self, findings) -> dict:
        """Evidence/duplicate/conflict checks + confidence, no network."""
        items = [finding_to_dict(f) for f in findings or []]
        seen: dict[tuple, int] = {}
        validated = []
        duplicates = conflicts = missing_evidence = 0
        for index, finding in enumerate(items):
            issues = []
            evidence = finding["evidence"].strip()
            if not evidence:
                issues.append("missing evidence")
                missing_evidence += 1
            if not finding["description"].strip():
                issues.append("missing description")
            if not finding["title"].strip():
                issues.append("missing title")
            key = (finding["target"].lower(),
                   _normalized_title(finding["title"]))
            duplicate_of = None
            conflict_with = []
            fingerprint = finding.get("fingerprint")
            for prev_index, prev in enumerate(items[:index]):
                same = (fingerprint and prev.get("fingerprint") == fingerprint) \
                    or (prev["target"].lower(),
                        _normalized_title(prev["title"])) == key
                if not same:
                    continue
                if prev["severity"] != finding["severity"]:
                    conflict_with.append(prev_index)
                elif duplicate_of is None:
                    duplicate_of = prev_index
            if duplicate_of is not None:
                issues.append(f"duplicate of finding {duplicate_of}")
                duplicates += 1
            if conflict_with:
                issues.append(
                    "conflicting severity with finding(s) "
                    + ", ".join(str(i) for i in conflict_with))
                conflicts += 1
            confidence = 0.5
            if evidence:
                confidence += 0.25 if len(evidence) >= 20 else 0.1
            else:
                confidence -= 0.25
            if finding["description"].strip():
                confidence += 0.1
            if finding["references"]:
                confidence += 0.1
            if duplicate_of is not None:
                confidence -= 0.2
            if conflict_with:
                confidence -= 0.15
            confidence = round(max(0.0, min(1.0, confidence)), 3)
            validated.append({
                "index": index, "finding": finding,
                "confidence": confidence, "issues": issues,
                "duplicate_of": duplicate_of,
                "conflicts_with": conflict_with,
                "has_evidence": bool(evidence),
            })
        avg = (round(sum(v["confidence"] for v in validated)
                     / len(validated), 3) if validated else 0.0)
        return {
            "validated": validated,
            "summary": {
                "total": len(items), "duplicates": duplicates,
                "conflicts": conflicts,
                "missing_evidence": missing_evidence,
                "average_confidence": avg,
            },
        }


def _as_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class RiskAnalysisAgent(SpecialistAgent):
    definition_name = "risk_analysis"

    def prioritize(self, findings, validated=None,
                   intel_engine=None) -> list:
        """Rank findings: severity, confidence, KEV/EPSS/CVSS, evidence."""
        engine = intel_engine if intel_engine is not None \
            else self.intel_engine
        confidences = {}
        if isinstance(validated, dict):
            for entry in validated.get("validated", []):
                confidences[entry.get("index")] = entry.get("confidence")
        ranked = []
        for index, raw in enumerate(findings or []):
            finding = enrich_finding(finding_to_dict(raw), engine)
            severity = finding["severity"]
            score = _SEVERITY_RANK[severity] * 25.0
            rationale = [f"severity {severity}"]
            confidence = confidences.get(index)
            if confidence is None:
                confidence = 0.75 if finding["evidence"].strip() else 0.35
            score += float(confidence) * 20.0
            rationale.append(f"confidence {float(confidence):.2f}")
            if finding.get("kev") or finding.get("known_exploited") \
                    or finding.get("cisa_kev"):
                score += 30.0
                rationale.append("known-exploited (KEV)")
            epss = _as_float(finding.get("epss"))
            if epss is not None:
                score += max(0.0, min(1.0, epss)) * 20.0
                rationale.append(f"EPSS {epss:.3f}")
            cvss = _as_float(finding.get("cvss")
                             or finding.get("cvss_score"))
            if cvss is not None:
                score += max(0.0, min(10.0, cvss)) * 2.0
                rationale.append(f"CVSS {cvss:.1f}")
            if finding["evidence"].strip():
                score += 5.0
                rationale.append("evidence present")
            if finding.get("cve_ids"):
                rationale.append("CVE: " + ", ".join(finding["cve_ids"]))
            score = round(score, 2)
            priority = ("P1" if score >= 100 else "P2" if score >= 70
                        else "P3" if score >= 40 else "P4")
            ranked.append({
                "finding": finding, "score": score,
                "priority": priority, "rationale": rationale,
                "confidence": round(float(confidence), 3),
            })
        ranked.sort(key=lambda r: (-r["score"],
                                   -_SEVERITY_RANK[r["finding"]["severity"]],
                                   r["finding"]["title"]))
        return ranked


class ReportingAgent(SpecialistAgent):
    definition_name = "reporting"

    def summarize(self, *, objective="", target="", steps=None,
                  findings=None, prioritized=None, next_steps=None,
                  agents_used=None, validation=None,
                  scope_refused=False, step_budget=None,
                  steps_executed=None) -> dict:
        """Consolidated summary dict.  Writes no files."""
        steps = steps or []
        findings = [finding_to_dict(f) for f in findings or []]
        by_severity: dict[str, int] = {}
        by_tool: dict[str, int] = {}
        for finding in findings:
            by_severity[finding["severity"]] = \
                by_severity.get(finding["severity"], 0) + 1
            by_tool[finding["tool"]] = by_tool.get(finding["tool"], 0) + 1
        by_status: dict[str, int] = {}
        for step in steps:
            status = step.get("status", "unknown")
            by_status[status] = by_status.get(status, 0) + 1
        top = []
        for entry in (prioritized or [])[:5]:
            finding = entry.get("finding", entry)
            top.append({
                "title": finding.get("title", ""),
                "severity": finding.get("severity", "info"),
                "tool": finding.get("tool", ""),
                "priority": entry.get("priority"),
                "score": entry.get("score"),
            })
        executed = steps_executed if steps_executed is not None else \
            by_status.get("executed", 0) + by_status.get("failed", 0) \
            + by_status.get("scope_refused", 0)
        headline = (
            f"{len(findings)} finding(s) for {target or 'target'} "
            f"({by_severity.get('critical', 0)} critical, "
            f"{by_severity.get('high', 0)} high) from "
            f"{executed} executed step(s)"
            + ("; scope refusal stopped a branch" if scope_refused else ""))
        return {
            "headline": headline,
            "objective": objective, "target": target,
            "agents_used": list(agents_used or []),
            "findings": len(findings),
            "by_severity": by_severity, "by_tool": by_tool,
            "steps": len(steps), "by_status": by_status,
            "steps_executed": executed, "step_budget": step_budget,
            "skipped": by_status.get("skipped", 0),
            "failed": by_status.get("failed", 0),
            "scope_refused": bool(scope_refused),
            "top_findings": top,
            "next_steps": len(next_steps or []),
            "validation": (validation or {}).get("summary")
                          if isinstance(validation, dict) else None,
        }


_SPECIALIST_CLASSES = {
    "recon": ReconAgent, "network": NetworkAgent, "web": WebAgent,
    "vuln_intel": VulnIntelAgent, "cloud": CloudAgent, "api": APIAgent,
    "source_code": SourceCodeAgent, "config_audit": ConfigAuditAgent,
    "evidence_validation": EvidenceValidationAgent,
    "risk_analysis": RiskAnalysisAgent, "reporting": ReportingAgent,
}


def specialist_class(name):
    return _SPECIALIST_CLASSES[get_specialist(name).name]
