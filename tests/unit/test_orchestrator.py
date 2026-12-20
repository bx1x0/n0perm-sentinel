"""Unit tests: specialists + orchestrator (scripted stubs, offline)."""
import pytest

from sentinel.adapters.base import BuiltinAdapter
from sentinel.agents.orchestrator import (
    OrchestratorAgent,
    correlate_findings,
    select_specialists_for_objective,
)
from sentinel.agents.specialists import (
    SPECIALISTS,
    EvidenceValidationAgent,
    ReportingAgent,
    RiskAnalysisAgent,
    VulnIntelAgent,
    WebAgent,
    get_specialist,
    is_intrusive_tool,
    specialist_class,
)
from sentinel.core.context import ExecutionContext
from sentinel.core.models import Finding, ParamSpec, Severity, ToolSpec
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope


def make_adapter(name, findings=(), category="test", network=True,
                 required=(), fail=False, kind="builtin", binary=None):
    executed = []

    class Fake(BuiltinAdapter):
        spec = ToolSpec(
            name=name, category=category, description=name, kind=kind,
            binary=binary, network=network,
            target_param="target" if network else None,
            params=([ParamSpec("target", required=True)] if network
                    else [ParamSpec(p, required=True) for p in required]))

        def run_local(self, ctx, params):
            executed.append(dict(params))
            if fail:
                raise RuntimeError("stub failure")
            return [Finding(tool=name,
                            target=params.get("target", "example.com"),
                            title=t, severity=Severity(s),
                            description=d, evidence=e)
                    for t, s, d, e in findings]

    fake = Fake()
    fake.executed = executed
    return fake


def ctx_for(*domains):
    # local-artifact tools (gitleaks path=...) need the artifact
    # declared in the engagement, not just a domain scope.
    return ExecutionContext(scope=Scope(domains=list(domains), local_artifacts=["/tmp"]), dns_resolver=lambda host: ["93.184.216.34"])


def registry_with(*adapters):
    registry = Registry()
    for adapter in adapters:
        registry.register(adapter)
    return registry


# ------------------------------------------------------------- definitions

def test_eleven_specialists_with_contracts():
    assert [d.title for d in SPECIALISTS.values()] == [
        "Recon", "Network", "Web", "VulnIntel", "Cloud", "API",
        "SourceCode", "ConfigAudit", "EvidenceValidation",
        "RiskAnalysis", "Reporting"]
    for definition in SPECIALISTS.values():
        assert definition.objective
        assert definition.inputs and definition.outputs
        assert specialist_class(definition.name) is not None
        assert definition.to_dict()["name"] == definition.name


def test_tool_names_present():
    assert {"semgrep", "bandit", "gitleaks", "osv-scanner"} <= \
        set(SPECIALISTS["source_code"].tools)
    assert {"lynis", "openscap", "inspec", "aide", "hashdeep",
            "dockle"} <= set(SPECIALISTS["config_audit"].tools)
    assert {"wapiti", "dalfox", "burp", "sslscan"} <= \
        set(SPECIALISTS["web"].tools)
    assert {"sslscan", "ssh-audit"} <= set(SPECIALISTS["network"].tools)
    # AD / wireless names live under Network, flagged intrusive.
    network = SPECIALISTS["network"]
    for tool in ("impacket-secretsdump", "bloodhound-python",
                 "aircrack-ng", "aireplay-ng", "bettercap", "wifite",
                 "evil-winrm", "netexec"):
        assert tool in network.tools and is_intrusive_tool(tool)
    assert not is_intrusive_tool("enum4linux-ng")
    assert not is_intrusive_tool("sslscan")
    assert is_intrusive_tool("wapiti") and is_intrusive_tool("burp")


def test_get_specialist_aliases_and_unknown():
    assert get_specialist("VulnIntel").name == "vuln_intel"
    assert get_specialist("source-code").name == "source_code"
    with pytest.raises(ValueError):
        get_specialist("nope")


# --------------------------------------------------------------- selection

@pytest.mark.parametrize("objective,expected_first", [
    ("recon and subdomain discovery", "recon"),
    ("network port scan and smb enumeration", "network"),
    ("web application headers and xss", "web"),
    ("cloud aws kubernetes posture", "cloud"),
    ("api graphql endpoint security", "api"),
    ("source code sast and leaked secrets", "source_code"),
    ("configuration hardening cis benchmark", "config_audit"),
    ("cve vulnerability intel and kev", "vuln_intel"),
])
def test_objective_selects_specialist(objective, expected_first):
    selected = select_specialists_for_objective(objective, "example.com")
    assert expected_first in selected
    assert selected[-3:] == ["evidence_validation", "risk_analysis",
                             "reporting"]


def test_generic_and_offline_only_objectives():
    generic = select_specialists_for_objective("assess it", "example.com")
    assert generic[:2] == ["recon", "web"]
    offline = select_specialists_for_objective("prioritize risk and report")
    assert offline == ["evidence_validation", "risk_analysis", "reporting"]
    full = select_specialists_for_objective("full comprehensive assessment")
    assert len(full) == 11


# ------------------------------------------------------------ orchestrator

def test_consolidated_shape_and_capability_skipping():
    registry = registry_with(
        make_adapter("dns_records", category="dns", findings=[
            ("DNS records", "info", "A record", "example.com 192.0.2.1")]),
        make_adapter("nikto", category="web", kind="external",
                     binary="sentinel-definitely-missing-binary"),
    )
    orch = OrchestratorAgent(registry, ctx_for("example.com"),
                             step_budget=10)
    out = orch.run("recon", "example.com")
    assert {"objective", "target", "plan", "steps", "findings",
            "prioritized", "next_steps", "summary",
            "agents_used"} <= set(out)
    assert out["agents_used"][0] == "recon"
    assert out["agents_used"][-3:] == ["evidence_validation",
                                       "risk_analysis", "reporting"]
    assert len(out["findings"]) == 1
    assert out["summary"]["findings"] == 1
    assert out["summary"]["steps_executed"] == 1
    # Unregistered preferred tools recorded as skipped, not raised.
    skipped = {s["tool"]: s["reason"] for s in out["steps"]
               if s["status"] == "skipped"}
    assert "unknown tool" in skipped["subfinder"]
    assert out["plan"][0]["specialist"] == "recon"


def test_missing_binary_skipped_gracefully():
    registry = registry_with(make_adapter(
        "nikto", category="web", kind="external",
        binary="sentinel-definitely-missing-binary"))
    out = OrchestratorAgent(registry, ctx_for("example.com")).run(
        "web", "example.com")
    nikto = [s for s in out["steps"] if s["tool"] == "nikto"][0]
    assert nikto["status"] == "skipped"
    assert "not installed" in nikto["reason"]
    assert out["summary"]["steps_executed"] == 0


def test_capability_discovery_runs_nonintrusive_category_match():
    custom = make_adapter("custom_header_check", category="web",
                          findings=[("Custom", "low", "d", "evidence here")])
    intrusive = make_adapter("hydra", category="web")  # not a web preference
    registry = registry_with(custom, intrusive)
    out = OrchestratorAgent(registry, ctx_for("example.com")).run(
        "web headers", "example.com")
    assert len(custom.executed) == 1
    assert intrusive.executed == []  # discovery never smuggles attack tools
    assert all(s["tool"] != "hydra" for s in out["steps"])


def test_branch_open_web_port_to_web_specialist():
    registry = registry_with(
        make_adapter("tcp_port_scan", category="network", findings=[
            ("Open port", "info", "443/tcp https service open",
             "443/tcp open")]),
        make_adapter("http_probe", category="web", findings=[
            ("HTTP 200", "info", "web server", "HTTP/1.1 200 OK")]),
    )
    out = OrchestratorAgent(registry, ctx_for("example.com")).run(
        "network port scan", "example.com")
    assert "web" in out["agents_used"]
    assert any(s["tool"] == "http_probe" and s["status"] == "executed"
               for s in out["steps"])


def test_branch_tls_weakness_to_sslscan():
    registry = registry_with(
        make_adapter("dns_records", category="dns", findings=[
            ("Expired TLS certificate", "high",
             "certificate expired", "notAfter=2020-01-01")]),
        make_adapter("sslscan", category="network", findings=[
            ("Weak cipher", "medium", "TLS1.0 enabled", "TLSv1.0")]),
    )
    out = OrchestratorAgent(registry, ctx_for("example.com")).run(
        "recon", "example.com")
    assert any(s["tool"] == "sslscan" and s["status"] == "executed"
               for s in out["steps"])


def test_branch_leaked_secret_to_gitleaks():
    registry = registry_with(
        make_adapter("dns_records", category="dns", findings=[
            ("Leaked secret in repo", "high",
             "hardcoded api key found", "api_key=...redacted")]),
        make_adapter("gitleaks", category="code", network=False,
                     required=("path",), findings=[
                         ("Secret found", "critical", "aws key",
                          "AKIA...redacted")]),
    )
    out = OrchestratorAgent(registry, ctx_for("example.com")).run(
        "recon", "example.com", extra_params={"path": "/tmp/repo"})
    gitleaks = [s for s in out["steps"] if s["tool"] == "gitleaks"]
    assert gitleaks and gitleaks[0]["status"] == "executed"
    assert gitleaks[0]["params"] == {"path": "/tmp/repo"}


def test_branch_cve_to_vuln_intel_with_enrichment():
    class Intel:
        def enrich(self, finding):
            if finding.get("cve_ids"):
                return {"kev": True, "epss": 0.9, "cvss": 9.8}
            return None

    registry = registry_with(
        make_adapter("dns_records", category="dns", findings=[
            ("Vulnerable service CVE-2024-12345", "critical",
             "known issue", "banner shows CVE-2024-12345")]),
        make_adapter("ip_intel_offline", category="osint"),
    )
    out = OrchestratorAgent(registry, ctx_for("example.com"),
                            intel_engine=Intel()).run("recon", "example.com")
    assert "vuln_intel" in out["agents_used"]
    top = out["prioritized"][0]
    assert top["finding"]["cve_ids"] == ["CVE-2024-12345"]
    assert top["finding"]["kev"] is True
    assert top["priority"] == "P1"
    assert any("KEV" in r for r in top["rationale"])


def test_global_step_budget_across_specialists():
    adapters = [make_adapter(name, category="web") for name in
                ("http_probe", "security_headers_audit", "cookie_audit",
                 "cors_check", "tls_inspect")]
    adapters.append(make_adapter("dns_records", category="dns"))
    orch = OrchestratorAgent(registry_with(*adapters),
                             ctx_for("example.com"), step_budget=2)
    out = orch.run("recon and web assessment", "example.com")
    assert out["summary"]["steps_executed"] == 2
    assert out["summary"]["budget_exhausted"] is True
    assert any(s["reason"] == "step budget exhausted"
               for s in out["steps"])


def test_no_repeat_failed_or_successful_action():
    failing = make_adapter("dns_records", category="dns", fail=True)
    ok = make_adapter("email_auth_check", category="email")
    orch = OrchestratorAgent(registry_with(failing, ok),
                             ctx_for("example.com"))
    orch.run("recon", "example.com")
    out2 = orch.run("recon", "example.com")
    assert len(failing.executed) == 1
    assert len(ok.executed) == 1
    reasons = {s["tool"]: s["reason"] for s in out2["steps"]}
    assert "already failed identical" in reasons["dns_records"]
    assert "already succeeded identical" in reasons["email_auth_check"]
    assert out2["summary"]["steps_executed"] == 0


def test_specialist_standalone_run():
    registry = registry_with(make_adapter(
        "http_probe", category="web",
        findings=[("HTTP 200", "info", "ok", "HTTP/1.1 200")]))
    agent = WebAgent(registry, ctx_for("example.com"))
    out = agent.run("example.com", step_budget=5)
    assert out["specialist"] == "web"
    assert out["summary"]["steps_executed"] == 1
    assert len(out["findings"]) == 1


# -------------------------------------------------------- offline specialists

def _finding(title, severity="high", evidence="solid evidence here",
             tool="t1", target="example.com", **extra):
    return {"tool": tool, "target": target, "title": title,
            "severity": severity, "description": "desc",
            "evidence": evidence, "references": [], **extra}


def test_evidence_validation_duplicates_conflicts_confidence():
    findings = [
        _finding("Weak TLS"),
        _finding("Weak TLS", tool="t2"),               # duplicate
        _finding("Weak TLS", severity="low", tool="t3"),  # conflict
        _finding("No evidence finding", evidence=""),
    ]
    result = EvidenceValidationAgent().validate(findings)
    assert result["summary"]["total"] == 4
    assert result["summary"]["duplicates"] == 1
    assert result["summary"]["conflicts"] == 1
    assert result["summary"]["missing_evidence"] == 1
    validated = result["validated"]
    assert validated[1]["duplicate_of"] == 0
    assert validated[2]["conflicts_with"] == [0, 1]
    assert validated[0]["confidence"] > validated[3]["confidence"]


def test_risk_analysis_kev_outranks_plain_high():
    findings = [
        _finding("Plain high", severity="high"),
        _finding("Exploited CVE-2023-99999", severity="high", kev=True,
                 epss=0.8),
        _finding("Info thing", severity="info"),
    ]
    ranked = RiskAnalysisAgent().prioritize(findings)
    assert ranked[0]["finding"]["title"].startswith("Exploited")
    assert ranked[-1]["finding"]["title"] == "Info thing"
    assert ranked[0]["score"] > ranked[1]["score"]


def test_vuln_intel_enrichment_hooks():
    agent = VulnIntelAgent(intel_engine=lambda f: {"epss": 0.5})
    enriched = agent.enrich_findings(
        [_finding("CVE-2024-00001 in banner")])
    assert enriched[0]["cve_ids"] == ["CVE-2024-00001"]
    assert enriched[0]["epss"] == 0.5
    # Broken intel engine is ignored, never raises.
    def boom(finding):
        raise RuntimeError("intel down")
    assert VulnIntelAgent(intel_engine=boom).enrich_findings(
        [_finding("x")])[0]["title"] == "x"


def test_reporting_summary_dict_no_files():
    summary = ReportingAgent().summarize(
        objective="web", target="example.com",
        steps=[{"status": "executed"}, {"status": "skipped"}],
        findings=[_finding("A"), _finding("B", severity="low")],
        agents_used=["web", "reporting"], step_budget=10)
    assert summary["findings"] == 2
    assert summary["by_severity"] == {"high": 1, "low": 1}
    assert summary["steps_executed"] == 1
    assert "example.com" in summary["headline"]


def test_correlation_groups_by_asset_and_similarity():
    findings = [
        _finding("Weak TLS certificate expired", tool="tls_inspect"),
        _finding("Weak TLS certificate expired!", tool="sslscan"),
        _finding("Missing CSP header", tool="headers"),
        _finding("Weak TLS certificate expired", tool="x",
                 target="other.example.com"),
    ]
    clusters = correlate_findings(findings)
    assert len(clusters) == 1
    assert clusters[0]["asset"] == "example.com"
    assert clusters[0]["finding_count"] == 2
    assert clusters[0]["tools"] == ["sslscan", "tls_inspect"]


def test_orchestrator_input_validation():
    registry = registry_with()
    with pytest.raises(ValueError):
        OrchestratorAgent(registry, ctx_for(), step_budget=-1)
    with pytest.raises(ValueError):
        OrchestratorAgent(registry, ctx_for(), step_budget=True)
    with pytest.raises(ValueError):
        OrchestratorAgent(registry, ctx_for(), intel_engine=object())
    orch = OrchestratorAgent(registry, ctx_for())
    with pytest.raises(ValueError):
        orch.run("", "example.com")
    with pytest.raises(ValueError):
        orch.run("web", "")
