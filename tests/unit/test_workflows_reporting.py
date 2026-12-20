"""Unit tests for sentinel.workflows and sentinel.reporting.

Uses a fake registry with stub adapters -- no network, no dependence on
which real adapters exist yet.
"""
import json
from types import SimpleNamespace

import pytest

from sentinel.core.models import Finding, ParamSpec, Severity, ToolResult, ToolSpec
from sentinel.reporting import render_html, render_json, render_markdown
from sentinel.workflows import WORKFLOWS, analyze_target, run_workflow

BUILTINS = ["dns_records", "email_auth_check", "subdomain_enum", "http_probe",
            "security_headers_audit", "tls_inspect", "cookie_audit",
            "cors_check", "tcp_port_scan", "banner_grabber", "robots_sitemap",
            "directory_discovery", "open_redirect_check", "http_methods_check"]
EXTERNALS = ["nmap", "subfinder", "httpx", "nuclei", "nikto", "gobuster",
             "trivy", "prowler", "kube-bench", "testssl"]


class StubAdapter:
    def __init__(self, name, kind="builtin", binary=None, target_param="target",
                 severity=Severity.INFO, fail=False):
        self.spec = ToolSpec(
            name=name, category="stub", description=f"stub {name}", kind=kind,
            binary=binary, network=True, target_param=target_param,
            params=[ParamSpec(target_param, "string", True)] if target_param else [])
        self.severity = severity
        self.fail = fail
        self.calls = []

    @property
    def name(self):
        return self.spec.name

    def execute(self, ctx, params):
        self.calls.append(dict(params))
        target = params.get(self.spec.target_param, "") if self.spec.target_param else ""
        if self.fail:
            return ToolResult(tool=self.spec.name, target=target, ok=False,
                              error="stub failure")
        finding = Finding(tool=self.spec.name, target=str(target),
                          title=f"{self.spec.name} finding",
                          severity=self.severity)
        return ToolResult(tool=self.spec.name, target=str(target), ok=True,
                          findings=[finding])


class FakeRegistry:
    """Mimics the registry contract: unknown/missing tools -> error result."""

    def __init__(self, adapters=(), unavailable=()):
        self._adapters = {a.spec.name: a for a in adapters}
        self.unavailable = set(unavailable)

    def register(self, adapter):
        self._adapters[adapter.spec.name] = adapter

    def get(self, name):
        return self._adapters.get(name)

    def all(self):
        return list(self._adapters.values())

    def names(self):
        return list(self._adapters)

    def by_category(self):
        return {"stub": self.all()}

    def capabilities(self):
        return [{"name": a.spec.name, "kind": a.spec.kind,
                 "binary": a.spec.binary,
                 "available": a.spec.name not in self.unavailable}
                for a in self.all()]

    def run_tool(self, name, ctx, params):
        adapter = self._adapters.get(name)
        if adapter is None:
            return ToolResult(tool=name, ok=False,
                              error=f"unknown tool: {name}")
        if name in self.unavailable:
            return ToolResult(
                tool=name, ok=False,
                error=f"tool not installed: {adapter.spec.binary or name}")
        result = adapter.execute(ctx, params)
        if ctx is not None and hasattr(ctx, "record"):
            ctx.record(result)
        return result


def make_registry(unavailable_externals=True):
    adapters = [StubAdapter(name) for name in BUILTINS]
    adapters += [StubAdapter(name, kind="external", binary=name)
                 for name in EXTERNALS]
    unavailable = EXTERNALS if unavailable_externals else []
    return FakeRegistry(adapters, unavailable=unavailable)


def make_ctx():
    recorded = []
    return SimpleNamespace(scope=None, executor=None, store=None, timeout=5,
                           recorded=recorded,
                           record=lambda result, argv=None: recorded.append(result))


# --- workflow definitions ---------------------------------------------------

def test_required_workflows_exist_with_steps():
    for name in ["recon", "web-assessment", "email-impersonation-check",
                 "cloud-posture", "full-assessment"]:
        assert name in WORKFLOWS
        assert WORKFLOWS[name]["description"]
        assert WORKFLOWS[name]["steps"]
        for step in WORKFLOWS[name]["steps"]:
            assert step["tool"]
            assert isinstance(step["params_template"], dict)


def test_workflows_reference_only_known_tool_names():
    referenced = {step["tool"] for wf in WORKFLOWS.values()
                  for step in wf["steps"]}
    # workflows may reference any tool in the real registry
    from sentinel.core.registry import default_registry
    assert referenced <= set(default_registry().names())
    assert set(BUILTINS) <= referenced  # builtins still exercised


def test_external_steps_are_optional():
    for wf in WORKFLOWS.values():
        for step in wf["steps"]:
            if step["tool"] in EXTERNALS:
                assert step["optional"], step


# --- run_workflow -----------------------------------------------------------

def test_run_workflow_bare_domain_derives_https_url_for_web_tools():
    registry = make_registry()
    outcome = run_workflow("web-assessment", registry, make_ctx(),
                           "example.com")
    assert outcome["workflow"] == "web-assessment"
    assert outcome["target"] == "example.com"
    probe = registry.get("http_probe")
    assert probe.calls[0]["target"] == "https://example.com"
    tls = registry.get("tls_inspect")
    assert tls.calls[0]["target"] == "example.com"  # host form for TLS/DNS
    summary = outcome["summary"]
    assert summary["total_steps"] == len(outcome["results"])
    assert summary["failed_required"] == 0
    assert summary["findings"] == len(outcome["findings"]) > 0
    assert sum(summary["by_severity"].values()) == summary["findings"]


def test_run_workflow_url_target_derives_host_for_dns_tools():
    registry = make_registry()
    outcome = run_workflow("recon", registry, make_ctx(),
                           "https://www.example.com:8443/path?q=1")
    dns = registry.get("dns_records")
    assert dns.calls[0]["target"] == "www.example.com"
    probe = registry.get("http_probe")
    assert probe.calls[0]["target"] == "https://www.example.com:8443/path?q=1"
    assert outcome["summary"]["failed_required"] == 0


def test_missing_external_binaries_are_skipped_not_fatal():
    registry = make_registry(unavailable_externals=True)
    outcome = run_workflow("full-assessment", registry, make_ctx(),
                           "example.com")
    summary = outcome["summary"]
    assert summary["skipped"] == len(EXTERNALS)
    assert summary["failed_required"] == 0
    assert summary["succeeded"] == len(BUILTINS)
    errors = [r["error"] for r in outcome["results"] if not r["ok"]]
    assert all("not installed" in e for e in errors)


def test_required_step_failure_continues_and_is_counted():
    registry = make_registry()
    registry.get("dns_records").fail = True
    outcome = run_workflow("recon", registry, make_ctx(), "example.com")
    # later steps still ran
    assert registry.get("http_probe").calls
    assert outcome["summary"]["failed_required"] == 1
    assert outcome["summary"]["failed"] >= 1


def test_unknown_tool_in_registry_becomes_error_result():
    registry = FakeRegistry([StubAdapter("dns_records")])
    outcome = run_workflow("email-impersonation-check", registry, make_ctx(),
                           "example.com")
    by_tool = {r["tool"]: r for r in outcome["results"]}
    assert by_tool["dns_records"]["ok"]
    assert not by_tool["email_auth_check"]["ok"]
    assert "unknown tool" in by_tool["email_auth_check"]["error"]


def test_run_workflow_unknown_name_raises():
    with pytest.raises(ValueError):
        run_workflow("nope", make_registry(), make_ctx(), "example.com")


def test_extra_params_merged_but_template_target_wins():
    registry = make_registry()
    run_workflow("recon", registry, make_ctx(), "example.com",
                 extra_params={"target": "evil.example", "depth": 2})
    # depth is undeclared on the stub spec, so it is dropped; target is
    # the workflow target, not the extra_param override.
    assert registry.get("dns_records").calls[0] == {"target": "example.com"}


def test_params_adapted_to_declared_target_param_name():
    adapter = StubAdapter("dns_records", target_param="domain")
    registry = FakeRegistry([adapter])
    run_workflow("email-impersonation-check", registry, make_ctx(),
                 "https://example.com/login")
    assert adapter.calls[0] == {"domain": "example.com"}


def test_target_not_injected_into_non_target_param():
    # e.g. trivy: target_param="path" must not receive a domain.
    adapter = StubAdapter("trivy", kind="external", binary="trivy",
                          target_param="path")
    registry = FakeRegistry([adapter])
    run_workflow("cloud-posture", registry, make_ctx(), "example.com")
    assert adapter.calls[0] == {}


# --- analyze_target -----------------------------------------------------------

@pytest.mark.parametrize("target,expected", [
    ("example.com", "domain"),
    ("sub.example.co.uk", "domain"),
    ("203.0.113.10", "ip"),
    ("2001:db8::1", "ip"),
    ("https://example.com/path", "url"),
    ("http://203.0.113.10:8080/", "url"),
    ("admin@example.com", "email"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hash"),          # MD5-length
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "hash"),                                              # SHA-256-length
    ("not a target!!", "unknown"),
    ("", "unknown"),
    ("ftp://example.com", "unknown"),
])
def test_analyze_target_types(target, expected):
    result = analyze_target(target)
    assert result["target_type"] == expected
    assert isinstance(result["recommended_workflows"], list)
    assert result["rationale"]
    for workflow in result["recommended_workflows"]:
        assert workflow in WORKFLOWS


def test_analyze_target_recommendations():
    assert "email-impersonation-check" in \
        analyze_target("admin@example.com")["recommended_workflows"]
    assert "web-assessment" in \
        analyze_target("https://example.com")["recommended_workflows"]
    assert "recon" in analyze_target("example.com")["recommended_workflows"]
    assert analyze_target("d41d8cd98f00b204e9800998ecf8427e")[
        "recommended_workflows"] == []


# --- reporting ----------------------------------------------------------------

def sample_findings():
    return [
        Finding(tool="http_probe", target="example.com", title="Info thing",
                severity=Severity.INFO),
        Finding(tool="tls_inspect", target="example.com",
                title="<script>alert(1)</script>",
                severity=Severity.CRITICAL,
                description="Bad <b>cert</b> & stuff",
                evidence="CN=<img src=x onerror=alert(1)>",
                references=["https://example.com/advisory",
                            "javascript:alert(1)"]),
        Finding(tool="dns_records", target="example.com", title="No DMARC",
                severity=Severity.HIGH),
        {"tool": "cookie_audit", "target": "example.com",
         "title": "Cookie flags", "severity": "medium",
         "description": "", "evidence": "", "references": []},
    ]


def test_render_json_structure_counts_and_sorting():
    payload = json.loads(render_json(sample_findings(), engagement="Acme Q3"))
    assert payload["engagement"] == "Acme Q3"
    assert payload["generated_at"]
    assert payload["summary"]["total"] == 4
    assert payload["summary"]["by_severity"] == {
        "critical": 1, "high": 1, "medium": 1, "low": 0, "info": 1}
    severities = [f["severity"] for f in payload["findings"]]
    assert severities == ["critical", "high", "medium", "info"]


def test_render_json_empty():
    payload = json.loads(render_json([]))
    assert payload["summary"]["total"] == 0
    assert payload["findings"] == []


def test_render_markdown_grouped_and_counted():
    md = render_markdown(sample_findings(), engagement="Acme <Q3>")
    assert "# N0PERM SENTINEL Report" in md
    assert "| critical | 1 |" in md
    assert "| info | 1 |" in md
    # grouped by severity, critical section before info section
    assert md.index("### Critical") < md.index("### Info")
    assert "No DMARC" in md


def test_render_markdown_empty():
    assert "No findings" in render_markdown([])


def test_render_html_identity_escaping_and_no_purple():
    html = render_html(sample_findings(), engagement="<b>Acme</b>")
    for color in ("#FAF6EE", "#12261D", "#A63D0A"):
        assert color in html
    assert "purple" not in html.lower()
    assert "#800080" not in html.lower()
    assert "violet" not in html.lower()
    # everything user-controlled is escaped
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x" not in html
    assert "<b>Acme</b>" not in html
    assert "&lt;b&gt;Acme&lt;/b&gt;" in html
    # non-http(s) references are not rendered as links
    assert 'href="javascript:' not in html
    assert 'href="https://example.com/advisory"' in html
    # severity summary + ordering: critical card before info card
    assert "Total findings: 4" in html
    assert html.index("&lt;script&gt;") < html.index("Info thing")


def test_render_html_empty():
    html = render_html([])
    assert "No findings recorded." in html
    assert "Total findings: 0" in html
