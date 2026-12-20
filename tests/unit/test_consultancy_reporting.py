"""consultancy reporting (Markdown/HTML/CSV/comparison)."""
import csv
import io

from sentinel.core.models import Finding, Severity
from sentinel.reporting.consultancy import (
    REMEDIATION_LIBRARY, assessment_comparison, compliance_mapping,
    csv_safe, finding_category, remediation_for,
    render_comparison_html, render_comparison_markdown,
    render_consultancy_csv, render_consultancy_html,
    render_consultancy_markdown, risk_score)

XSS = '<script>alert("x")</script>'


def findings():
    return [
        Finding(tool="web_scan", target="https://127.0.0.1/",
                title=f"SQL injection in search {XSS}",
                severity=Severity.CRITICAL,
                description="Unsanitised input reaches the query.",
                evidence=f"GET /?q=' OR 1=1 {XSS}",
                references=["https://example.com/advisory",
                            "javascript:alert(1)"]),
        Finding(tool="headers", target="https://127.0.0.1/",
                title="Missing Content-Security-Policy",
                severity=Severity.HIGH, description="No CSP header."),
        Finding(tool="dns_check", target="example.test",
                title="=formula DMARC record missing",
                severity=Severity.MEDIUM),
        {"tool": "tls_check", "target": "example.test",
         "title": "Weak TLS certificate cipher", "severity": "low",
         "description": "", "evidence": "", "references": []},
    ]


META = {"client": "Acme (lab)", "assessor": "N0PERM",
        "api_token": "must-not-appear",
        "scope": {"domains": ["example.test"], "allow_localhost": True}}


def test_markdown_sections_and_content():
    md = render_consultancy_markdown(
        findings(), "lab-engagement", metadata=META,
        enriched={findings()[0].title: {"cvss": 9.8, "epss": 0.5}},
        timeline=[{"ts": "2026-01-01T09:00:00", "event": "kickoff"}],
        audit=[{"ts": "2026-01-01T10:00:00", "tool": "web_scan",
                "target": "https://127.0.0.1/", "ok": True}],
        tools=[{"name": "nmap", "description": "port scanner"}],
        generated_at="2026-01-02T00:00:00+00:00")
    for section in ("Executive summary", "Scope and methodology",
                    "Severity distribution", "Risk prioritisation",
                    "Affected assets", "Technical findings",
                    "Compliance mapping", "Assessment timeline",
                    "Appendix: tools used"):
        assert section in md, section
    assert "lab-engagement" in md and "Acme (lab)" in md
    assert "must-not-appear" not in md          # secret keys dropped
    assert "parameterised queries" in md        # SQLi remediation
    assert "Content-Security-Policy" in md      # header remediation
    assert "p=reject" in md                     # DMARC remediation
    assert "OWASP" in md and "A03:2021" in md   # compliance mapping
    assert "CIS" in md and "NIST CSF" in md and "CWE-89" in md
    assert "not certification" in md
    assert "kickoff" in md and "web_scan" in md and "nmap" in md
    assert "cvss: 9.8" in md
    # Formula-looking title neutralised in tables.
    assert "'=formula" in md


def test_markdown_empty_and_dict_engagement():
    md = render_consultancy_markdown([], {"engagement": "empty-lab"})
    assert "empty-lab" in md and "No findings recorded" in md
    assert "does not" in md  # absence != secure


def test_html_escaped_branded_self_contained():
    page = render_consultancy_html(findings(), f"eng {XSS}", metadata=META)
    assert XSS not in page
    assert "&lt;script&gt;" in page
    assert 'href="javascript:' not in page
    assert 'href="https://example.com/advisory"' in page
    for color in ("#FAF6EE", "#12261D", "#A63D0A"):
        assert color in page
    assert "purple" not in page.lower()
    assert "must-not-appear" not in page
    assert "<script" not in page.lower()        # no scripts at all
    for section in ("Executive summary", "Risk prioritisation",
                    "Affected assets", "Technical findings",
                    "Compliance mapping", "Assessment timeline",
                    "Appendix: tools used"):
        assert section in page, section
    assert "Remediation:" in page


def test_category_remediation_compliance_heuristics():
    assert finding_category("Reflected XSS in comment") == "xss"
    assert finding_category("SPF record missing") == \
        "email-authentication"
    assert finding_category("something entirely novel") == "general"
    assert "output-encode" in remediation_for("xss")
    assert remediation_for("csp") == \
        REMEDIATION_LIBRARY["security-headers"]
    mapping = compliance_mapping("SQL injection found")
    assert mapping["cwe"] == "CWE-89"
    assert mapping["owasp"].startswith("A03:2021")
    assert mapping["cis"] and mapping["nist_csf"]
    assert mapping["heuristic"] is True
    default = compliance_mapping("novel observation")
    assert default["category"] == "general" and default["owasp"]


def test_risk_score_and_csv_safety():
    crit = {"severity": "critical", "title": "t"}
    assert risk_score(crit) == 100
    assert risk_score({"severity": "low"}, {"cvss": 9.0}) == 90
    assert risk_score({"severity": "info"}, {"epss": 1.0}) == 15
    assert csv_safe("=2+2") == "'=2+2"
    assert csv_safe("-cmd") == "'-cmd"
    assert csv_safe("-5") == "-5"
    rows = list(csv.DictReader(io.StringIO(
        render_consultancy_csv(findings()))))
    assert rows[0]["severity"] == "critical"
    assert rows[0]["category"] == "sql-injection"
    assert rows[0]["remediation"]
    formula = next(r for r in rows if "DMARC" in r["title"])
    assert formula["title"].startswith("'=")


def test_assessment_comparison_logic():
    baseline = [
        {"tool": "a", "target": "h1", "title": "Old issue",
         "severity": "high"},
        {"tool": "a", "target": "h1", "title": "Staying issue",
         "severity": "medium", "evidence": "first sighting"},
        {"tool": "b", "target": "h2", "title": "Worsening issue",
         "severity": "low"},
    ]
    current = [
        {"tool": "a", "target": "h1", "title": "Staying issue",
         "severity": "medium", "evidence": "refreshed evidence"},
        {"tool": "b", "target": "h2", "title": "Worsening issue",
         "severity": "critical"},
        {"tool": "c", "target": "h3", "title": "Brand new issue",
         "severity": "high"},
    ]
    cmp_ = assessment_comparison(baseline, current)
    assert [f["title"] for f in cmp_["new"]] == ["Brand new issue"]
    assert [f["title"] for f in cmp_["resolved"]] == ["Old issue"]
    assert {f["title"] for f in cmp_["persistent"]} == \
        {"Staying issue", "Worsening issue"}
    worsening = next(f for f in cmp_["persistent"]
                     if f["title"] == "Worsening issue")
    assert worsening["previous_severity"] == "low"
    assert worsening["severity_changed"] is True
    assert cmp_["severity_delta"] == {
        "critical": 1, "high": 0, "medium": 0, "low": -1, "info": 0,
        "total": 0}
    assert cmp_["counts"] == {"baseline": 3, "current": 3, "new": 1,
                              "resolved": 1, "persistent": 2}

    md = render_comparison_markdown(baseline, current, engagement="lab")
    assert "Brand new issue" in md and "Old issue" in md
    assert "Severity delta" in md and "critical | +1" in md
    # Pre-computed comparison dict is accepted too.
    assert render_comparison_markdown(cmp_) .count("Brand new issue") == 1
    page = render_comparison_html(baseline, current)
    assert "Brand new issue" in page and "#A63D0A" in page
    assert assessment_comparison([], [])["counts"]["baseline"] == 0
