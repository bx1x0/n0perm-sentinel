"""dashboard server + SARIF/CSV/PDF/executive-summary reporting."""
import csv
import http.client
import io
import json
import re
import threading

import pytest

from sentinel.adapters.builtin_crypto import (HashIdentifierAdapter,
                                              PasswordStrengthAdapter)
from sentinel.adapters.builtin_web import HttpProbeAdapter
from sentinel.core.models import Finding, Severity
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope
from sentinel.core.store import EvidenceStore
from sentinel.dashboard import make_server
from sentinel.reporting.extra import (executive_summary, render_csv,
                                      render_pdf, render_sarif)

TOKEN = "test-token-123"


def seed_findings():
    return [
        Finding(tool="http_probe", target="https://127.0.0.1/",
                title="Admin panel exposed (no auth) \\ check",
                severity=Severity.CRITICAL,
                description="Panel reachable without authentication.",
                evidence="GET /admin -> 200 (ok)",
                references=["https://example.com/advisory"]),
        Finding(tool="security_headers_audit", target="https://127.0.0.1/",
                title="Missing Content-Security-Policy",
                severity=Severity.HIGH,
                description="No CSP header was present."),
        Finding(tool="hash_identifier", target="hash",
                title="=formula-looking title",
                severity=Severity.INFO,
                description="Informational only."),
    ]


@pytest.fixture()
def server():
    registry = Registry()
    registry.register(HashIdentifierAdapter())
    registry.register(PasswordStrengthAdapter())
    registry.register(HttpProbeAdapter())
    store = EvidenceStore()
    store.add_findings(seed_findings())
    srv = make_server(registry,
                      Scope(allow_localhost=True, engagement="lab-engagement"),
                      store=store, host="127.0.0.1", port=0, token=TOKEN)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


def request(server, method, path, body=None, token=TOKEN, headers=None):
    host, port = server.server_address[:2]
    conn = http.client.HTTPConnection(host, port, timeout=10)
    hdrs = dict(headers or {})
    payload = None
    if body is not None:
        payload = body if isinstance(body, (str, bytes)) else json.dumps(body)
        hdrs.setdefault("Content-Type", "application/json")
    if token is not None:
        hdrs.setdefault("X-Sentinel-Token", token)
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    result = (resp.status, dict(resp.getheaders()), data)
    conn.close()
    return result


# -- auth / catalogue -------------------------------------------------------

def test_auth_required(server):
    status, _, _ = request(server, "GET", "/api/tools", token=None)
    assert status == 401
    status, _, _ = request(server, "GET", "/", token="wrong-token")
    assert status == 401
    status, _, _ = request(server, "POST", "/api/run",
                           {"tool": "hash_identifier", "params": {}},
                           token=None)
    assert status == 401
    # Header auth and query auth both work.
    status, _, _ = request(server, "GET", "/api/tools")
    assert status == 200
    status, _, _ = request(server, "GET", f"/api/tools?token={TOKEN}",
                           token=None)
    assert status == 200


def test_generated_token():
    srv = make_server(Registry(), Scope(), port=0)
    try:
        assert srv.token and len(srv.token) >= 20
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            assert request(srv, "GET", "/api/tools", token=None)[0] == 401
            assert request(srv, "GET", "/api/tools", token=srv.token)[0] == 200
        finally:
            srv.shutdown()
            thread.join(timeout=5)
    finally:
        srv.server_close()


def test_catalogue_html(server):
    status, headers, body = request(server, "GET", "/")
    text = body.decode()
    assert status == 200
    assert "hash_identifier" in text
    assert "http_probe" in text
    assert "lab-engagement" in text
    for color in ("#FAF6EE", "#12261D", "#A63D0A"):
        assert color in text
    assert "purple" not in text.lower()
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"


def test_tools_and_capabilities(server):
    status, _, body = request(server, "GET", "/api/tools")
    payload = json.loads(body)
    assert status == 200
    names = {t["name"] for t in payload["tools"]}
    assert {"hash_identifier", "password_strength", "http_probe"} <= names
    probe = next(t for t in payload["tools"] if t["name"] == "http_probe")
    assert probe["network"] is True and probe["params"]

    status, _, body = request(server, "GET", "/api/capabilities")
    payload = json.loads(body)
    assert status == 200
    assert payload["summary"]["total"] == 3
    assert all(c["available"] for c in payload["capabilities"])


# -- running tools / workflows ----------------------------------------------

def test_run_builtin_tool(server):
    status, _, body = request(server, "POST", "/api/run", {
        "tool": "hash_identifier",
        "params": {"hash": "5f4dcc3b5aa765d61d8327deb882cf99"},
    })
    payload = json.loads(body)
    assert status == 200
    assert payload["ok"] is True
    assert payload["findings"]
    assert "MD5" in payload["findings"][0]["title"]


def test_run_out_of_scope_refused(server):
    before = server.store.summary()["total"]
    status, _, body = request(server, "POST", "/api/run", {
        "tool": "http_probe",
        "params": {"target": "https://example.com/"},
    })
    payload = json.loads(body)
    assert status == 403
    assert payload["ok"] is False
    assert payload["error"].startswith("out of scope")
    assert server.store.summary()["total"] == before


def test_run_validation_errors(server):
    status, _, body = request(server, "POST", "/api/run",
                              {"tool": "no_such_tool", "params": {}})
    assert status == 404 and json.loads(body)["ok"] is False

    status, _, _ = request(server, "POST", "/api/run",
                           {"tool": "hash_identifier", "params": {}})
    assert status == 400

    status, _, _ = request(server, "POST", "/api/run", {"params": {}})
    assert status == 400

    status, _, _ = request(server, "POST", "/api/run", "{not json")
    assert status == 400


def test_workflow_route(server):
    # Out-of-scope target: the registered network step must be refused,
    # unregistered steps report as unknown-tool results, nothing runs.
    status, _, body = request(server, "POST", "/api/workflow",
                              {"name": "recon", "target": "example.com"})
    payload = json.loads(body)
    assert status == 200
    assert payload["workflow"] == "recon"
    probe = next(r for r in payload["results"] if r["tool"] == "http_probe")
    assert probe["ok"] is False
    assert probe["error"].startswith("out of scope")

    status, _, _ = request(server, "POST", "/api/workflow",
                           {"name": "nope", "target": "example.com"})
    assert status == 404
    status, _, _ = request(server, "POST", "/api/workflow",
                           {"name": "recon"})
    assert status == 400


# -- findings / summary / reports -------------------------------------------

def test_findings_and_summary(server):
    status, _, body = request(server, "GET", "/api/findings")
    payload = json.loads(body)
    assert status == 200 and payload["count"] == 3
    assert payload["summary"]["by_severity"]["critical"] == 1

    status, _, body = request(server, "GET", "/api/findings?severity=high")
    assert json.loads(body)["count"] == 1
    status, _, _ = request(server, "GET", "/api/findings?severity=bogus")
    assert status == 400

    status, _, body = request(server, "GET", "/api/summary")
    payload = json.loads(body)
    assert status == 200
    assert payload["total"] == 3
    assert payload["by_severity"] == {"info": 1, "low": 0, "medium": 0,
                                      "high": 1, "critical": 1}
    assert "critical 1" in payload["executive_summary"]
    assert "Admin panel exposed" in payload["executive_summary"]


def test_report_formats(server):
    for fmt in ("json", "md", "html", "sarif", "csv", "pdf"):
        status, headers, body = request(
            server, "GET", f"/api/report?format={fmt}")
        assert status == 200, fmt
        assert "attachment" in headers["Content-Disposition"], fmt
        assert body, fmt

    _, _, body = request(server, "GET", "/api/report?format=json")
    assert json.loads(body)["summary"]["total"] == 3

    _, headers, body = request(server, "GET", "/api/report?format=pdf")
    assert headers["Content-Type"] == "application/pdf"
    assert body.startswith(b"%PDF-1.4")
    assert body.rstrip().endswith(b"%%EOF")

    _, _, body = request(server, "GET", "/api/report?format=sarif")
    sarif = json.loads(body)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3

    _, _, body = request(server, "GET", "/api/report?format=csv")
    rows = list(csv.DictReader(io.StringIO(body.decode())))
    assert len(rows) == 3
    assert rows[0]["severity"] == "critical"

    status, _, _ = request(server, "GET", "/api/report?format=docx")
    assert status == 400


# -- HTTP hardening ----------------------------------------------------------

def test_method_and_traversal_rejected(server):
    status, headers, _ = request(server, "DELETE", "/api/tools")
    assert status == 405 and headers["Allow"] == "GET"
    status, headers, _ = request(server, "GET", "/api/run")
    assert status == 405 and headers["Allow"] == "POST"
    status, _, _ = request(
        server, "GET", "/%2e%2e/%2e%2e/etc/passwd")
    assert status == 404
    status, _, _ = request(server, "GET", "/etc/passwd")
    assert status == 404


def test_oversized_body_rejected(server):
    host, port = server.server_address[:2]
    conn = http.client.HTTPConnection(host, port, timeout=10)
    conn.putrequest("POST", "/api/run")
    conn.putheader("X-Sentinel-Token", TOKEN)
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(10 * 1024 * 1024))
    conn.endheaders(b"{}")
    resp = conn.getresponse()
    assert resp.status == 413
    resp.read()
    conn.close()


# -- reporting units ----------------------------------------------------------

def test_sarif_structure():
    sarif = json.loads(render_sarif(seed_findings(), "lab-engagement"))
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "N0PERM SENTINEL" and driver["rules"]
    rule_ids = {r["id"] for r in driver["rules"]}
    assert len(run["results"]) == 3
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in ("error", "warning", "note")
        assert result["message"]["text"]
        uri = (result["locations"][0]["physicalLocation"]
               ["artifactLocation"]["uri"])
        assert uri
    levels = [r["level"] for r in run["results"]]
    assert levels == ["error", "error", "note"]  # critical, high, info
    assert run["properties"]["engagement"] == "lab-engagement"

    empty = json.loads(render_sarif([]))
    assert empty["runs"][0]["results"] == []
    assert empty["runs"][0]["tool"]["driver"]["rules"] == []


def test_csv_rows_and_formula_guard():
    rows = list(csv.DictReader(io.StringIO(render_csv(seed_findings()))))
    assert [r["severity"] for r in rows] == ["critical", "high", "info"]
    assert rows[0]["references"] == "https://example.com/advisory"
    # Formula-looking cell is neutralised for spreadsheets.
    assert rows[2]["title"].startswith("'=")
    assert render_csv([]).strip().startswith("id,tool,target")


def test_pdf_valid_and_escaped():
    findings = seed_findings()
    pdf = render_pdf(findings, "lab-engagement")
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in pdf and b"startxref" in pdf
    # Parentheses/backslash in finding text are escaped, not raw.
    assert b"\\(no auth\\)" in pdf
    assert b"\\\\ check" in pdf
    assert render_pdf(findings, "lab-engagement") == pdf  # deterministic
    assert render_pdf([]).startswith(b"%PDF-")


def test_pdf_multipage():
    many = [Finding(tool="t", target=f"host-{i}", title=f"Finding {i}",
                    severity=Severity.MEDIUM,
                    description="Description text. " * 10)
            for i in range(60)]
    pdf = render_pdf(many)
    page_objects = re.findall(rb"/Type /Page[^s]", pdf)
    assert len(page_objects) > 1
    assert b"Page 2 of" in pdf


def test_executive_summary_counts():
    summary = executive_summary(seed_findings(), "lab-engagement")
    assert "3 findings" in summary
    assert "critical 1, high 1, medium 0, low 0, info 1" in summary
    assert "highest severity present is critical" in summary
    assert "1. [critical] Admin panel exposed" in summary
    assert summary == executive_summary(seed_findings(), "lab-engagement")

    empty = executive_summary([])
    assert "No findings were recorded" in empty
    assert "does not by itself establish" in empty
