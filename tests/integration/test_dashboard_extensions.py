"""dashboard extensions (progress/agents/risk/assets/compare/
finding lifecycle/audit/health/config/SSE) -- localhost only."""
import http.client
import json
import threading

import pytest

from sentinel.adapters.builtin_crypto import HashIdentifierAdapter
from sentinel.adapters.builtin_web import HttpProbeAdapter
from sentinel.core.models import Finding, Severity
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope
from sentinel.core.store import EvidenceStore
from sentinel.dashboard import make_server

TOKEN = "dashboard-test-token"
XSS = '<script>alert("x")</script>'


@pytest.fixture()
def server():
    registry = Registry()
    registry.register(HashIdentifierAdapter())
    registry.register(HttpProbeAdapter())
    store = EvidenceStore()
    store.add_findings([
        Finding(tool="http_probe", target="https://127.0.0.1/",
                title=f"SQL injection {XSS}", severity=Severity.CRITICAL,
                description="desc", evidence=f"evidence {XSS}",
                created_at="2026-01-01T00:00:00+00:00"),
        Finding(tool="headers", target="https://127.0.0.1/",
                title="Missing Content-Security-Policy",
                severity=Severity.HIGH,
                created_at="2026-01-03T00:00:00+00:00"),
        Finding(tool="dns_check", target="example.test",
                title="DMARC record missing", severity=Severity.MEDIUM,
                created_at="2026-01-03T00:00:00+00:00"),
    ])
    store.audit("http_probe", "https://127.0.0.1/", "abc123", True, "ran")
    srv = make_server(registry,
                      Scope(allow_localhost=True, engagement="lab-dashboard"),
                      store=store, host="127.0.0.1", port=0, token=TOKEN)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


def request(server, method, path, body=None, token=TOKEN):
    host, port = server.server_address[:2]
    conn = http.client.HTTPConnection(host, port, timeout=10)
    headers, payload = {}, None
    if body is not None:
        payload = body if isinstance(body, (str, bytes)) else json.dumps(body)
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["X-Sentinel-Token"] = token
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    result = (resp.status, dict(resp.getheaders()), data)
    conn.close()
    return result


def get_json(server, path):
    status, _, body = request(server, "GET", path)
    assert status == 200, (path, body)
    return json.loads(body)


NEW_GETS = ["/api/progress", "/api/agents", "/api/history", "/api/risk",
            "/api/assets", "/api/compare?split=2026-01-02", "/api/audit",
            "/api/health/tools", "/api/config", "/api/events?once=1",
            "/api/snapshots"]


def test_auth_required_on_new_routes(server):
    finding_id = server.store.findings()[0].id
    for path in NEW_GETS + [f"/api/findings/{finding_id}"]:
        assert request(server, "GET", path, token=None)[0] == 401, path
        assert request(server, "GET", path, token="wrong")[0] == 401, path
    assert request(server, "POST", f"/api/findings/{finding_id}/status",
                   {"status": "resolved"}, token=None)[0] == 401
    assert request(server, "POST", "/api/snapshots",
                   {"label": "x"}, token=None)[0] == 401


def test_progress_agents_history(server):
    run_id = server.start_run(label="full assessment",
                              target="127.0.0.1", agent="planner")
    server.update_progress(run_id, percent=40, message="recon done",
                           agent="recon-agent", tool="http_probe")
    server.record_event("agent_note", agent="recon-agent",
                        message="checking headers")
    server.finish_run(run_id, ok=True)

    progress = get_json(server, "/api/progress")
    assert progress["state"] == "finished"
    assert progress["total_runs"] == 1 and progress["active_runs"] == 0
    run = progress["runs"][0]
    assert run["run_id"] == run_id and run["percent"] == 100.0
    assert progress["recent_events"]

    agents = get_json(server, "/api/agents")
    names = {a["agent"] for a in agents["agents"]}
    assert {"planner", "recon-agent"} <= names
    assert agents["count"] == len(agents["activity"]) >= 3

    history = get_json(server, "/api/history")
    assert history["count"] >= 1
    assert history["history"][0]["tool"] == "http_probe"
    assert history["runs"] and history["recent_events"]
    assert request(server, "GET", "/api/history?limit=bogus")[0] == 400

    audit = get_json(server, "/api/audit?tool=http_probe")
    assert audit["count"] == 1 and audit["audit"][0]["ok"] is True
    assert get_json(server, "/api/audit?tool=nope")["count"] == 0


def test_risk_assets_config_health(server):
    risk = get_json(server, "/api/risk")
    assert risk["total"] == 3
    assert risk["by_severity"]["critical"] == 1
    assert risk["distribution"]["critical"] == pytest.approx(33.3)
    assert risk["max_risk_score"] == 100
    assert risk["top_findings"][0]["severity"] == "critical"
    assert risk["by_status"] == {"open": 3}

    assets = get_json(server, "/api/assets")
    assert assets["count"] == 2
    worst = assets["assets"][0]
    assert worst["target"] == "https://127.0.0.1/"
    assert worst["findings"] == 2 and worst["worst_severity"] == "critical"

    config = get_json(server, "/api/config")
    assert config["engagement"] == "lab-dashboard"
    assert config["scope_summary"]["allow_localhost"] is True
    assert config["scope_summary"]["default_deny"] is True
    assert config["dashboard"]["auth_required"] is True
    assert config["dashboard"]["loopback"] is True
    assert TOKEN not in json.dumps(config)      # never expose the token
    assert "consultancy" in config["report_formats"]

    health = get_json(server, "/api/health/tools")
    assert health["summary"]["total"] == 2
    assert health["summary"]["available"] == 2
    assert health["by_kind"] == {"builtin": 2}
    assert health["capabilities"] and "health" in health


def test_compare_split_and_snapshots(server):
    cmp_ = get_json(server, "/api/compare?split=2026-01-02T00:00:00+00:00")
    assert cmp_["counts"] == {"baseline": 1, "current": 2, "new": 2,
                              "resolved": 1, "persistent": 0}
    assert cmp_["severity_delta"]["critical"] == -1
    assert "split" in cmp_["method"]

    # No params -> helpful 400; unknown snapshot -> 404.
    status, _, body = request(server, "GET", "/api/compare")
    assert status == 400 and b"split" in body
    assert request(server, "GET", "/api/compare?a=nope")[0] == 404

    status, _, body = request(server, "POST", "/api/snapshots",
                              {"label": "baseline"})
    assert status == 201
    assert json.loads(body)["snapshot"]["count"] == 3
    assert request(server, "POST", "/api/snapshots", {})[0] == 400

    server.store.add_finding(Finding(
        tool="new_tool", target="example.test", title="New TLS issue",
        severity=Severity.LOW))
    cmp_ = get_json(server, "/api/compare?a=baseline&b=current")
    assert cmp_["counts"]["new"] == 1
    assert cmp_["counts"]["persistent"] == 3
    assert cmp_["new"][0]["title"] == "New TLS issue"
    snaps = get_json(server, "/api/snapshots")
    assert snaps["snapshots"][0]["label"] == "baseline"


def test_finding_detail_and_lifecycle(server):
    finding = server.store.findings()[0]
    payload = get_json(server, f"/api/findings/{finding.id}")
    assert payload["finding"]["evidence"].startswith("evidence")
    assert payload["finding"]["status"] == "open"
    assert "resolved" in payload["statuses"]
    assert request(server, "GET", "/api/findings/nope")[0] == 404
    assert request(server, "DELETE",
                   f"/api/findings/{finding.id}")[0] == 405
    assert request(server, "GET",
                   f"/api/findings/{finding.id}/status")[0] == 405

    # Invalid / missing status -> 400, unknown finding -> 404.
    for body in ({"status": "banana"}, {}, {"status": 3}):
        assert request(server, "POST",
                       f"/api/findings/{finding.id}/status", body)[0] == 400
    assert request(server, "POST", "/api/findings/nope/status",
                   {"status": "resolved"})[0] == 404

    status, _, body = request(
        server, "POST", f"/api/findings/{finding.id}/status",
        {"status": "in-progress", "note": "fixing now"})
    payload = json.loads(body)
    assert status == 200 and payload["ok"] is True
    assert payload["previous_status"] == "open"
    assert payload["status"] == "in_progress"   # hyphen normalised
    again = get_json(server, f"/api/findings/{finding.id}")
    assert again["finding"]["status"] == "in_progress"
    assert again["finding"]["status_note"] == "fixing now"
    # Lifecycle change is audited.
    audit = get_json(server, "/api/audit?tool=finding_status")
    assert audit["count"] == 1
    assert "open -> in_progress" in audit["audit"][0]["detail"]


def test_sse_once_and_live_heartbeat(server):
    status, headers, body = request(server, "GET", "/api/events?once=1")
    assert status == 200
    assert headers["Content-Type"] == "text/event-stream"
    assert headers["X-Content-Type-Options"] == "nosniff"
    text = body.decode()
    assert text.startswith("event: progress\n")
    assert "event: heartbeat" in text
    first = json.loads(text.split("data: ", 1)[1].split("\n", 1)[0])
    assert "state" in first and "runs" in first

    # Short-lived live stream: snapshot + heartbeat, then closes itself.
    status, headers, body = request(
        server, "GET", "/api/events?heartbeat=0.1&duration=0.35")
    assert status == 200
    assert headers["Content-Type"] == "text/event-stream"
    assert body.decode().count("event: heartbeat") >= 2
    assert request(server, "GET", "/api/events?heartbeat=banana")[0] == 400


def test_consultancy_report_formats_and_catalogue_links(server):
    for fmt, needle in (("consultancy", b"Consultancy Assessment"),
                        ("consultancy-html", b"Consultancy Assessment"),
                        ("consultancy-csv", b"risk_score")):
        status, headers, body = request(
            server, "GET", f"/api/report?format={fmt}")
        assert status == 200, fmt
        assert "attachment" in headers["Content-Disposition"]
        assert needle in body, fmt
    _, _, body = request(server, "GET", "/api/report?format=consultancy-html")
    assert XSS.encode() not in body             # XSS escaped in report
    assert b"&lt;script&gt;" in body

    _, _, body = request(server, "GET", "/")
    text = body.decode()
    for path in ("/api/progress", "/api/risk", "/api/assets",
                 "/api/agents", "/api/history", "/api/events"):
        assert path in text
    assert "purple" not in text.lower()


def test_run_records_progress(server):
    status, _, body = request(server, "POST", "/api/run", {
        "tool": "hash_identifier",
        "params": {"hash": "5f4dcc3b5aa765d61d8327deb882cf99"}})
    assert status == 200 and json.loads(body)["ok"] is True
    progress = get_json(server, "/api/progress")
    assert progress["total_runs"] >= 1
    assert progress["runs"][-1]["state"] == "finished"
    agents = get_json(server, "/api/agents")
    assert "dashboard" in {a["agent"] for a in agents["agents"]}
