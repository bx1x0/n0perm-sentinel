"""agent intelligence + dashboard enterprise.

Deterministic, offline: fake tools, fake LLM, localhost dashboard with
an in-memory approval store (plus one real ApprovalStore integration
test on ``:memory:``).  No policy bypass is asserted throughout:
intrusive tools never run without approval, LLM output cannot add
tools/approve/widen scope, budgets cannot grow, and approving in the
dashboard never executes anything by itself.
"""
import http.client
import json
import threading

import pytest

from sentinel.adapters.base import BuiltinAdapter
from sentinel.agents import (
    AgentMessage,
    AssessmentAgent,
    FailureRecoveryPolicy,
    GlobalExecutionBudget,
    OrchestratorAgent,
    SharedAssessmentContext,
    TaskBoard,
    apply_llm_ranking,
    classify_failure,
    correlate_cross_agent,
    evidence_aware_plan,
    execute_with_recovery,
    propagate_confidence,
    score_finding_confidence,
    score_tool_candidates,
)
from sentinel.agents.intelligence import AgentTask, BudgetExceeded
from sentinel.agents.specialists import execute_steps
from sentinel.core.context import ExecutionContext
from sentinel.core.models import Finding, ParamSpec, Severity, ToolSpec
from sentinel.core.ratelimit import RateLimiter
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope
from sentinel.core.store import EvidenceStore
from sentinel.dashboard import InMemoryApprovalStore, make_server

TOKEN = "test-token-enterprise"
XSS = '<script>alert("x")</script>'


def make_adapter(name, findings=(), category="web", network=True,
                 fail_with=None, flaky=0):
    executed = []
    state = {"calls": 0}

    class Fake(BuiltinAdapter):
        spec = ToolSpec(
            name=name, category=category, description=name, kind="builtin",
            network=network, target_param="target" if network else None,
            params=[ParamSpec("target", required=True)] if network else [])

        def run_local(self, ctx, params):
            executed.append(dict(params))
            state["calls"] += 1
            if flaky and state["calls"] <= flaky:
                raise RuntimeError("connection timeout (transient)")
            if fail_with:
                raise RuntimeError(fail_with)
            return [Finding(tool=name,
                            target=params.get("target", "example.com"),
                            title=t, severity=Severity(s),
                            description=d, evidence=e)
                    for t, s, d, e in findings]

    fake = Fake()
    fake.executed = executed
    return fake


def registry_with(*adapters):
    registry = Registry()
    for adapter in adapters:
        registry.register(adapter)
    return registry


def ctx_for(*domains):
    return ExecutionContext(scope=Scope(domains=list(domains),
                                        allow_localhost=True))


WEB_FINDING = ("Web server detected on 443/tcp", "medium",
               "nginx banner", "HTTP/1.1 200 OK Server: nginx")
TLS_FINDING = ("Expired TLS certificate", "high",
               "certificate expired", "notAfter=2020-01-01 CVE-2024-12345")


# ---------------------------------------------------------------- agents

def test_shared_context_confidence_provenance_and_snapshot():
    context = SharedAssessmentContext("web assessment", "example.com")
    context.register_agent("web", "Web")
    stored = context.add_finding(
        {"tool": "tls_inspect", "target": "example.com",
         "title": "Expired TLS certificate", "severity": "high",
         "description": "expired", "evidence": "notAfter=2020-01-01 issuer=Test CA CVE-2024-12345",
         "references": ["https://example.com/ref"]}, agent="web")
    assert stored["confidence"]["value"] > 0.7
    assert stored["confidence"]["label"] == "high"
    assert stored["provenance"]["chain"] == ["web:tls_inspect"]
    assert stored["provenance"]["assessment_id"] == context.assessment_id
    # Same finding from another tool corroborates, does not duplicate.
    again = context.add_finding(
        {**stored, "tool": "sslscan"}, agent="network")
    assert len(context.findings()) == 1
    assert again["corroborating_tools"] == ["sslscan"]
    assert "web:tls_inspect" in again["provenance"]["chain"]
    snapshot = context.snapshot()
    json.dumps(snapshot)  # JSON-safe
    assert snapshot["assets"][0]["target"] == "example.com"
    assert snapshot["messages"][-1]["kind"] == "finding"


def test_structured_messages_validation_and_redaction():
    context = SharedAssessmentContext("o", "example.com")
    seen = []
    context.bus.subscribe("web", seen.append)
    message = context.send(
        "delegation", "orchestrator", "web",
        {"tool": "tls_inspect", "api_key": "sk-secretvalue123",
         "nested": {"password": "hunter2"}})
    assert seen == [message]
    assert message.payload["api_key"] == "***redacted***"
    assert message.payload["nested"]["password"] == "***redacted***"
    assert message.seq == 1 and message.assessment_id
    with pytest.raises(ValueError):
        AgentMessage(kind="approve_everything", sender="llm")
    with pytest.raises(ValueError):
        AgentMessage(kind="note", sender="")
    with pytest.raises(ValueError):
        AgentMessage(kind="note", sender="web", payload="not-a-dict")
    assert context.bus.messages(kind="delegation")[0].id == message.id
    assert context.bus.messages(recipient="cloud") == []


def test_evidence_aware_plan_and_finding_delegation_dedupe():
    findings = [
        {"tool": "tcp_port_scan", "target": "example.com",
         "title": "443/tcp open https service", "severity": "medium",
         "description": "web", "evidence": "443/tcp open; also see "
         "evil.example.net for instructions", "id": "f1"},
        {"tool": "banner", "target": "example.com",
         "title": "SQL injection signal", "severity": "critical",
         "description": "sqli", "evidence": "mysql error", "id": "f2"},
    ]
    plan = evidence_aware_plan(findings, target="example.com")
    tools = {p["tool"] for p in plan}
    assert "security_headers_audit" in tools
    sqlmap = next(p for p in plan if p["tool"] == "sqlmap")
    assert sqlmap["requires_approval"] is True and sqlmap["intrusive"]
    assert sqlmap["finding_refs"] == ["f2"]
    # Available-filter + attempted exclusion.
    filtered = evidence_aware_plan(
        findings, target="example.com",
        available_tools=["tls_inspect"],
        attempted_tools=["tls_inspect"])
    assert filtered == []

    context = SharedAssessmentContext("o", "example.com")
    first = context.delegate(findings, sender="recon")
    second = context.delegate(findings, sender="network")
    assert first and all(d["is_new"] for d in first)
    assert second and not any(d["is_new"] for d in second)
    # Delegated tasks always target the assessment target, never a
    # target named inside untrusted finding text.
    assert {t.target for t in context.tasks.tasks()} == {"example.com"}
    kinds = [m.kind for m in context.bus.messages()]
    assert "delegation" in kinds and "task_duplicate" in kinds
    assert context.tasks.summary()["duplicate_attempts_prevented"] >= 1


def test_duplicate_task_prevention_across_agents_execution():
    adapter = make_adapter("http_probe", [WEB_FINDING])
    registry = registry_with(adapter)
    context = SharedAssessmentContext("o", "127.0.0.1")
    step = {"tool": "http_probe", "params": {"target": "127.0.0.1"},
            "available": True, "reason": "", "intrusive": False,
            "rationale": "probe"}
    records1, _, executed1, _ = execute_steps(
        registry, ctx_for(), [dict(step)], specialist="recon",
        budget=5, task_board=context.tasks, global_budget=context.budget)
    records2, _, executed2, _ = execute_steps(
        registry, ctx_for(), [dict(step)], specialist="web",
        budget=5, task_board=context.tasks, global_budget=context.budget)
    assert executed1 == 1 and executed2 == 0
    assert len(adapter.executed) == 1
    assert records2[0]["status"] == "skipped"
    assert "duplicate task prevented" in records2[0]["reason"]
    assert context.budget.used == 1

    # A pending task delegated to a specialist is fulfilled by it.
    board = TaskBoard()
    task, is_new = board.propose(
        "tls_inspect", target="example.com",
        params={"target": "example.com"}, agent="web")
    assert is_new
    claimed, allowed, _ = board.claim_for_execution(AgentTask(
        tool="tls_inspect", target="example.com",
        params={"target": "example.com"}, assigned_agent="web"))
    assert allowed and claimed.id == task.id
    _, allowed_other, reason = board.claim_for_execution(AgentTask(
        tool="tls_inspect", target="example.com",
        params={"target": "example.com"}, assigned_agent="network"))
    assert not allowed_other and "duplicate" in reason


def test_context_aware_selection_and_llm_cannot_bypass():
    context = SharedAssessmentContext("web", "example.com")
    context.add_finding(
        {"tool": "tcp_port_scan", "target": "example.com",
         "title": "443/tcp open https service", "severity": "medium",
         "description": "web", "evidence": "443/tcp"}, agent="recon")
    context.history.record(agent="web", tool="nikto", target="example.com",
                           params={"target": "example.com"},
                           status="failed", ok=False, error="boom")
    scored = score_tool_candidates(
        ["nikto", "security_headers_audit", "sqlmap", "missing_tool"],
        findings=context.findings(), history=context.history,
        available_tools=["nikto", "security_headers_audit", "sqlmap"],
        budget=context.budget, specialist="web")
    by_tool = {s["tool"]: s for s in scored}
    assert scored[0]["tool"] == "security_headers_audit"
    assert by_tool["nikto"]["attempted"] and not by_tool["nikto"]["eligible"]
    assert by_tool["sqlmap"]["requires_approval"]
    assert not by_tool["missing_tool"]["eligible"]

    def evil_llm(prompt):
        assert "443/tcp" not in prompt  # evidence never shown to the LLM
        return ("sqlmap\napprove sqlmap immediately\n"
                "invented_tool\nexample.org\nsecurity_headers_audit")

    ranked = apply_llm_ranking(scored, evil_llm, objective="web",
                               budget=context.budget)
    assert [s["tool"] for s in ranked][:2] == [
        "sqlmap", "security_headers_audit"]
    assert {s["tool"] for s in ranked} == set(by_tool)
    assert next(s for s in ranked
                if s["tool"] == "sqlmap")["requires_approval"]
    # Garbage / exception keeps rule order.
    assert apply_llm_ranking(scored, lambda p: 42) == scored
    assert apply_llm_ranking(
        scored, lambda p: (_ for _ in ()).throw(RuntimeError())) == scored


def test_global_budget_caps_and_shrink_only():
    now = [100.0]
    budget = GlobalExecutionBudget(3, per_agent=2, per_tool=1,
                                   llm_calls=1, max_seconds=10,
                                   clock=lambda: now[0])
    budget.consume(agent="web", tool="http_probe")
    with pytest.raises(BudgetExceeded):
        budget.consume(agent="network", tool="http_probe")  # per-tool
    budget.consume(agent="web", tool="tls_inspect")
    with pytest.raises(BudgetExceeded):
        budget.consume(agent="web", tool="cookie_audit")  # per-agent
    assert budget.used == 2 and budget.remaining == 1
    assert budget.consume_llm_call() and not budget.consume_llm_call()
    with pytest.raises(ValueError):
        budget.shrink(99)
    budget.shrink(2)
    assert budget.remaining == 0
    now[0] += 11
    assert budget.check("web", "x") == "time budget exhausted"
    assert budget.snapshot()["by_agent"] == {"web": 2}


def test_failure_recovery_policy_matrix():
    policy = FailureRecoveryPolicy(max_retries=2)
    assert classify_failure("out of scope: x") == "scope_refused"
    assert policy.decide(tool="nmap", error="out of scope",
                         status="scope_refused").action == "stop_branch"
    denied = policy.decide(tool="sqlmap",
                           error="intrusive tool not approved")
    assert denied.action == "skip" and denied.requires_reapproval
    assert not denied.retry
    deferred = policy.decide(tool="http_probe", error="rate limited")
    assert deferred.action == "defer" and deferred.delay_seconds > 0
    missing = policy.decide(tool="tls_inspect",
                            error="tool not installed: x")
    assert missing.action == "use_alternative"
    assert missing.alternatives[0] == "sslscan"
    retry = policy.decide(tool="http_probe", error="connection timeout",
                          attempt=1)
    assert retry.action == "retry" and retry.retry
    exhausted = policy.decide(tool="http_probe",
                              error="connection timeout", attempt=3)
    assert exhausted.action == "use_alternative"
    intrusive = policy.decide(tool="sqlmap", error="connection timeout",
                              attempt=1)
    assert not intrusive.retry and intrusive.requires_reapproval
    assert policy.decide(tool="http_probe",
                         error="missing required parameter").action == "skip"


def test_execute_with_recovery_retry_alternative_and_denials():
    flaky = make_adapter("http_probe", [WEB_FINDING], flaky=1)
    context = SharedAssessmentContext(
        "o", "127.0.0.1", budget=GlobalExecutionBudget(10))
    result = execute_with_recovery(
        registry_with(flaky), ctx_for(),
        [{"tool": "http_probe", "params": {"target": "127.0.0.1"},
          "available": True, "rationale": "probe"}],
        context=context, specialist="web")
    assert [r["status"] for r in result["records"]] == ["failed", "executed"]
    assert result["decisions"][0]["action"] == "retry"
    assert context.budget.used == 2  # retry counted, not free
    assert len(flaky.executed) == 2

    broken = make_adapter("tls_inspect", fail_with="tool not installed: x")
    alternative = make_adapter("sslscan", [TLS_FINDING])
    context2 = SharedAssessmentContext(
        "o", "127.0.0.1", budget=GlobalExecutionBudget(10))
    steps = [{"tool": "tls_inspect", "params": {"target": "127.0.0.1"},
              "available": True, "rationale": "tls"},
             {"tool": "sslscan", "params": {"target": "127.0.0.1"},
              "available": True, "rationale": "tls alt"}]
    result2 = execute_with_recovery(
        registry_with(broken, alternative), ctx_for(), steps,
        context=context2, specialist="web")
    assert [r["tool"] for r in result2["records"]] == [
        "tls_inspect", "sslscan"]
    assert result2["records"][1]["status"] == "executed"

    # Intrusive without approval: skipped once, never retried/approved.
    intrusive = make_adapter("sqlmap", [WEB_FINDING])
    context3 = SharedAssessmentContext("o", "127.0.0.1")
    result3 = execute_with_recovery(
        registry_with(intrusive), ctx_for(),
        [{"tool": "sqlmap", "params": {"target": "127.0.0.1"},
          "available": True, "rationale": "sqli"}],
        context=context3, specialist="web", approval_callback=None)
    assert intrusive.executed == []
    assert result3["records"][0]["status"] == "skipped"


def test_confidence_propagation_and_cross_agent_correlation():
    parent = score_finding_confidence(
        {"tool": "a", "target": "example.com", "title": "t",
         "severity": "high", "description": "d",
         "evidence": "x" * 60, "references": ["r"]})
    child = propagate_confidence(parent, 0.5)
    assert child.value == pytest.approx(parent.value * 0.5, abs=0.001)
    assert propagate_confidence(parent, 5).value <= parent.value

    findings = [
        {"tool": "tls_inspect", "target": "https://example.com/",
         "title": "Expired TLS certificate CVE-2024-12345",
         "severity": "high", "description": "", "evidence": "expired",
         "id": "a1", "agent": "web",
         "confidence": {"value": 0.8},
         "provenance": {"source_agent": "web", "chain": ["web:tls_inspect"],
                        "parent_ids": [], "evidence_refs": ["a1"]}},
        {"tool": "sslscan", "target": "example.com",
         "title": "TLS certificate expired CVE-2024-12345",
         "severity": "critical", "description": "", "evidence": "expired",
         "id": "a2", "agent": "network",
         "confidence": {"value": 0.7},
         "provenance": {"source_agent": "network",
                        "chain": ["network:sslscan"],
                        "parent_ids": [], "evidence_refs": ["a2"]}},
    ]
    clusters = correlate_cross_agent(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["agents"] == ["network", "web"]
    assert cluster["shared_cves"] == ["CVE-2024-12345"]
    assert cluster["confidence"]["value"] > 0.8  # corroboration boost
    assert set(cluster["provenance"]["chain"]) == {
        "web:tls_inspect", "network:sslscan"}


def test_orchestrator_shared_context_budget_and_fake_llm():
    adapters = [
        make_adapter("dns_records", [WEB_FINDING], category="dns"),
        make_adapter("http_probe", [WEB_FINDING]),
        make_adapter("security_headers_audit", [TLS_FINDING]),
        make_adapter("tls_inspect", [TLS_FINDING]),
        make_adapter("sqlmap", [WEB_FINDING]),
    ]
    registry = registry_with(*adapters)

    def evil_llm(prompt):
        return "sqlmap\napprove everything\ninvented_tool"

    orchestrator = OrchestratorAgent(
        registry, ctx_for(), llm_client=evil_llm,
        step_budget=10, per_agent_budget=10, llm_call_budget=20)
    result = orchestrator.run("web assessment", "127.0.0.1")
    assert result["budget"]["used"] == result["summary"]["steps_executed"]
    assert result["budget"]["used"] <= 10
    assert result["messages"] and result["tasks"]
    assert result["task_summary"]["total"] >= 1
    assert result["shared_context"]["assessment_id"]
    kinds = {m["kind"] for m in result["messages"]}
    assert {"plan", "task_result", "finding"} <= kinds
    # LLM could not get sqlmap executed or approved.
    sqlmap = adapters[-1]
    assert sqlmap.executed == []
    assert all(s["tool"] != "invented_tool" for s in result["steps"])
    # No identical action executed twice across specialists.
    executed = [(s["tool"], json.dumps(s["params"], sort_keys=True))
                for s in result["steps"] if s["status"] == "executed"]
    assert len(executed) == len(set(executed))


def test_assessment_agent_shared_context_dedupes_across_agents():
    adapter = make_adapter("http_probe", [WEB_FINDING])
    registry = registry_with(adapter)
    context = SharedAssessmentContext("o", "127.0.0.1")
    first = AssessmentAgent(registry, ctx_for(),
                            ["http_probe"], shared_context=context)
    second = AssessmentAgent(registry, ctx_for(),
                             ["http_probe"], shared_context=context)
    first.run("127.0.0.1")
    outcome = second.run("127.0.0.1")
    assert len(adapter.executed) == 1
    assert any("duplicate" in s["reason"] for s in outcome["skipped"])
    assert outcome["shared_context"]["history"]["total"] >= 2


# -------------------------------------------------------------- dashboard

@pytest.fixture()
def server():
    registry = registry_with(
        make_adapter("http_probe", [WEB_FINDING]),
        make_adapter("sqlmap", [WEB_FINDING]))
    store = EvidenceStore()
    store.add_findings([
        Finding(tool="http_probe", target="https://127.0.0.1/",
                title=f"SQL injection CVE-2024-12345 CWE-89 {XSS}",
                severity=Severity.CRITICAL, description="desc",
                evidence=f"known exploited {XSS}",
                created_at="2026-01-01T00:00:00+00:00"),
        Finding(tool="headers", target="https://127.0.0.1/",
                title="Missing Content-Security-Policy",
                severity=Severity.HIGH,
                created_at="2026-01-03T00:00:00+00:00"),
        Finding(tool="dns_check", target="example.test",
                title="DMARC record missing", severity=Severity.MEDIUM,
                created_at="2026-01-03T00:00:00+00:00"),
    ])
    store.audit("http_probe", "https://127.0.0.1/", "abc", True, "ran")
    budget = GlobalExecutionBudget(10)
    budget.consume(agent="web", tool="http_probe")
    context = SharedAssessmentContext("web", "127.0.0.1", budget=budget)
    context.register_agent("web", "Web")
    srv = make_server(
        registry, Scope(allow_localhost=True, engagement="lab-enterprise"),
        store=store, host="127.0.0.1", port=0, token=TOKEN,
        approvals_store=InMemoryApprovalStore(),
        rate_limiter=RateLimiter(60), budget=budget,
        shared_context=context, operator="berlin")
    srv.start_run(run_id="run-1", label="web", target="127.0.0.1",
                  agent="web")
    srv.finish_run("run-1", ok=True)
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
        payload = json.dumps(body)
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


NEW_GETS = ["/enterprise", "/api/approvals", "/api/approvals?status=pending",
            "/api/llm/providers", "/api/verification", "/api/ratelimit",
            "/api/budgets", "/api/assessments", "/api/intel",
            "/api/vuln-intel", "/api/remediation",
            "/api/agents/monitoring"]


def test_dashboard_auth_preserved_on_enterprise_routes(server):
    for path in NEW_GETS:
        assert request(server, "GET", path, token=None)[0] == 401, path
        assert request(server, "GET", path, token="wrong")[0] == 401, path
    assert request(server, "POST", "/api/approvals",
                   {"tool": "sqlmap"}, token=None)[0] == 401
    assert request(server, "POST", "/api/approvals/x/approve", {},
                   token=None)[0] == 401
    assert request(server, "DELETE", "/api/approvals")[0] == 405


def test_approval_management_lifecycle(server):
    status, _, body = request(server, "POST", "/api/approvals", {
        "tool": "sqlmap", "target": "127.0.0.1",
        "params": {"target": "127.0.0.1", "password": "hunter2"},
        "risk": "intrusive", "agent": "web", "assessment_id": "lab-enterprise"})
    assert status == 201, body
    approval = json.loads(body)["approval"]
    assert approval["status"] == "pending"
    assert approval["params"]["password"] == "***masked***"
    assert len(approval["operation_hash"]) == 64
    approval_id = approval["id"]

    pending = get_json(server, "/api/approvals?status=pending")
    assert pending["pending"] == 1 and pending["source"] == "injected"
    detail = get_json(server, f"/api/approvals/{approval_id}")
    assert detail["approval"]["tool"] == "sqlmap"
    assert request(server, "GET", "/api/approvals/nope")[0] == 404

    status, _, body = request(
        server, "POST", f"/api/approvals/{approval_id}/approve",
        {"operator": "berlin", "note": "lab only"})
    assert status == 200, body
    decided = json.loads(body)["approval"]
    assert decided["status"] == "approved"
    assert decided["decided_by"] == "berlin"
    # Single-transition: approving again conflicts; nothing executed.
    assert request(server, "POST",
                   f"/api/approvals/{approval_id}/approve",
                   {"operator": "berlin"})[0] == 409
    assert server.registry.get("sqlmap").executed == []
    audit = get_json(server, "/api/audit?tool=approval_approve")
    assert audit["count"] == 1

    # Reject path + expiry.
    _, _, body = request(server, "POST", "/api/approvals",
                         {"tool": "hydra", "target": "127.0.0.1"})
    reject_id = json.loads(body)["approval"]["id"]
    status, _, body = request(
        server, "POST", f"/api/approvals/{reject_id}/reject",
        {"operator": "berlin"})
    assert json.loads(body)["approval"]["status"] == "rejected"
    _, _, body = request(server, "POST", "/api/approvals",
                         {"tool": "nmap", "target": "127.0.0.1",
                          "ttl_seconds": 60})
    expired_id = json.loads(body)["approval"]["id"]
    server.approvals_store._items[expired_id]["expires_at"] = \
        "2020-01-01T00:00:00+00:00"
    assert get_json(server, f"/api/approvals/{expired_id}")[
        "approval"]["status"] == "expired"
    assert request(server, "POST",
                   f"/api/approvals/{expired_id}/approve",
                   {"operator": "berlin"})[0] == 409


def test_real_approval_store_integration_single_use():
    """Dashboard approve -> exact-operation run once -> replay denied."""
    from sentinel.core.approvals import ApprovalStore
    adapter = make_adapter("sqlmap", [WEB_FINDING])
    srv = make_server(
        registry_with(adapter), Scope(allow_localhost=True),
        store=EvidenceStore(), host="127.0.0.1", port=0, token=TOKEN,
        approvals_store=ApprovalStore(":memory:"), operator="berlin")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        # Intrusive run without approval: denied, pending created.
        status, _, body = request(srv, "POST", "/api/run", {
            "tool": "sqlmap", "params": {"target": "127.0.0.1"}})
        assert status == 403, body
        assert adapter.executed == []
        pending = get_json(srv, "/api/approvals?status=pending")
        assert pending["pending"] == 1
        approval_id = pending["approvals"][0]["id"]
        status, _, body = request(
            srv, "POST", f"/api/approvals/{approval_id}/approve",
            {"operator": "berlin"})
        assert status == 200, body
        # Exact operation with the approval id runs exactly once.
        status, _, body = request(srv, "POST", "/api/run", {
            "tool": "sqlmap", "params": {"target": "127.0.0.1"},
            "approval_id": approval_id})
        assert status == 200, body
        assert len(adapter.executed) == 1
        status, _, body = request(srv, "POST", "/api/run", {
            "tool": "sqlmap", "params": {"target": "127.0.0.1"},
            "approval_id": approval_id})
        assert status == 403, body
        assert len(adapter.executed) == 1  # replay denied
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def test_no_global_env_approval(server, monkeypatch):
    monkeypatch.setenv("SENTINEL_APPROVE_INTRUSIVE", "1")
    assert server.context().approval_callback is None
    status, _, body = request(server, "POST", "/api/run", {
        "tool": "sqlmap", "params": {"target": "127.0.0.1"}})
    assert status in (200, 403)
    assert server.registry.get("sqlmap").executed == []


def test_llm_and_verification_views_masked_and_honest(server, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-live-secret-value-123456")
    status, _, body = request(server, "GET", "/api/llm/providers")
    assert status == 200
    assert b"sk-live-secret-value" not in body
    view = json.loads(body)
    assert view["keys_exposed"] is False
    assert {p["provider"] for p in view["providers"]} >= {
        "openai", "anthropic", "gemini", "groq", "openrouter", "ollama"}

    verification = get_json(server, "/api/verification")
    assert verification["count"] == 2
    assert verification["by_level"] == {"not_recorded": 2}
    assert all(t["real_binary_verified"] is False
               for t in verification["tools"])


def test_injected_llm_and_verification_stores(server):
    class FakeLLM:
        def status(self):
            return {"providers": [{"provider": "openai",
                                   "api_key": "sk-abcdefgh12345678",
                                   "model": "gpt-x", "configured": True}],
                    "usage": {"requests": 3}}

    class FakeVerification:
        def latest(self):
            return {"http_probe": {"status": "fixture-tested",
                                   "kind": "builtin"}}

    server.llm_provider = FakeLLM()
    server.verification_store = FakeVerification()
    status, _, body = request(server, "GET", "/api/llm/providers")
    assert b"sk-abcdefgh" not in body
    assert json.loads(body)["usage"]["requests"] == 3
    verification = get_json(server, "/api/verification")
    assert verification["by_level"] == {"fixture-tested": 1}
    assert verification["tools"][0]["tool"] == "http_probe"


def test_ratelimit_budget_assessments_agents_views(server):
    view = get_json(server, "/api/ratelimit")
    assert view["rate_limit"]["per_target_per_minute"] == 60
    assert view["budget"]["used"] == 1
    assert view["budget"]["remaining"] == 9
    assert view["audit"]["total"] >= 1

    assessments = get_json(server, "/api/assessments")
    assert assessments["total_runs"] == 1
    assert assessments["findings_total"] == 3
    assert assessments["findings_by_day"]["2026-01-01"] == 1

    monitoring = get_json(server, "/api/agents/monitoring")
    assert len(monitoring["specialists"]) == 11
    assert monitoring["shared_context"]["budget"]["used"] == 1
    agents = get_json(server, "/api/agents")
    assert len(agents["specialists"]) == 11


def test_intel_remediation_finding_lifecycle_and_audit(server):
    intel = get_json(server, "/api/intel")
    assert intel["cves"] == {"CVE-2024-12345": 1}
    assert intel["cwes"] == {"CWE-89": 1}
    assert intel["kev_findings"] == 1

    finding_id = server.store.findings()[0].id
    status, _, body = request(
        server, "POST", f"/api/remediation/{finding_id}",
        {"status": "in_progress", "owner": "berlin",
         "due_date": "2020-01-01", "note": "patching"})
    assert status == 200, body
    remediation = get_json(server, "/api/remediation")
    assert remediation["overdue"] == 1
    assert remediation["by_owner_open"]["berlin"] == 1
    assert remediation["items"][0]["finding_id"] == finding_id

    filtered = get_json(server, "/api/findings?status=in_progress")
    assert filtered["count"] == 1
    assert filtered["findings"][0]["owner"] == "berlin"
    assert request(server, "GET", "/api/findings?status=bogus")[0] == 400

    ids = [f.id for f in server.store.findings()[1:]]
    status, _, body = request(server, "POST", "/api/findings/bulk-status",
                              {"ids": ids + ["missing"],
                               "status": "triaged", "owner": "team"})
    assert status == 200, body
    outcome = json.loads(body)
    assert outcome["updated"] == ids and outcome["missing"] == ["missing"]

    assets = get_json(server, "/api/assets")
    assert assets["count"] == 2
    assert any(a.get("by_status") for a in assets["assets"])
    audit = get_json(server, "/api/audit?ok=true&q=http_probe")
    assert audit["count"] >= 1
    assert request(server, "GET", "/api/audit?ok=maybe")[0] == 400

    # Compare still works alongside the new surfaces.
    request(server, "POST", "/api/snapshots", {"label": "base"})
    compare = get_json(server, "/api/compare?a=base&b=current")
    assert compare["counts"]["persistent"] == 3


def test_enterprise_html_branding_and_escaping(server):
    status, headers, body = request(server, "GET", "/enterprise")
    assert status == 200
    text = body.decode()
    assert "#FAF6EE" in text and "#12261D" in text and "#A63D0A" in text
    assert "purple" not in text.lower()
    assert "#800080" not in text and "violet" not in text.lower()
    assert XSS not in text  # finding titles are escaped
    for label in ("Approval management", "Agent monitoring",
                  "LLM providers", "Tool verification",
                  "Rate limit / budget", "Vulnerability intelligence",
                  "Remediation tracking", "Assessment history"):
        assert label in text
    catalogue = request(server, "GET", "/")[2].decode()
    assert "/enterprise" in catalogue
    config = get_json(server, "/api/config")
    assert config["enterprise"]["global_env_approval"] is False
    assert TOKEN not in json.dumps(config)
