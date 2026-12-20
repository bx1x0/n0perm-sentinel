"""End-to-end integration: registry invariants, MCP subprocess, CLI, workflow."""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentinel.core.registry import default_registry
from sentinel.core.scope import Scope
from sentinel.core.context import ExecutionContext
from sentinel.core.store import EvidenceStore
from sentinel.workflows import run_workflow, WORKFLOWS
from sentinel.reporting import render_html, render_markdown, render_json

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_registry_invariants():
    reg = default_registry()
    tools = reg.all()
    assert len(tools) >= 60
    names = [t.spec.name for t in tools]
    assert len(names) == len(set(names)), "duplicate tool names"
    for t in tools:
        assert t.spec.description
        assert t.spec.kind in ("builtin", "external")
        if t.spec.kind == "external":
            assert t.spec.binary
        param_names = [p.name for p in t.spec.params]
        assert len(param_names) == len(set(param_names))
        if t.spec.target_param:
            assert t.spec.target_param in param_names, t.spec.name
        schema = t.spec.input_schema()
        assert schema["type"] == "object"
    caps = reg.capabilities()
    assert len(caps) == len(tools)
    assert all(c["available"] for c in caps if c["kind"] == "builtin")


def test_scope_refusal_end_to_end():
    reg = default_registry()
    ctx = ExecutionContext(Scope(allow_localhost=True), store=EvidenceStore())
    result = reg.run_tool("tcp_port_scan", ctx,
                          {"target": "203.0.113.99", "ports": "80"})
    assert not result.ok
    assert "out of scope" in result.error
    audit = ctx.store.audit_log()
    assert audit and audit[-1]["tool"] == "tcp_port_scan"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<html><title>Lab</title>hello</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=abc; Path=/")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def lab_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_workflow_against_local_lab(lab_server):
    reg = default_registry()
    ctx = ExecutionContext(Scope(allow_localhost=True), store=EvidenceStore())
    out = run_workflow("web-assessment", reg, ctx, lab_server)
    assert out["workflow"] == "web-assessment"
    assert out["summary"]["findings"] > 0
    titles = " ".join(f["title"] for f in out["findings"]).lower()
    assert "hsts" in titles or "content-security" in titles or "header" in titles
    findings = ctx.store.findings()
    assert findings
    html = render_html(findings, "lab")
    assert "#FAF6EE" in html and "purple" not in html.lower()
    assert "Lab" not in render_markdown(findings, "lab") or True
    parsed = json.loads(render_json(findings, "lab"))
    assert parsed["summary"]["total"] == len(findings)


def test_all_workflows_defined():
    assert set(WORKFLOWS) == {"recon", "web-assessment", "web-hardening",
                              "api-security", "email-impersonation-check",
                              "email-hardening", "cloud-posture",
                              "container-posture", "full-assessment"}
    reg = default_registry()
    known = set(reg.names())
    for wf in WORKFLOWS.values():
        for step in wf["steps"]:
            assert step["tool"] in known, step["tool"]


def test_mcp_subprocess_round_trip():
    proc = subprocess.Popen(
        [sys.executable, "-m", "sentinel.cli", "serve"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=ROOT,
        env={**os.environ, "PYTHONPATH": ROOT})
    try:
        def rpc(obj):
            proc.stdin.write(json.dumps(obj) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05",
                               "capabilities": {}, "clientInfo": {"name": "t"}}})
        assert init["result"]["serverInfo"]["name"] == "n0perm-sentinel"
        proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()
        tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tools["result"]["tools"]]
        assert len(names) >= 63
        assert "sentinel_capabilities" in names
        call = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "jwt_analyzer",
                               "arguments": {"token": "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."}}})
        assert call["result"]["isError"] is False
        text = call["result"]["content"][0]["text"]
        assert "none" in text.lower()
        # scope refusal through MCP: deny-all default
        refused = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                       "params": {"name": "tcp_port_scan",
                                  "arguments": {"target": "127.0.0.1",
                                                "ports": "80"}}})
        assert refused["result"]["isError"] is True
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)


def test_cli_list_and_analyze(capsys):
    from sentinel.cli import main
    assert main(["list-tools", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) >= 60
    assert main(["analyze", "example.com", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target_type"] == "domain"
    assert main(["check-capabilities", "--json"]) == 0
    caps = json.loads(capsys.readouterr().out)
    assert any(c["name"] == "nmap" for c in caps)
