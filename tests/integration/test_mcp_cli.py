"""Integration tests for the MCP stdio server and the CLI.

MCP is driven through StringIO streams with a fake registry; the CLI is
driven through ``main([...])`` with the registry loader monkeypatched to
the same fake. Assertions check structure, not exact tool counts, so the
tests stay valid whatever real adapters are registered.
"""
import io
import json
from types import SimpleNamespace

import pytest

from sentinel import cli
from sentinel.core.models import Finding, ParamSpec, Severity, ToolResult, ToolSpec
from sentinel.mcp.server import serve_stdio
from sentinel.workflows import WORKFLOWS


class StubAdapter:
    def __init__(self, name, kind="builtin", binary=None):
        self.spec = ToolSpec(
            name=name, category="stub", description=f"stub {name}", kind=kind,
            binary=binary, network=False, target_param="target",
            params=[ParamSpec("target", "string", True,
                              description="target"),
                    ParamSpec("depth", "integer", False, 1),
                    ParamSpec("verbose", "boolean", False, False)])
        self.calls = []

    @property
    def name(self):
        return self.spec.name

    def execute(self, ctx, params):
        self.calls.append(dict(params))
        target = str(params.get("target", ""))
        return ToolResult(
            tool=self.spec.name, target=target, ok=True,
            findings=[Finding(tool=self.spec.name, target=target,
                              title=f"{self.spec.name} finding",
                              severity=Severity.LOW)])


class FakeRegistry:
    def __init__(self, adapters=(), unavailable=()):
        self._adapters = {a.spec.name: a for a in adapters}
        self.unavailable = set(unavailable)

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
            result = ToolResult(tool=name, ok=False,
                                error=f"unknown tool: {name}")
        elif name in self.unavailable:
            result = ToolResult(
                tool=name, ok=False,
                error=f"tool not installed: {adapter.spec.binary or name}")
        else:
            result = adapter.execute(ctx, params)
        if ctx is not None and hasattr(ctx, "record"):
            ctx.record(result)
        return result


def make_registry():
    """Stub for every workflow tool; externals unavailable."""
    adapters, unavailable = [], []
    seen = set()
    for workflow in WORKFLOWS.values():
        for step in workflow["steps"]:
            name = step["tool"]
            if name in seen:
                continue
            seen.add(name)
            external = bool(step.get("optional"))
            adapters.append(StubAdapter(
                name, kind="external" if external else "builtin",
                binary=name if external else None))
            if external:
                unavailable.append(name)
    return FakeRegistry(adapters, unavailable=unavailable)


class DenyScope:
    engagement = "test"

    def allows(self, target):
        return False

    def require(self, target):
        raise PermissionError(f"out of scope: {target}")


@pytest.fixture
def registry():
    return make_registry()


@pytest.fixture
def scope_file(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({
        "engagement": "test-engagement",
        "domains": ["example.com", "*.example.com"],
        "ips": [], "cidrs": [], "allow_localhost": True,
    }), encoding="utf-8")
    return str(path)


@pytest.fixture
def cli_registry(monkeypatch, registry):
    monkeypatch.setattr(cli, "_load_registry", lambda: registry)
    return registry


def run_mcp(registry, messages, scope=None):
    instream = io.StringIO("".join(
        (m if isinstance(m, str) else json.dumps(m)) + "\n" for m in messages))
    outstream = io.StringIO()
    serve_stdio(registry=registry, scope=scope or DenyScope(),
                instream=instream, outstream=outstream)
    return [json.loads(line) for line in outstream.getvalue().splitlines()
            if line.strip()]


# --- MCP ----------------------------------------------------------------------

def test_mcp_initialize_ping_and_notification(registry):
    responses = run_mcp(registry, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
    ])
    assert len(responses) == 2  # notification produced no response
    init = responses[0]
    assert init["id"] == 1
    assert init["result"]["protocolVersion"] == "2024-11-05"
    assert init["result"]["capabilities"] == {"tools": {}}
    assert init["result"]["serverInfo"]["name"] == "n0perm-sentinel"
    assert init["result"]["serverInfo"]["version"]
    assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_mcp_tools_list_includes_registry_and_meta_tools(registry):
    (response,) = run_mcp(registry, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}])
    tools = response["result"]["tools"]
    names = [t["name"] for t in tools]
    for meta in ("sentinel_capabilities", "sentinel_analyze_target",
                 "sentinel_run_workflow"):
        assert meta in names
    assert "dns_records" in names
    for tool in tools:
        assert tool["description"]
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert isinstance(schema["properties"], dict)
    dns = next(t for t in tools if t["name"] == "dns_records")
    assert dns["inputSchema"]["required"] == ["target"]
    assert dns["inputSchema"]["properties"]["depth"]["type"] == "integer"
    assert dns["inputSchema"]["properties"]["verbose"]["type"] == "boolean"


def test_mcp_tools_call_stub_tool(registry):
    (response,) = run_mcp(registry, [
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
         "params": {"name": "dns_records",
                    "arguments": {"target": "example.com"}}}])
    result = response["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert result["content"][0]["type"] == "text"
    assert payload["ok"] is True
    assert payload["findings"][0]["title"] == "dns_records finding"


def test_mcp_tools_call_unknown_tool_is_error(registry):
    (response,) = run_mcp(registry, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "no_such_tool", "arguments": {}}}])
    assert response["result"]["isError"] is True
    payload = json.loads(response["result"]["content"][0]["text"])
    assert "unknown tool" in payload["error"]


def test_mcp_meta_tools(registry):
    responses = run_mcp(registry, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "sentinel_capabilities", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "sentinel_analyze_target",
                    "arguments": {"target": "admin@example.com"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "sentinel_run_workflow",
                    "arguments": {"workflow": "email-impersonation-check",
                                  "target": "example.com"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "sentinel_run_workflow",
                    "arguments": {"workflow": "bogus",
                                  "target": "example.com"}}},
    ])
    caps = json.loads(responses[0]["result"]["content"][0]["text"])
    assert responses[0]["result"]["isError"] is False
    assert caps["capabilities"] and "recon" in caps["workflows"]

    analysis = json.loads(responses[1]["result"]["content"][0]["text"])
    assert analysis["target_type"] == "email"

    workflow = json.loads(responses[2]["result"]["content"][0]["text"])
    assert responses[2]["result"]["isError"] is False
    assert workflow["workflow"] == "email-impersonation-check"
    assert workflow["summary"]["failed_required"] == 0

    assert responses[3]["result"]["isError"] is True


def test_mcp_unknown_method_and_parse_error(registry):
    responses = run_mcp(registry, [
        {"jsonrpc": "2.0", "id": 9, "method": "bogus/method"},
        "this is not json {",
        {"jsonrpc": "2.0", "method": "bogus/notification"},
        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
    ])
    assert len(responses) == 3  # unknown notification: silent
    assert responses[0]["id"] == 9
    assert responses[0]["error"]["code"] == -32601
    assert responses[1]["id"] is None
    assert responses[1]["error"]["code"] == -32700
    assert responses[2]["id"] == 10


# --- CLI ----------------------------------------------------------------------

def test_cli_list_tools_json(cli_registry, capsys):
    assert cli.main(["list-tools", "--json"]) == 0
    tools = json.loads(capsys.readouterr().out)
    assert isinstance(tools, list) and tools
    names = {t["name"] for t in tools}
    assert "dns_records" in names
    for tool in tools:
        assert {"name", "category", "description", "kind"} <= set(tool)


def test_cli_list_tools_text_and_category(cli_registry, capsys):
    assert cli.main(["list-tools", "--category", "stub"]) == 0
    out = capsys.readouterr().out
    assert "dns_records" in out and "tool(s)" in out
    assert cli.main(["list-tools", "--category", "no-such-category",
                     "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_cli_check_capabilities(cli_registry, capsys):
    assert cli.main(["check-capabilities", "--json"]) == 0
    caps = json.loads(capsys.readouterr().out)
    assert caps and all({"name", "kind", "binary", "available"} <= set(c)
                        for c in caps)
    assert cli.main(["check-capabilities"]) == 0
    assert "available" in capsys.readouterr().out


def test_cli_analyze(capsys):
    assert cli.main(["analyze", "https://example.com/x", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target_type"] == "url"
    assert "web-assessment" in payload["recommended_workflows"]
    assert cli.main(["analyze", "example.com"]) == 0
    assert "type: domain" in capsys.readouterr().out


def test_cli_run_with_param_coercion(cli_registry, scope_file, capsys):
    code = cli.main(["run", "dns_records", "--target", "example.com",
                     "--param", "depth=3", "--param", "verbose=true",
                     "--param", "note=hello=world",
                     "--scope", scope_file, "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    calls = cli_registry.get("dns_records").calls
    assert calls[-1]["target"] == "example.com"
    assert calls[-1]["depth"] == 3
    assert calls[-1]["verbose"] is True
    assert calls[-1]["note"] == "hello=world"


def test_cli_run_unknown_tool_exit_1(cli_registry, scope_file, capsys):
    code = cli.main(["run", "no_such_tool", "--target", "example.com",
                     "--scope", scope_file, "--json"])
    assert code == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_cli_run_missing_scope_file_exit_1(cli_registry, tmp_path, capsys):
    code = cli.main(["run", "dns_records", "--target", "example.com",
                     "--scope", str(tmp_path / "missing.json")])
    assert code == 1
    assert "error" in capsys.readouterr().err


def test_cli_workflow(cli_registry, scope_file, capsys):
    code = cli.main(["workflow", "recon", "--target", "example.com",
                     "--scope", scope_file, "--json"])
    assert code == 0  # optional external steps missing -> skipped, not fatal
    payload = json.loads(capsys.readouterr().out)
    assert payload["workflow"] == "recon"
    assert payload["summary"]["failed_required"] == 0
    assert payload["summary"]["skipped"] >= 1
    assert payload["findings"]


def test_cli_workflow_unknown_exit_2(cli_registry, scope_file, capsys):
    code = cli.main(["workflow", "bogus", "--target", "example.com",
                     "--scope", scope_file])
    assert code == 2
    assert "unknown workflow" in capsys.readouterr().err


def test_cli_usage_errors_exit_2(capsys):
    assert cli.main(["bogus-command"]) == 2
    assert cli.main(["run"]) == 2
    assert cli.main(["run", "dns_records", "--param", "no-equals-sign",
                     "--scope", "x.json"]) == 2
    assert cli.main(["report", "--db", "x.db", "--format", "yaml"]) == 2
    capsys.readouterr()  # drain argparse noise


def test_cli_report_roundtrip(cli_registry, scope_file, tmp_path, capsys):
    db = str(tmp_path / "evidence.db")
    assert cli.main(["run", "dns_records", "--target", "example.com",
                     "--scope", scope_file, "--db", db, "--json"]) == 0
    capsys.readouterr()

    assert cli.main(["report", "--db", db, "--format", "json",
                     "--engagement", "test-engagement"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] >= 1
    assert payload["engagement"] == "test-engagement"
    assert any(f["tool"] == "dns_records" for f in payload["findings"])

    out_file = tmp_path / "report.html"
    assert cli.main(["report", "--db", db, "--format", "html",
                     "--out", str(out_file)]) == 0
    html = out_file.read_text(encoding="utf-8")
    assert "#FAF6EE" in html and "purple" not in html.lower()

    assert cli.main(["report", "--db", db, "--format", "md"]) == 0
    assert "N0PERM SENTINEL Report" in capsys.readouterr().out


def test_cli_report_missing_db_exit_1(tmp_path, capsys):
    assert cli.main(["report", "--db", str(tmp_path / "nope.db")]) == 1
    assert "not found" in capsys.readouterr().err


def test_cli_parse_param_coercion():
    assert cli.parse_param("a=1") == ("a", 1)
    assert cli.parse_param("a=-5") == ("a", -5)
    assert cli.parse_param("a=TRUE") == ("a", True)
    assert cli.parse_param("a=false") == ("a", False)
    assert cli.parse_param("a=1.5") == ("a", "1.5")
    assert cli.parse_param("a=") == ("a", "")
    with pytest.raises(ValueError):
        cli.parse_param("nope")
    with pytest.raises(ValueError):
        cli.parse_param("=value")
