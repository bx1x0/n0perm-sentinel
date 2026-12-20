"""CLI integration: agent, dashboard parser, report formats, plugins."""
import json

from sentinel import cli
from sentinel.core.models import Finding, Severity
from sentinel.core.store import EvidenceStore


def _scope_file(tmp_path):
    p = tmp_path / "scope.json"
    p.write_text(json.dumps({"engagement": "lab", "domains": [],
                             "ips": [], "cidrs": [],
                             "allow_localhost": True}))
    return str(p)


def test_cli_list_tools_real_registry(capsys):
    assert cli.main(["list-tools", "--json"]) == 0
    tools = json.loads(capsys.readouterr().out)
    assert len(tools) >= 170
    names = {t["name"] for t in tools}
    assert {"graphql_introspection_check", "kubectl", "fls",
            "jwt_weakness_check"} <= names


def test_cli_list_tools_with_example_plugin(capsys):
    assert cli.main(["list-tools", "--json", "--plugins",
                     "examples/plugins"]) == 0
    names = {t["name"] for t in json.loads(capsys.readouterr().out)}
    assert "example_echo_check" in names


def test_cli_agent_recon_localhost(tmp_path, capsys):
    scope = _scope_file(tmp_path)
    rc = cli.main(["agent", "recon", "--target", "127.0.0.1",
                   "--scope", scope, "--budget", "3", "--json"])
    assert rc == 0
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["summary"]["steps_executed"] <= 3
    assert outcome["profile"] == "recon"


def test_cli_agent_unknown_profile(tmp_path):
    scope = _scope_file(tmp_path)
    assert cli.main(["agent", "nope", "--target", "127.0.0.1",
                     "--scope", scope]) == 2


def test_cli_report_new_formats(tmp_path, capsys):
    db = str(tmp_path / "ev.db")
    store = EvidenceStore(db)
    store.add_finding(Finding(tool="t", target="127.0.0.1", title="x",
                              severity=Severity.HIGH, evidence="e"))
    store.close()
    for fmt in ("sarif", "csv", "summary", "json", "md", "html"):
        assert cli.main(["report", "--db", db, "--format", fmt]) == 0
        out = capsys.readouterr().out
        assert out.strip()
    pdf = tmp_path / "r.pdf"
    assert cli.main(["report", "--db", db, "--format", "pdf",
                     "--out", str(pdf)]) == 0
    assert pdf.read_bytes().startswith(b"%PDF")


def test_cli_dashboard_parser_defaults():
    args = cli.build_parser().parse_args(["dashboard"])
    assert args.host == "127.0.0.1" and args.port == 8765


def test_cli_workflow_api_security_localhost(tmp_path, capsys):
    scope = _scope_file(tmp_path)
    rc = cli.main(["workflow", "email-hardening", "--target", "127.0.0.1",
                   "--scope", scope, "--json"])
    assert rc in (0, 1)  # steps fail gracefully against bare localhost
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["workflow"] == "email-hardening"
    assert outcome["summary"]["total_steps"] == 7
