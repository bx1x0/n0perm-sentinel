"""integration wiring: policy gate at entrypoints, new CLI commands."""
import json

from sentinel.cli import main
from sentinel.core.context import ExecutionContext
from sentinel.core.registry import Registry, default_registry
from sentinel.core.scope import Scope


def _scope_file(tmp_path):
    p = tmp_path / "scope.json"
    p.write_text(json.dumps({"engagement": "lab", "domains": [],
                             "ips": [], "cidrs": [],
                             "allow_localhost": True}))
    return str(p)


def test_registry_policy_denies_intrusive_without_approval():
    reg = default_registry()
    ctx = ExecutionContext(Scope(allow_localhost=True),
                           require_approval=True)
    result = reg.run_tool("sqlmap", ctx, {"target": "http://127.0.0.1/"})
    assert not result.ok
    assert "approval" in result.error.lower()


def test_registry_policy_allows_intrusive_with_exact_true():
    reg = default_registry()
    ctx = ExecutionContext(Scope(allow_localhost=True),
                           require_approval=True,
                           approval_callback=lambda t, p: True)
    # sqlmap binary absent in test env -> capability error, not approval.
    result = reg.run_tool("sqlmap", ctx, {"target": "http://127.0.0.1/"})
    assert "approval" not in (result.error or "").lower()


def test_registry_counts():
    reg = default_registry()
    names = reg.names()
    assert len(names) == 222 and len(set(names)) == 222
    for name in ("semgrep", "gitleaks", "lynis", "wapiti", "burp",
                 "impacket-secretsdump", "bloodhound-python",
                 "airodump-ng", "tshark", "netcat", "ssh-audit"):
        assert name in names


def test_cli_health_json(capsys):
    code = main(["health", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["total"] == 222
    assert code in (0, 1)


def test_cli_orchestrate_smoke(tmp_path, capsys):
    code = main(["orchestrate", "--objective", "recon web assessment",
                 "--target", "127.0.0.1", "--scope", _scope_file(tmp_path),
                 "--budget", "3", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["target"] == "127.0.0.1"
    assert "summary" in out and "prioritized" in out
    assert code in (0, 1)


def test_cli_intel_enrich_and_status(tmp_path, capsys):
    from sentinel.core.models import Finding, Severity
    from sentinel.core.store import EvidenceStore
    db = str(tmp_path / "ev.db")
    store = EvidenceStore(db)
    f = Finding(tool="nuclei", target="127.0.0.1",
                title="CVE-2021-44228 Log4Shell",
                severity=Severity.CRITICAL, evidence="log4j 2.14")
    store.add_finding(f)
    store.close()
    assert main(["intel", "enrich", "--db", db, "--json"]) == 0
    enriched = json.loads(capsys.readouterr().out)
    assert enriched and enriched[0]["cve_ids"] == ["CVE-2021-44228"]
    assert main(["intel", "status", f.id, "triaged", "--db", db]) == 0
    capsys.readouterr()
    # invalid transition new->... triaged->new is not in graph
    assert main(["intel", "status", f.id, "new", "--db", db]) == 1


def test_cli_run_intrusive_needs_approve_flag(tmp_path, capsys):
    code = main(["run", "sqlmap", "--target", "http://127.0.0.1/",
                 "--scope", _scope_file(tmp_path), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and "approval" in out["error"].lower()
