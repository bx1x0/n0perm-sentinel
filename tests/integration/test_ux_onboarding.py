"""UX: one-command assess, scope discovery/CRUD, wizard, ping probe."""
import json
import sys

import pytest

from sentinel import cli
from sentinel.core import health, scopefile


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SENTINEL_SCOPE_FILE", raising=False)
    return tmp_path


def _fake_workflow(monkeypatch):
    import sentinel.workflows as workflows
    calls = {}

    def run_workflow(name, registry, ctx, target, extra_params=None):
        calls.update(name=name, target=target)
        return {"workflow": name, "target": target, "results": [],
                "summary": {"succeeded": 1, "total_steps": 1, "skipped": 0,
                            "findings": 0, "failed_required": 0}}
    monkeypatch.setattr(workflows, "run_workflow", run_workflow)
    return calls


# --- assess ---------------------------------------------------------------

def test_assess_confirm_yes_creates_scope_and_report(tmp_path, monkeypatch,
                                                     capsys):
    calls = _fake_workflow(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    code = cli.main(["assess", "example.com",
                     "--workflow", "email-impersonation-check"])
    assert code == 0
    data = json.loads((tmp_path / "scope.json").read_text())
    assert data["domains"] == ["example.com", "*.example.com",
                               "www.example.com"]
    assert calls == {"name": "email-impersonation-check",
                     "target": "example.com"}
    assert (tmp_path / "sentinel-report.md").is_file()
    out = capsys.readouterr().out
    assert "scope created" in out and "report:" in out


def test_assess_confirm_no_refuses_and_creates_nothing(tmp_path, monkeypatch,
                                                       capsys):
    _fake_workflow(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    code = cli.main(["assess", "example.com",
                     "--workflow", "email-impersonation-check"])
    assert code == 1
    assert not (tmp_path / "scope.json").exists()
    assert "not authorized" in capsys.readouterr().err


def test_assess_yes_flag_noninteractive(tmp_path, monkeypatch):
    _fake_workflow(monkeypatch)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    code = cli.main(["assess", "www.example.com", "--yes-i-am-authorized",
                     "--workflow", "email-impersonation-check"])
    assert code == 0
    data = json.loads((tmp_path / "scope.json").read_text())
    assert "example.com" in data["domains"]  # www stripped to apex


def test_assess_noninteractive_without_flag_refuses(tmp_path, monkeypatch):
    _fake_workflow(monkeypatch)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    code = cli.main(["assess", "example.com",
                     "--workflow", "email-impersonation-check"])
    assert code == 1
    assert not (tmp_path / "scope.json").exists()


def test_assess_existing_scope_no_prompt(tmp_path, monkeypatch):
    _fake_workflow(monkeypatch)
    assert cli.main(["scope", "init", "example.com"]) == 0

    def boom(prompt=""):
        raise AssertionError("must not prompt when already in scope")
    monkeypatch.setattr("builtins.input", boom)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli.main(["assess", "example.com",
                     "--workflow", "email-impersonation-check"]) == 0


def test_assess_invalid_target(tmp_path, capsys):
    assert cli.main(["assess", "not a domain!!"]) == 2
    assert "invalid" in capsys.readouterr().err


# --- scope subcommands + discovery ----------------------------------------

def test_scope_init_add_list_remove(tmp_path, capsys):
    assert cli.main(["scope", "init", "example.com"]) == 0
    assert cli.main(["scope", "add", "other.org"]) == 0
    capsys.readouterr()
    assert cli.main(["scope", "list"]) == 0
    out = capsys.readouterr().out
    assert "example.com" in out and "*.other.org" in out
    assert cli.main(["scope", "remove", "example.com"]) == 0
    data = json.loads((tmp_path / "scope.json").read_text())
    assert not any("example.com" in d for d in data["domains"])
    assert "other.org" in data["domains"]


def test_scope_list_without_file_friendly_error(capsys):
    assert cli.main(["scope", "list"]) == 1
    assert "sentinel scope init" in capsys.readouterr().err


def test_discovery_order(tmp_path, monkeypatch):
    home_scope = tmp_path / "home" / ".sentinel" / "scope.json"
    home_scope.parent.mkdir(parents=True)
    home_scope.write_text('{"domains": ["home.example.com"]}')
    assert scopefile.discover_scope_file() == home_scope
    local = tmp_path / "scope.json"
    local.write_text('{"domains": ["example.com"]}')
    assert scopefile.discover_scope_file() == local
    monkeypatch.setenv("SENTINEL_SCOPE_FILE", "/tmp/env-scope.json")
    assert str(scopefile.discover_scope_file()) == "/tmp/env-scope.json"
    assert str(scopefile.discover_scope_file("explicit.json")) == "explicit.json"


def test_run_auto_discovers_scope(tmp_path, monkeypatch, capsys):
    assert cli.main(["scope", "init", "example.com"]) == 0
    capsys.readouterr()
    # hash_identifier is offline/builtin; no --scope passed.
    code = cli.main(["run", "hash_identifier", "--target", "example.com",
                     "--param", "hash=" + "a" * 32, "--json"])
    assert code == 0


def test_run_without_scope_friendly_error(capsys):
    code = cli.main(["run", "dns_records", "--target", "example.com"])
    assert code == 1
    err = capsys.readouterr().err
    assert "sentinel assess example.com" in err
    assert "sentinel scope init example.com" in err


# --- wizard ----------------------------------------------------------------

def test_no_args_non_tty_prints_help(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert cli.main([]) == 0
    assert "assess" in capsys.readouterr().out


def test_wizard_exit_and_list(monkeypatch, capsys):
    answers = iter(["bogus", "5"])
    assert cli._wizard(input_fn=lambda prompt="": next(answers)) == 0
    assert "Assess a target" in capsys.readouterr().out
    assert cli._wizard(input_fn=lambda prompt="": "3") == 0
    assert "tool(s)" in capsys.readouterr().out


# --- Windows ping ------------------------------------------------------------

def test_ping_health_probe_windows_usage():
    def runner(argv, timeout):
        assert argv[0] == "ping"
        # Windows ping.exe with no args: usage text, exit 1.
        return ("Usage: ping [-t] [-a] [-n count] [-l size] "
                "target_name", "", 1, False)
    status, version, detail = health._probe_binary(
        "ping", executor=None, runner=runner, timeout=5)
    assert status == "ok" and version is None
    assert "no version flag" in detail


def test_ping_health_probe_missing():
    def runner(argv, timeout):
        raise FileNotFoundError(argv[0])
    status, _v, _d = health._probe_binary(
        "ping", executor=None, runner=runner, timeout=5)
    assert status == "missing"


def test_ping_adapter_windows_argv_and_parser(monkeypatch):
    from sentinel.adapters.external_osint import PingAdapter
    monkeypatch.setattr(sys, "platform", "win32")
    adapter = PingAdapter()
    assert adapter.build_argv({"target": "example.com", "count": 3}) == \
        ["ping", "-n", "3", "-w", "2000", "example.com"]
    findings = adapter.parse(
        "Ping statistics for 93.184.216.34:\n"
        "    Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),\n"
        "    Minimum = 10ms, Maximum = 12ms, Average = 11ms",
        {"target": "example.com"})
    titles = [f.title for f in findings]
    assert any("3/3 replies" in t for t in titles)
    assert any("avg 11 ms" in t for t in titles)
