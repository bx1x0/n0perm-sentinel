"""Registry health check tests (fake executor/runner, no real binaries)."""
import pytest

from sentinel.core.executor import CapabilityError, ExecResult
from sentinel.core.health import (
    compare_versions, format_health_report, health_report, parse_version,
)
from sentinel.core.models import ToolSpec


def adapter(name, kind="external", binary=None):
    spec = ToolSpec(name=name, category="test", description="t", kind=kind,
                    binary=binary if binary is not None else
                    (name if kind == "external" else None))
    return type("Adapter", (), {"spec": spec})()


class FakeRegistry:
    def __init__(self, adapters):
        self._adapters = adapters

    def all(self):
        return list(self._adapters)


class FakeExecutor:
    """available set + argv -> ExecResult/exception mapping."""

    def __init__(self, available=(), outputs=None):
        self._available = set(available)
        self._outputs = outputs or {}
        self.calls = []

    def available(self, binary):
        return binary in self._available

    def run(self, argv, timeout=None):
        self.calls.append((list(argv), timeout))
        result = self._outputs.get(tuple(argv))
        if result is None:
            return ExecResult(stdout="", stderr="usage", returncode=1,
                              argv=list(argv))
        if isinstance(result, Exception):
            raise result
        return result


def ok_result(text, returncode=0):
    return ExecResult(stdout=text, stderr="", returncode=returncode)


# -- version parsing ------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("nmap version 7.94 ( https://nmap.org )", (7, 94)),
    ("Nuclei Engine Version: v3.2.4", (3, 2, 4)),
    ("sqlmap/1.8.2#stable", (1, 8, 2)),
    ("hydra v9.5 (c) 2023", (9, 5)),
    ("built 2024.01.15\ntool version 2.3", (2, 3)),  # version line wins
    ("no version here", None),
    ("", None),
    (None, None),
])
def test_parse_version(text, expected):
    assert parse_version(text) == expected


def test_compare_versions():
    assert compare_versions((7, 94), (7, 0)) == 1
    assert compare_versions((1, 7), (1, 7, 0)) == 0
    assert compare_versions((0, 49), (0, 50)) == -1


# -- statuses ---------------------------------------------------------------------

def test_builtin_always_ok_without_probing():
    executor = FakeExecutor()
    report = health_report(FakeRegistry([adapter("dns_records",
                                                 kind="builtin")]),
                           executor=executor)
    tool = report["tools"][0]
    assert tool["status"] == "ok" and tool["installed"] is True
    assert tool["version"] is None and executor.calls == []
    assert report["summary"] == {"total": 1, "ok": 1, "missing": 0,
                                 "broken": 0, "outdated": 0,
                                 "builtin": 1, "external": 0}


def test_external_ok_with_version():
    executor = FakeExecutor(
        available=["nmap"],
        outputs={("nmap", "--version"): ok_result("Nmap version 7.94")})
    report = health_report(FakeRegistry([adapter("nmap")]),
                           executor=executor)
    tool = report["tools"][0]
    assert tool["status"] == "ok" and tool["version"] == "7.94"
    assert tool["min_version"] == "7.0" and tool["installed"] is True
    # Short timeout is passed through.
    assert executor.calls[0][1] == 5.0


def test_missing_binary_not_probed():
    executor = FakeExecutor(available=[])
    report = health_report(FakeRegistry([adapter("nmap")]),
                           executor=executor)
    tool = report["tools"][0]
    assert tool["status"] == "missing" and tool["installed"] is False
    assert executor.calls == []


def test_outdated_below_minimum():
    executor = FakeExecutor(
        available=["sqlmap"],
        outputs={("sqlmap", "--version"): ok_result("1.6.12")})
    tool = health_report(FakeRegistry([adapter("sqlmap")]),
                         executor=executor)["tools"][0]
    assert tool["status"] == "outdated" and tool["installed"] is True
    assert "below minimum 1.7" in tool["detail"]


def test_version_arg_fallback_order():
    executor = FakeExecutor(
        available=["nikto"],
        outputs={("nikto", "-version"):
                 ok_result("Nikto version 2.5.0")})
    tool = health_report(FakeRegistry([adapter("nikto")]),
                         executor=executor)["tools"][0]
    assert tool["status"] == "ok" and tool["version"] == "2.5.0"
    assert [c[0] for c in executor.calls] == [["nikto", "--version"],
                                              ["nikto", "-version"]]


def test_version_on_stderr_and_nonzero_exit_still_ok():
    executor = FakeExecutor(
        available=["hydra"],
        outputs={("hydra", "--version"): ExecResult(
            stdout="", stderr="Hydra v9.5", returncode=1)})
    tool = health_report(FakeRegistry([adapter("hydra")]),
                         executor=executor)["tools"][0]
    assert tool["status"] == "ok" and tool["version"] == "9.5"


def test_broken_when_all_probes_fail():
    executor = FakeExecutor(available=["nmap"])  # every probe exits 1
    tool = health_report(FakeRegistry([adapter("nmap")]),
                         executor=executor)["tools"][0]
    assert tool["status"] == "broken" and tool["installed"] is True
    assert len(executor.calls) == 3  # all version-arg forms tried


def test_broken_on_timeout():
    executor = FakeExecutor(
        available=["nmap"],
        outputs={("nmap", "--version"): ExecResult(
            stdout="", returncode=None, timed_out=True)})
    tool = health_report(FakeRegistry([adapter("nmap")]),
                         executor=executor)["tools"][0]
    assert tool["status"] == "broken" and "timed out" in tool["detail"]


def test_ok_version_unknown_when_probe_succeeds_without_version():
    executor = FakeExecutor(
        available=["custom-tool"],
        outputs={("custom-tool", "--version"): ok_result("hello")})
    tool = health_report(FakeRegistry([adapter("custom-tool")]),
                         executor=executor)["tools"][0]
    assert tool["status"] == "ok" and tool["version"] is None
    assert tool["min_version"] is None


def test_capability_error_means_missing_without_availability_check():
    def runner(argv, timeout):
        raise CapabilityError(argv[0])

    tool = health_report([adapter("nmap")], runner=runner)["tools"][0]
    assert tool["status"] == "missing"


def test_runner_injection_and_shared_binary_cache():
    calls = []

    def runner(argv, timeout):
        calls.append(argv)
        return ("tool version 3.1.0", "", 0)

    adapters = [adapter("gobuster"), adapter("gobuster-alias",
                                             binary="gobuster")]
    report = health_report(adapters, runner=runner)
    assert [t["status"] for t in report["tools"]] == ["ok", "ok"]
    assert len(calls) == 1  # probed once per binary


def test_malformed_specs_broken_not_raised():
    entries = [{"name": "", "kind": "external", "binary": "x"},
               {"name": "weird", "kind": "mystery", "binary": "x"},
               adapter("nobinary", binary=""),
               None]
    report = health_report(entries, runner=lambda a, t: ("", "", 0))
    assert [t["status"] for t in report["tools"]] == ["broken"] * 4
    assert report["summary"]["broken"] == 4


def test_summary_counts_and_format():
    executor = FakeExecutor(
        available=["nmap", "sqlmap"],
        outputs={("nmap", "--version"): ok_result("Nmap version 7.94"),
                 ("sqlmap", "--version"): ok_result("1.0")})
    registry = FakeRegistry([adapter("dns_records", kind="builtin"),
                             adapter("nmap"), adapter("sqlmap"),
                             adapter("hydra")])
    report = health_report(registry, executor=executor)
    assert report["summary"] == {"total": 4, "ok": 2, "missing": 1,
                                 "broken": 0, "outdated": 1,
                                 "builtin": 1, "external": 3}
    assert report["checked_at"]
    text = format_health_report(report)
    assert "ok: 2" in text and "outdated" in text and "sqlmap" in text


def test_min_versions_override():
    executor = FakeExecutor(
        available=["nmap"],
        outputs={("nmap", "--version"): ok_result("Nmap version 7.94")})
    tool = health_report([adapter("nmap")], executor=executor,
                         min_versions={"nmap": (8, 0)})["tools"][0]
    assert tool["status"] == "outdated"


@pytest.mark.parametrize("timeout", [0, -1, 31, "5", True, None])
def test_invalid_timeout_rejected(timeout):
    with pytest.raises(ValueError):
        health_report([], timeout=timeout)


def test_empty_registry():
    report = health_report(FakeRegistry([]), executor=FakeExecutor())
    assert report["tools"] == [] and report["summary"]["total"] == 0
