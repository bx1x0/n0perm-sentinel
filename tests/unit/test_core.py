"""Unit tests for sentinel core: scope, executor, registry, store, config."""
import json
import sys
import time
import types

import pytest

from sentinel.core.config import load_scope_file
from sentinel.core.context import ExecutionContext
from sentinel.core.executor import CapabilityError, Executor
from sentinel.core.models import Finding, ParamSpec, Severity, ToolSpec
from sentinel.core.registry import Registry, default_registry
from sentinel.core.scope import Scope, ScopeError
from sentinel.core.store import EvidenceStore

PY = sys.executable


# --------------------------------------------------------------------------
# Stub adapters (adapters package is built by a parallel team)
# --------------------------------------------------------------------------

class EchoAdapter:
    spec = ToolSpec(
        name="stub_echo", category="test", description="echo", kind="builtin",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True),
            ParamSpec("count", type="integer", default=1),
            ParamSpec("verbose", type="boolean", default=False),
            ParamSpec("mode", enum=["fast", "deep"], default="fast"),
        ],
    )

    def execute(self, ctx, params):
        from sentinel.core.models import ToolResult
        finding = Finding(tool="stub_echo", target=params["target"],
                          title="echoed", severity=Severity.LOW,
                          evidence=f"count={params['count']} mode={params['mode']}")
        return ToolResult(tool="stub_echo", target=params["target"], ok=True,
                          findings=[finding], metadata={"params": dict(params)})


class BoomAdapter:
    spec = ToolSpec(name="stub_boom", category="test", description="boom",
                    kind="builtin")

    def execute(self, ctx, params):
        raise RuntimeError("kaboom")


class MissingBinaryAdapter:
    spec = ToolSpec(name="stub_ext", category="test", description="ext",
                    kind="external", binary="sentinel-no-such-binary-xyz",
                    network=True, target_param="target",
                    params=[ParamSpec("target", required=True)])

    def execute(self, ctx, params):  # pragma: no cover - must not be reached
        raise AssertionError("execute called despite missing binary")


class OfflineAdapter:
    spec = ToolSpec(name="stub_offline", category="test", description="off",
                    kind="builtin", network=False)

    def execute(self, ctx, params):
        from sentinel.core.models import ToolResult
        return ToolResult(tool="stub_offline", ok=True)


def make_ctx(scope=None):
    return ExecutionContext(scope=scope if scope is not None else Scope(), dns_resolver=lambda host: ["93.184.216.34"])


# --------------------------------------------------------------------------
# Scope
# --------------------------------------------------------------------------

class TestScope:
    def test_default_deny(self):
        scope = Scope()
        assert not scope.allows("example.com")
        assert not scope.allows("https://example.com/")
        assert not scope.allows("203.0.113.1")
        assert not scope.allows("localhost")

    def test_exact_domain_only(self):
        scope = Scope(domains=["example.com"])
        assert scope.allows("example.com")
        assert scope.allows("https://example.com/path?q=1")
        assert scope.allows("example.com:8443")
        assert not scope.allows("www.example.com")
        assert not scope.allows("other.com")

    def test_wildcard_allows_apex_and_subdomains(self):
        scope = Scope(domains=["*.example.com"])
        assert scope.allows("example.com")
        assert scope.allows("www.example.com")
        assert scope.allows("a.b.example.com")
        assert scope.allows("https://api.example.com:443/v1")
        assert not scope.allows("other.com")

    def test_case_and_trailing_dot(self):
        scope = Scope(domains=["Example.COM."])
        assert scope.allows("EXAMPLE.COM")
        assert scope.allows("example.com.")
        assert scope.allows("https://Example.Com./x")

    def test_ips_and_cidrs(self):
        scope = Scope(ips=["203.0.113.10", "2001:db8::1"],
                      cidrs=["198.51.100.0/24", "2001:db8:1::/48"])
        assert scope.allows("203.0.113.10")
        assert scope.allows("203.0.113.10:8080")
        assert scope.allows("http://203.0.113.10/admin")
        assert not scope.allows("203.0.113.11")
        assert scope.allows("198.51.100.200")
        assert not scope.allows("198.51.101.1")
        assert scope.allows("[2001:db8::1]:443")
        assert scope.allows("2001:db8:1::5")
        assert not scope.allows("2001:db8:2::5")

    def test_localhost_gate(self):
        denied = Scope(domains=["example.com"])
        for target in ("localhost", "localhost:8000", "127.0.0.1",
                       "127.0.0.2", "[::1]", "http://127.0.0.1:9000/"):
            assert not denied.allows(target), target

        allowed = Scope(allow_localhost=True)
        for target in ("localhost", "localhost:8000", "127.0.0.1",
                       "[::1]:8080", "http://localhost/x"):
            assert allowed.allows(target), target
        assert not allowed.allows("example.com")

    def test_localhost_explicitly_listed(self):
        assert Scope(ips=["127.0.0.1"]).allows("127.0.0.1")
        assert Scope(domains=["localhost"]).allows("localhost")
        assert Scope(cidrs=["127.0.0.0/8"]).allows("127.0.0.5")

    def test_require_raises(self):
        scope = Scope(domains=["example.com"])
        scope.require("example.com")  # no raise
        with pytest.raises(ScopeError):
            scope.require("evil.com")

    def test_to_dict_round_trip_shape(self):
        scope = Scope(domains=["*.example.com", "plain.com"],
                      ips=["203.0.113.1"], cidrs=["198.51.100.0/24"],
                      allow_localhost=True, engagement="Acme")
        assert scope.to_dict() == {
            "engagement": "Acme",
            "domains": ["*.example.com", "plain.com"],
            "ips": ["203.0.113.1"],
            "cidrs": ["198.51.100.0/24"],
            "allow_localhost": True,
        }

    def test_invalid_scope_entries_raise(self):
        with pytest.raises(ValueError):
            Scope(domains=["not a domain!!"])
        with pytest.raises(ValueError):
            Scope(ips=["999.1.1.1"])
        with pytest.raises(ValueError):
            Scope(cidrs=["10.0.0.0/99"])


# --------------------------------------------------------------------------
# Executor
# --------------------------------------------------------------------------

class TestExecutor:
    def test_echo(self):
        res = Executor().run([PY, "-c", "print('hello sentinel')"])
        assert res.ok if hasattr(res, "ok") else True
        assert res.stdout.strip() == "hello sentinel"
        assert res.returncode == 0
        assert res.timed_out is False
        assert res.truncated is False
        assert res.argv[0] == PY
        assert res.duration >= 0

    def test_stderr_and_returncode(self):
        res = Executor().run([PY, "-c", "import sys; sys.stderr.write('oops'); sys.exit(3)"])
        assert res.stderr == "oops"
        assert res.returncode == 3

    def test_which_and_available(self):
        ex = Executor()
        assert ex.available(PY)
        assert ex.which(PY) == PY
        assert not ex.available("sentinel-no-such-binary-xyz")
        assert ex.which("sentinel-no-such-binary-xyz") is None

    def test_missing_binary_raises_capability(self):
        with pytest.raises(CapabilityError) as excinfo:
            Executor().run(["sentinel-no-such-binary-xyz", "--help"])
        assert excinfo.value.binary == "sentinel-no-such-binary-xyz"

    def test_timeout_kills(self):
        start = time.monotonic()
        res = Executor().run([PY, "-c", "import time; time.sleep(30)"], timeout=0.3)
        elapsed = time.monotonic() - start
        assert res.timed_out is True
        assert elapsed < 5
        assert res.returncode not in (0, None)

    def test_output_cap(self):
        ex = Executor(max_output=1000)
        res = ex.run([PY, "-c", "print('x' * 100000)"])
        assert res.truncated is True
        assert len(res.stdout.encode()) <= 1000
        assert res.returncode == 0


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

class TestRegistry:
    def registry(self):
        reg = Registry()
        reg.register(EchoAdapter())
        reg.register(BoomAdapter())
        reg.register(MissingBinaryAdapter())
        reg.register(OfflineAdapter())
        return reg

    def test_register_get_names_categories(self):
        reg = self.registry()
        assert reg.get("stub_echo") is not None
        assert reg.get("nope") is None
        assert set(reg.names()) == {"stub_echo", "stub_boom", "stub_ext", "stub_offline"}
        assert len(reg.all()) == 4
        assert set(reg.by_category()) == {"test"}
        with pytest.raises(ValueError):
            reg.register(EchoAdapter())

    def test_capabilities(self):
        caps = {c["name"]: c for c in self.registry().capabilities()}
        assert caps["stub_echo"] == {"name": "stub_echo", "kind": "builtin",
                                     "binary": None, "available": True}
        assert caps["stub_ext"]["available"] is False
        assert caps["stub_ext"]["binary"] == "sentinel-no-such-binary-xyz"

    def test_run_tool_happy_path_coerces_and_records(self):
        reg = self.registry()
        ctx = make_ctx(Scope(domains=["example.com"]))
        result = reg.run_tool("stub_echo", ctx,
                              {"target": "example.com", "count": "3",
                               "verbose": "true", "mode": "deep",
                               "undeclared": "dropped"})
        assert result.ok and result.error is None
        assert result.metadata["params"]["count"] == 3
        assert result.metadata["params"]["verbose"] is True
        assert "undeclared" not in result.metadata["params"]
        assert len(ctx.store.findings()) == 1
        audit = ctx.store.audit_log()
        assert len(audit) == 1 and audit[0]["tool"] == "stub_echo" and audit[0]["ok"]

    def test_defaults_applied(self):
        reg = self.registry()
        ctx = make_ctx(Scope(domains=["example.com"]))
        result = reg.run_tool("stub_echo", ctx, {"target": "example.com"})
        assert result.ok
        assert result.metadata["params"] == {
            "target": "example.com", "count": 1, "verbose": False, "mode": "fast"}

    def test_unknown_tool_never_raises(self):
        reg = self.registry()
        ctx = make_ctx()
        result = reg.run_tool("does_not_exist", ctx, {})
        assert result.ok is False
        assert "unknown tool" in result.error
        assert ctx.store.audit_log()[0]["ok"] is False

    def test_missing_required_param(self):
        reg = self.registry()
        result = reg.run_tool("stub_echo", make_ctx(Scope(domains=["example.com"])), {})
        assert result.ok is False
        assert "missing required parameter: target" in result.error

    def test_invalid_int_and_bool_and_enum(self):
        reg = self.registry()
        ctx = make_ctx(Scope(domains=["example.com"]))
        for params in ({"target": "example.com", "count": "three"},
                       {"target": "example.com", "count": True},
                       {"target": "example.com", "verbose": "maybe"},
                       {"target": "example.com", "mode": "turbo"}):
            result = reg.run_tool("stub_echo", ctx, params)
            assert result.ok is False, params
            assert "invalid parameter" in result.error

    def test_out_of_scope_refused_and_audited(self):
        reg = self.registry()
        ctx = make_ctx(Scope(domains=["example.com"]))
        result = reg.run_tool("stub_echo", ctx, {"target": "evil.com"})
        assert result.ok is False
        assert result.error == "out of scope: evil.com"
        assert result.findings == []
        audit = ctx.store.audit_log()
        assert len(audit) == 1
        assert audit[0]["ok"] is False
        assert "out of scope" in audit[0]["detail"]
        assert ctx.store.findings() == []

    def test_missing_binary_result(self):
        reg = self.registry()
        ctx = make_ctx(Scope(domains=["example.com"]))
        result = reg.run_tool("stub_ext", ctx, {"target": "example.com"})
        assert result.ok is False
        assert result.error == "tool not installed: sentinel-no-such-binary-xyz"
        assert ctx.store.audit_log()[0]["ok"] is False

    def test_adapter_exception_becomes_error_result(self):
        reg = self.registry()
        ctx = make_ctx()
        result = reg.run_tool("stub_boom", ctx, {})
        assert result.ok is False
        assert "RuntimeError" in result.error and "kaboom" in result.error
        assert ctx.store.audit_log()[0]["ok"] is False

    def test_offline_tool_needs_no_scope(self):
        reg = self.registry()
        result = reg.run_tool("stub_offline", make_ctx(Scope()), {})
        assert result.ok

    def test_run_tool_bad_params_type(self):
        reg = self.registry()
        result = reg.run_tool("stub_echo", make_ctx(), "target=example.com")
        assert result.ok is False

    def test_default_registry_lazy_import(self, monkeypatch):
        fake = types.ModuleType("sentinel.adapters")
        fake.ALL_ADAPTER_CLASSES = [EchoAdapter, OfflineAdapter]
        monkeypatch.setitem(sys.modules, "sentinel.adapters", fake)
        reg = default_registry()
        assert set(reg.names()) == {"stub_echo", "stub_offline"}


# --------------------------------------------------------------------------
# Store / context / config
# --------------------------------------------------------------------------

def make_finding(title="Issue", severity=Severity.HIGH, target="example.com",
                 tool="stub_echo", evidence="proof"):
    return Finding(tool=tool, target=target, title=title,
                   severity=severity, evidence=evidence)


class TestStore:
    def test_add_and_dedupe_by_fingerprint(self):
        store = EvidenceStore()
        assert store.add_finding(make_finding()) is True
        assert store.add_finding(make_finding()) is False  # same fingerprint
        assert store.add_finding(make_finding(title="Other")) is True
        assert len(store.findings()) == 2

    def test_add_findings_counts_new_only(self):
        store = EvidenceStore()
        batch = [make_finding(title="A"), make_finding(title="B"), make_finding(title="A")]
        assert store.add_findings(batch) == 2
        assert store.add_findings(batch) == 0

    def test_findings_filters(self):
        store = EvidenceStore()
        store.add_finding(make_finding(title="A", severity=Severity.HIGH))
        store.add_finding(make_finding(title="B", severity=Severity.LOW,
                                       target="other.com"))
        assert [f.title for f in store.findings(target="example.com")] == ["A"]
        assert [f.title for f in store.findings(severity="low")] == ["B"]
        assert [f.title for f in store.findings(severity=Severity.HIGH)] == ["A"]
        with pytest.raises(ValueError):
            store.findings(severity="severe")

    def test_finding_round_trip(self):
        store = EvidenceStore()
        original = make_finding()
        original.references = ["https://example.com/ref"]
        store.add_finding(original)
        (loaded,) = store.findings()
        assert loaded.id == original.id
        assert loaded.severity is Severity.HIGH
        assert loaded.references == ["https://example.com/ref"]
        assert loaded.fingerprint == original.fingerprint

    def test_audit_log(self):
        store = EvidenceStore()
        store.audit("stub_echo", "example.com", "abc123", True)
        store.audit("stub_echo", "evil.com", "", False, detail="out of scope: evil.com")
        log = store.audit_log()
        assert len(log) == 2
        assert log[0]["ok"] is True and log[0]["argv_hash"] == "abc123"
        assert log[1]["ok"] is False and "out of scope" in log[1]["detail"]
        assert all(entry["ts"] for entry in log)

    def test_summary(self):
        store = EvidenceStore()
        store.add_finding(make_finding(title="A", severity=Severity.HIGH))
        store.add_finding(make_finding(title="B", severity=Severity.HIGH))
        store.add_finding(make_finding(title="C", severity=Severity.INFO,
                                       tool="other_tool"))
        summary = store.summary()
        assert summary["total"] == 3
        assert summary["by_severity"]["high"] == 2
        assert summary["by_severity"]["info"] == 1
        assert summary["by_severity"]["critical"] == 0
        assert summary["by_tool"] == {"stub_echo": 2, "other_tool": 1}

    def test_file_backed_store_persists(self, tmp_path):
        path = str(tmp_path / "nested" / "evidence.db")
        store = EvidenceStore(path)
        store.add_finding(make_finding())
        store.audit("stub_echo", "example.com", "", True)
        store.close()
        reopened = EvidenceStore(path)
        assert len(reopened.findings()) == 1
        assert len(reopened.audit_log()) == 1
        reopened.close()


class TestContextAndConfig:
    def test_context_defaults_deny_all(self):
        ctx = ExecutionContext(scope=None)
        assert not ctx.allows("example.com")
        with pytest.raises(ScopeError):
            ctx.require_scope("example.com")

    def test_context_record_hashes_argv(self):
        ctx = make_ctx(Scope(domains=["example.com"]))
        reg = Registry()
        reg.register(EchoAdapter())
        reg.run_tool("stub_echo", ctx, {"target": "example.com"})
        # Second identical run: finding deduped, audit still recorded.
        reg.run_tool("stub_echo", ctx, {"target": "example.com"})
        assert len(ctx.store.findings()) == 1
        assert len(ctx.store.audit_log()) == 2

    def test_load_scope_file(self, tmp_path):
        path = tmp_path / "scope.json"
        path.write_text(json.dumps({
            "engagement": "Acme Q3",
            "domains": ["*.example.com"],
            "ips": ["203.0.113.10"],
            "cidrs": ["198.51.100.0/24"],
            "allow_localhost": True,
        }))
        scope = load_scope_file(str(path))
        assert scope.engagement == "Acme Q3"
        assert scope.allows("www.example.com")
        assert scope.allows("203.0.113.10")
        assert scope.allows("198.51.100.9")
        assert scope.allows("localhost")
        assert not scope.allows("evil.com")

    def test_load_scope_file_rejects_bad_input(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        with pytest.raises(ValueError):
            load_scope_file(str(bad))

        wrong_type = tmp_path / "wrong.json"
        wrong_type.write_text(json.dumps({"allow_localhost": "false"}))
        with pytest.raises(ValueError):
            load_scope_file(str(wrong_type))

        wrong_list = tmp_path / "wrong2.json"
        wrong_list.write_text(json.dumps({"domains": "example.com"}))
        with pytest.raises(ValueError):
            load_scope_file(str(wrong_list))

        with pytest.raises(FileNotFoundError):
            load_scope_file(str(tmp_path / "missing.json"))
