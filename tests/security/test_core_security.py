"""Security tests for sentinel core: scope bypass, executor, registry.

These pin the failure modes that would turn an authorized-assessment tool
into an unauthorized one: host confusion, shell/flag injection, secret
leakage through the environment, and runaway processes.
"""
import os
import sys
import time

import pytest

from sentinel.core.context import ExecutionContext
from sentinel.core.executor import CapabilityError, Executor
from sentinel.core.models import Finding, ParamSpec, ToolResult, ToolSpec
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope

PY = sys.executable


# --------------------------------------------------------------------------
# Scope bypass attempts
# --------------------------------------------------------------------------

class TestScopeBypass:
    @pytest.fixture
    def wildcard(self):
        return Scope(domains=["*.example.com"])

    @pytest.fixture
    def exact(self):
        return Scope(domains=["example.com"])

    @pytest.mark.parametrize("target", [
        "evil-example.com",            # suffix lookalike, not a subdomain
        "example.com.evil.com",        # in-scope name as attacker's subdomain
        "www.example.com.evil.com",
        "notexample.com",
        "example.co",
        "example.com.",                # trailing dot is fine on its own...
    ])
    def test_lookalike_domains_denied(self, wildcard, target):
        # ...except the trailing-dot form, which IS example.com.
        if target == "example.com.":
            assert wildcard.allows(target)
        else:
            assert not wildcard.allows(target), target

    def test_exact_domain_denies_subdomains(self, exact):
        assert exact.allows("example.com")
        assert not exact.allows("www.example.com")
        assert not exact.allows("evil-example.com")
        assert not exact.allows("example.com.evil.com")

    @pytest.mark.parametrize("target", [
        "http://example.com@evil.com/",          # userinfo trick
        "http://example.com@evil.com:80/",
        "https://user:pass@example.com@evil.com/",
        "http://example.com%40evil.com/",        # encoded @ in host
        "http://evil.com#@example.com/",
        "http://evil.com/example.com",
        "http://evil.com?x=example.com",
        "//evil.com/example.com",                # scheme-relative
        "evil.com/example.com",                  # path smuggling
        "evil.com:443",
        "example.com@evil.com",                  # bare userinfo form
        "example.com#@evil.com",
        "example.com\\@evil.com",                # backslash separator trick
        "http://example.com\\@evil.com/",
    ])
    def test_url_host_confusion_denied(self, wildcard, target):
        assert not wildcard.allows(target), target

    @pytest.mark.parametrize("target", [
        "http://evil.com@example.com/",   # real host is example.com
        "https://user:pass@www.example.com:8443/path",
        "http://EXAMPLE.COM./",
        "example.com:443",
        "www.example.com.",
        "//www.example.com/path",
    ])
    def test_real_host_allowed(self, wildcard, target):
        assert wildcard.allows(target), target

    @pytest.mark.parametrize("target", [
        "", "   ", None, 123, b"example.com",
        "http://", "http:///path", "://example.com",
        "example.com:99999", "example.com:0", "example.com:abc",
        "example.com:", ":443", "exa mple.com", "example .com",
        "-example.com", "example-.com", ".example.com", "example..com",
        "*.example.com", "*", "exam ple.com:80",
        "file:///etc/passwd", "file://example.com/etc/passwd",
        "gopher://example.com/", "javascript:alert(1)",
        "http://example.com:99999/", "http://[::1", "[example.com]",
        "999.999.999.999", "example.com\x00.evil.com",
        "http://example.com%2e%2e/",
    ])
    def test_malformed_targets_denied_never_raise(self, wildcard, target):
        assert wildcard.allows(target) is False, repr(target)

    def test_ip_bypasses(self):
        scope = Scope(ips=["203.0.113.10"], cidrs=["198.51.100.0/24"])
        assert scope.allows("203.0.113.10")
        assert not scope.allows("203.0.113.100")
        assert not scope.allows("http://203.0.113.10@evil.com/")
        # Decimal/octal/hex IP spellings are not the literal IP: deny.
        assert not scope.allows("3405803786")
        assert not scope.allows("0xcb00710a")
        assert not scope.allows("0313.0.0161.012")

    def test_loopback_variants_denied_without_gate(self):
        scope = Scope(domains=["*.example.com"], cidrs=["203.0.113.0/24"])
        for target in ("127.0.0.1", "127.1.2.3", "[::1]", "localhost",
                       "foo.localhost", "0.0.0.0", "[::]",
                       "[::ffff:127.0.0.1]", "http://[::ffff:127.0.0.1]/",
                       "http://localhost:2375/version"):
            assert not scope.allows(target), target

    def test_wildcard_does_not_cover_other_apex(self):
        scope = Scope(domains=["*.example.com", "*.example.org"])
        assert scope.allows("a.example.org")
        assert not scope.allows("a.example.net")
        assert not scope.allows("example.com.evil.org")


# --------------------------------------------------------------------------
# Executor hardening
# --------------------------------------------------------------------------

class TestExecutorSecurity:
    def test_string_argv_rejected(self):
        with pytest.raises(ValueError):
            Executor().run("echo hello")
        with pytest.raises(ValueError):
            Executor().run(b"echo hello")

    @pytest.mark.parametrize("argv", [
        [], [""], [123], [PY, None], [PY, b"-c"], None, 42,
        [PY, "-c", "print(1)\x00"],
    ])
    def test_malformed_argv_rejected(self, argv):
        with pytest.raises(ValueError):
            Executor().run(argv)

    def test_shell_metacharacters_are_literal(self, tmp_path):
        marker = tmp_path / "pwned"
        payload = f"; touch {marker} && echo hacked | cat"
        res = Executor().run([PY, "-c", "import sys; print(sys.argv[1])", payload])
        assert res.stdout.strip() == payload
        assert not marker.exists()

    def test_env_is_scrubbed(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_TEST_SECRET", "hunter2-do-not-leak")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "also-secret")
        res = Executor().run([PY, "-c",
                              "import os, json; print(json.dumps(dict(os.environ)))"])
        assert "hunter2-do-not-leak" not in res.stdout
        assert "SENTINEL_TEST_SECRET" not in res.stdout
        assert "AWS_SECRET_ACCESS_KEY" not in res.stdout
        assert "PATH" in res.stdout  # allowlisted vars still pass

    def test_env_extra_is_explicit_only(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_TEST_SECRET", "hunter2")
        res = Executor().run(
            [PY, "-c", "import os; print(os.environ.get('MY_FLAG'), "
                       "os.environ.get('SENTINEL_TEST_SECRET'))"],
            env_extra={"MY_FLAG": "on"})
        assert res.stdout.strip() == "on None"

    def test_missing_binary(self):
        with pytest.raises(CapabilityError):
            Executor().run(["sentinel-no-such-binary-xyz"])

    def test_timeout_kills_whole_process_group(self, tmp_path):
        # Child spawns a grandchild that would write a file after 1s.
        # Killing only the child would let the grandchild survive.
        marker = tmp_path / "grandchild-survived"
        grandchild = (
            "import time, pathlib; time.sleep(1); "
            f"pathlib.Path({str(marker)!r}).write_text('x')"
        )
        parent = (
            "import subprocess, sys, time; "
            f"subprocess.Popen([sys.executable, '-c', {grandchild!r}]); "
            "time.sleep(30)"
        )
        res = Executor().run([PY, "-c", parent], timeout=0.3)
        assert res.timed_out is True
        time.sleep(1.6)
        assert not marker.exists()

    def test_output_flood_is_capped_and_drained(self):
        # 5MB through a 1KB cap must complete (drained), not deadlock.
        start = time.monotonic()
        res = Executor(max_output=1024).run(
            [PY, "-c", "import sys; sys.stdout.write('x' * 5_000_000)"], timeout=20)
        assert time.monotonic() - start < 10
        assert res.truncated is True
        assert len(res.stdout.encode()) <= 1024
        assert res.returncode == 0

    def test_stderr_flood_is_capped(self):
        res = Executor(max_output=512).run(
            [PY, "-c", "import sys; sys.stderr.write('e' * 200000)"], timeout=20)
        assert res.truncated is True
        assert len(res.stderr.encode()) <= 512


# --------------------------------------------------------------------------
# Registry enforcement
# --------------------------------------------------------------------------

class NetworkStub:
    spec = ToolSpec(name="stub_net", category="test", description="net",
                    kind="builtin", network=True, target_param="target",
                    params=[ParamSpec("target", required=True)])

    def __init__(self):
        self.calls = []

    def execute(self, ctx, params):
        self.calls.append(dict(params))
        return ToolResult(
            tool="stub_net", target=params["target"], ok=True,
            findings=[Finding(tool="stub_net", target=params["target"],
                              title="seen")])


class TestRegistrySecurity:
    def test_out_of_scope_never_reaches_adapter(self):
        stub = NetworkStub()
        reg = Registry()
        reg.register(stub)
        ctx = ExecutionContext(scope=Scope(domains=["*.example.com"]), dns_resolver=lambda host: ["93.184.216.34"])
        for target in ("evil.com", "example.com.evil.com",
                       "http://example.com@evil.com/", "127.0.0.1",
                       "localhost", "-oProxyCommand=evil", ""):
            result = reg.run_tool("stub_net", ctx, {"target": target})
            assert result.ok is False, target
            assert result.error.startswith("out of scope:"), target
        assert stub.calls == []
        audit = ctx.store.audit_log()
        assert len(audit) == 7
        assert all(not entry["ok"] for entry in audit)

    def test_in_scope_reaches_adapter_and_records(self):
        stub = NetworkStub()
        reg = Registry()
        reg.register(stub)
        ctx = ExecutionContext(scope=Scope(domains=["*.example.com"]), dns_resolver=lambda host: ["93.184.216.34"])
        result = reg.run_tool("stub_net", ctx, {"target": "www.example.com"})
        assert result.ok
        assert stub.calls == [{"target": "www.example.com"}]
        assert len(ctx.store.findings()) == 1

    def test_deny_all_scope_blocks_network_tools(self):
        stub = NetworkStub()
        reg = Registry()
        reg.register(stub)
        ctx = ExecutionContext(scope=Scope())  # default deny
        result = reg.run_tool("stub_net", ctx, {"target": "example.com"})
        assert result.ok is False
        assert stub.calls == []

    def test_audit_does_not_store_raw_argv(self):
        class ArgvStub:
            spec = ToolSpec(name="stub_argv", category="test", description="a",
                            kind="builtin")

            def execute(self, ctx, params):
                return ToolResult(tool="stub_argv", ok=True,
                                  metadata={"argv": ["tool", "--password", "s3cret"]})

        reg = Registry()
        reg.register(ArgvStub())
        ctx = ExecutionContext(scope=Scope())
        reg.run_tool("stub_argv", ctx, {})
        (entry,) = ctx.store.audit_log()
        assert entry["argv_hash"] and "s3cret" not in str(entry)
