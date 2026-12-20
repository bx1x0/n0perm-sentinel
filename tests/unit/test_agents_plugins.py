"""Unit tests: agents, plugins, ratelimit, cache, pool, profiles."""
import json
import threading
from pathlib import Path

import pytest

from sentinel.adapters.base import BuiltinAdapter
from sentinel.agents import (
    SPECIALIST_PROFILES,
    AssessmentAgent,
    build_findings_graph,
    is_intrusive,
    recommend_next,
)
from sentinel.core.cache import ResultCache, make_cache_key
from sentinel.core.context import ExecutionContext
from sentinel.core.models import Finding, ParamSpec, Severity, ToolSpec
from sentinel.core.pool import run_tools_concurrent
from sentinel.core.profiles import (
    PROFILES,
    get_profile,
    load_profile,
    load_profiles,
    load_profiles_from_json,
)
from sentinel.core.ratelimit import RateLimiter
from sentinel.core.registry import Registry, default_registry
from sentinel.core.scope import Scope
from sentinel.plugins import load_plugins

EXAMPLE_PLUGINS = Path(__file__).resolve().parents[2] / "examples" / "plugins"


def make_adapter(name, findings=None, network=True, required=()):
    findings = findings or []
    executed = []

    class Fake(BuiltinAdapter):
        spec = ToolSpec(
            name=name, category="test", description=name, kind="builtin",
            network=network, target_param="target" if network else None,
            params=[ParamSpec("target", required=True)] if network else
                   [ParamSpec(p, required=True) for p in required])

        def run_local(self, ctx, params):
            executed.append(dict(params))
            return [Finding(tool=name, target=params.get("target", "t"),
                            title=title, severity=Severity.INFO,
                            description=desc)
                    for title, desc in findings]

    fake = Fake()
    fake.executed = executed
    return fake


def ctx_for(*domains):
    return ExecutionContext(scope=Scope(domains=list(domains)), dns_resolver=lambda host: ["93.184.216.34"])


# ---------------------------------------------------------------- agents

def test_specialist_profiles_exist():
    assert set(SPECIALIST_PROFILES) == {
        "recon", "web", "cloud", "active-directory", "forensics"}
    for profile in SPECIALIST_PROFILES.values():
        assert profile["tools"]


def test_plan_is_deterministic_and_marks_unavailable():
    registry = Registry()
    registry.register(make_adapter("dns_records"))
    agent = AssessmentAgent(registry, ctx_for("example.com"), "recon")
    plan1, plan2 = agent.plan("example.com"), agent.plan("example.com")
    assert plan1 == plan2
    by_tool = {s["tool"]: s for s in plan1}
    assert by_tool["dns_records"]["available"] is True
    assert by_tool["dns_records"]["params"] == {"target": "example.com"}
    # Unknown future tools are in the plan but marked unavailable.
    assert by_tool["subfinder"]["available"] is False
    assert "unknown tool" in by_tool["subfinder"]["reason"]


def test_plan_with_real_registry_skips_missing_binaries():
    agent = AssessmentAgent(default_registry(), ctx_for("example.com"), "web")
    plan = {s["tool"]: s for s in agent.plan("https://example.com")}
    assert plan["http_probe"]["available"] is True
    assert plan["http_probe"]["params"]["target"] == "https://example.com"
    if not plan["sqlmap"]["available"]:
        assert "not installed" in plan["sqlmap"]["reason"] \
            or "unknown" in plan["sqlmap"]["reason"]
    assert plan["sqlmap"]["intrusive"] is True


def test_plan_email_and_hash_targets():
    registry = Registry()
    registry.register(make_adapter("email_auth_check"))
    registry.register(make_adapter("dns_records"))
    agent = AssessmentAgent(registry, ctx_for("example.com"), "recon")
    plan = {s["tool"]: s for s in agent.plan("user@example.com")}
    assert plan["email_auth_check"]["params"] == {"target": "example.com"}

    registry2 = Registry()
    hash_tool = make_adapter("hash_identifier", network=False,
                             required=("hash",))
    # hash_identifier declares target_param=hash in the real registry;
    # here the required-param fill is what matters.
    hash_tool.spec.target_param = "hash"
    registry2.register(hash_tool)
    agent2 = AssessmentAgent(registry2, ctx_for(), "forensics")
    plan2 = {s["tool"]: s for s in agent2.plan("d41d8cd98f00b204e9800998ecf8427e")}
    assert plan2["hash_identifier"]["available"] is True
    assert plan2["hash_identifier"]["params"]["hash"].startswith("d41d")


def test_unknown_profile_and_bad_budget_rejected():
    registry = Registry()
    with pytest.raises(ValueError):
        AssessmentAgent(registry, ctx_for(), "nope")
    with pytest.raises(ValueError):
        AssessmentAgent(registry, ctx_for(), "recon", step_budget=-1)
    with pytest.raises(ValueError):
        AssessmentAgent(registry, ctx_for(), "recon", step_budget=True)


def test_run_executes_observes_and_chains():
    registry = Registry()
    registry.register(make_adapter(
        "tcp_port_scan", findings=[("SMB open", "445/tcp microsoft-ds")]))
    enum = make_adapter("enum4linux-ng",
                        findings=[("Shares enumerated", "IPC$")])
    registry.register(enum)
    registry.register(make_adapter("smbmap"))
    agent = AssessmentAgent(registry, ctx_for("example.com"),
                            ["tcp_port_scan"])
    out = agent.run("example.com")
    assert out["summary"]["steps_executed"] == 3  # scan + 2 chained
    assert [r["tool"] for r in out["results"]] == [
        "tcp_port_scan", "enum4linux-ng", "smbmap"]
    # netexec is intrusive + unknown here: skipped, never executed.
    assert any(s["tool"] == "netexec" for s in out["skipped"])
    assert out["graph"]["nodes"] and out["graph"]["edges"]
    assert out["summary"]["findings"] == 2


def test_recommend_next_rules():
    smb = recommend_next([{"tool": "t", "title": "SMB open",
                           "description": "445/tcp", "evidence": ""}])
    assert [r["tool"] for r in smb] == ["enum4linux-ng", "smbmap", "netexec"]
    assert smb[-1]["intrusive"] is True

    wp_jwt = recommend_next([Finding(
        tool="http_probe", target="x", title="WordPress site sets JWT cookie")])
    tools = [r["tool"] for r in wp_jwt]
    assert "wpscan" in tools and "jwt_weakness_check" in tools

    assert recommend_next([], exclude=["wpscan"]) == []
    excluded = recommend_next(
        [{"tool": "t", "title": "WordPress", "description": "",
          "evidence": ""}], exclude=["wpscan"])
    assert excluded == []


def test_is_intrusive():
    assert is_intrusive("sqlmap") and is_intrusive("hydra")
    assert is_intrusive("impacket-secretsdump")
    assert is_intrusive("responder-detect") and is_intrusive("aireplay-ng")
    assert not is_intrusive("dns_records") and not is_intrusive("wpscan")


def test_findings_graph_dedupes():
    f = Finding(tool="a", target="example.com", title="T")
    graph = build_findings_graph([f, f], target="example.com")
    types = [n["type"] for n in graph["nodes"]]
    assert types.count("finding") == 1
    assert len(graph["edges"]) == 2


def test_llm_only_reorders_recommendations():
    registry = Registry()
    agent = AssessmentAgent(
        registry, ctx_for(), "recon",
        llm_client=lambda prompt: "smbmap\nenum4linux-ng\nsqlmap\n")
    recs = agent.recommend_next([{"tool": "t", "title": "SMB 445/tcp",
                                  "description": "", "evidence": ""}])
    # Reordered; invented sqlmap dropped; omitted netexec kept last.
    assert [r["tool"] for r in recs] == ["smbmap", "enum4linux-ng", "netexec"]


def test_llm_failure_falls_back_to_rule_order():
    def boom(prompt):
        raise RuntimeError("llm down")
    agent = AssessmentAgent(Registry(), ctx_for(), "recon", llm_client=boom)
    recs = agent.recommend_next([{"tool": "t", "title": "SMB 445/tcp",
                                  "description": "", "evidence": ""}])
    assert [r["tool"] for r in recs] == ["enum4linux-ng", "smbmap", "netexec"]


# ---------------------------------------------------------------- plugins

def test_example_plugin_loads_and_runs():
    registry = Registry()
    loaded = load_plugins(EXAMPLE_PLUGINS, registry)
    assert loaded == ["example_plugin"]
    assert registry.names() == ["example_echo_check"]
    result = registry.run_tool("example_echo_check", ctx_for(),
                               {"message": "hello"})
    assert result.ok and result.findings[0].evidence == "hello"


def test_load_single_plugin_directory():
    registry = Registry()
    assert load_plugins(EXAMPLE_PLUGINS / "example_plugin",
                        registry) == ["example_plugin"]


def test_load_plugins_empty_directory(tmp_path):
    assert load_plugins(tmp_path, Registry()) == []


# ------------------------------------------------------- ratelimit / cache

def test_rate_limiter_burst_then_refill():
    now = [1000.0]
    limiter = RateLimiter(60, clock=lambda: now[0])  # 1 token/sec
    assert all(limiter.try_acquire("example.com") for _ in range(60))
    assert not limiter.try_acquire("example.com")
    assert limiter.wait_time("example.com") == pytest.approx(1.0)
    now[0] += 2.0
    assert limiter.try_acquire("example.com")
    assert limiter.try_acquire("example.com")
    assert not limiter.try_acquire("example.com")
    # Different target has its own bucket.
    assert limiter.try_acquire("other.example.com")


def test_rate_limiter_validation():
    with pytest.raises(ValueError):
        RateLimiter(0)
    with pytest.raises(ValueError):
        RateLimiter(-5)
    with pytest.raises(ValueError):
        RateLimiter(True)


def test_cache_ttl_and_copy_isolation():
    now = [0.0]
    cache = ResultCache(ttl_seconds=10, clock=lambda: now[0])
    cache.put("k", {"findings": [1]})
    got = cache.get("k")
    got["findings"].append(2)
    assert cache.get("k") == {"findings": [1]}  # stored copy unpoisoned
    now[0] = 9.9
    assert cache.get("k") is not None
    now[0] = 10.0
    assert cache.get("k") is None  # expired exactly at TTL
    assert cache.stats()["misses"] >= 1
    assert len(cache) == 0


def test_cache_key_stable_and_max_entries():
    assert make_cache_key("t", {"a": 1, "b": 2}) == \
        make_cache_key("t", {"b": 2, "a": 1})
    cache = ResultCache(ttl_seconds=60, max_entries=2)
    cache.put("a", 1)
    cache.put("b", 2)
    cache.put("c", 3)
    assert cache.get("a") is None and cache.get("c") == 3


# ------------------------------------------------------------------- pool

def test_pool_runs_concurrently_in_order():
    registry = Registry()
    registry.register(make_adapter("dns_records"))
    jobs = [{"tool": "dns_records", "params": {"target": "example.com"}}
            for _ in range(6)]
    results = run_tools_concurrent(
        registry, lambda: ctx_for("example.com"), jobs, max_workers=3)
    assert len(results) == 6 and all(r.ok for r in results)


def test_pool_malformed_jobs_do_not_abort_batch():
    registry = Registry()
    registry.register(make_adapter("dns_records"))
    jobs = [{"tool": "dns_records", "params": {"target": "example.com"}},
            {"nope": True},
            ("dns_records", {"target": "example.com"})]
    results = run_tools_concurrent(
        registry, lambda: ctx_for("example.com"), jobs, max_workers=2)
    assert [r.ok for r in results] == [True, False, True]
    assert run_tools_concurrent(registry, lambda: ctx_for(), []) == []
    with pytest.raises(ValueError):
        run_tools_concurrent(registry, lambda: ctx_for(), jobs, max_workers=0)


# --------------------------------------------------------------- profiles

def test_builtin_profiles_ordering():
    assert set(PROFILES) == {"stealth", "standard", "aggressive"}
    assert get_profile("STEALTH").rate_per_minute < \
        get_profile("standard").rate_per_minute < \
        get_profile("aggressive").rate_per_minute
    assert get_profile("stealth").concurrency == 1
    with pytest.raises(ValueError):
        get_profile("ludicrous")


def test_profiles_from_json(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text(json.dumps({
        "gentle": {"timeout": 60, "rate_per_minute": 10, "concurrency": 2},
        "lab": {"timeout": 30, "rate_per_minute": 300, "concurrency": 8,
                "description": "lab only"},
    }))
    profiles = load_profiles_from_json(path)
    assert profiles["gentle"].max_workers == 2
    assert profiles["gentle"].per_target_per_minute == 10
    assert load_profile("lab", path=path).concurrency == 8
    single = load_profiles({"name": "solo", "timeout": 5,
                            "rate_per_minute": 5, "concurrency": 1})
    assert single["solo"].timeout == 5


@pytest.mark.parametrize("bad", [
    {"x": {"timeout": 60, "rate_per_minute": 10}},                      # missing
    {"x": {"timeout": 60, "rate_per_minute": 10, "concurrency": 2,
           "shell": True}},                                             # unknown key
    {"x": {"timeout": 0, "rate_per_minute": 10, "concurrency": 2}},
    {"x": {"timeout": 60, "rate_per_minute": 999999, "concurrency": 2}},
    {"x": {"timeout": 60, "rate_per_minute": 10, "concurrency": True}},
    {"x": {"timeout": "60", "rate_per_minute": 10, "concurrency": 2}},
    {"x": {"name": "y", "timeout": 60, "rate_per_minute": 10,
           "concurrency": 2}},                                          # name mismatch
    {},
    [],
])
def test_profile_validation_rejects_bad_json(bad):
    with pytest.raises(ValueError):
        load_profiles(bad)


def test_rate_limiter_thread_safety():
    limiter = RateLimiter(50)
    successes = []
    lock = threading.Lock()

    def worker():
        for _ in range(20):
            if limiter.try_acquire("example.com"):
                with lock:
                    successes.append(1)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(successes) == 50  # exactly the bucket capacity, no races
