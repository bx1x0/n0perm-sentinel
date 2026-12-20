"""centralized persistent rate limiting + authorization subjects."""
import json

import pytest

from sentinel.core.context import ExecutionContext
from sentinel.core.models import ParamSpec, ToolResult, ToolSpec
from sentinel.core.policy import PolicyEngine
from sentinel.core.ratelimit import (
    RateLimiter, RateLimitConfig, RateLimitService, config_from_dict,
    config_from_env, default_service)
from sentinel.core.registry import Registry, default_registry
from sentinel.core.scope import Scope
from sentinel.core.subjects import (
    SUBJECT_ASSIGNMENTS, check_subjects, render_subject_report,
    subject_report, tools_missing_subjects)

REGISTRY = default_registry()
SCOPE = Scope(
    domains=["example.com", "*.example.com"], cidrs=["10.0.0.0/24"],
    cloud_accounts=["123456789012"], cloud_projects=["acme-prod"],
    organizations=["Acme Inc"], usernames=["alice"],
    emails=["security@other.org"], repositories=["ghcr.io/acme/"],
    interfaces=["wlan0mon"], local_artifacts=["/srv/evidence"],
    engagement="acme-q3")


def spec(name):
    return REGISTRY.get(name).spec


def decision(name, params, scope=SCOPE, **kwargs):
    return PolicyEngine(scope=scope, **kwargs).decision(spec(name), params)


def service(clock=None, **config):
    base = {"cooldown_seconds": 0}
    base.update(config)
    return RateLimitService(config=RateLimitConfig(**base), clock=clock)


# ---------------------------------------------------------------------------
# Rate limiting: dimensions, structured errors
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("config,kwargs,dimension", [
    ({"per_target_per_minute": 1},
     {"tool": "nmap", "target": "example.com", "assessment": "a"},
     "target"),
    ({"per_tool_per_minute": 1},
     {"tool": "nmap", "target": "other.com", "assessment": "a"},
     "tool"),
    ({"per_assessment_per_minute": 1},
     {"tool": "nuclei", "target": "other.com", "assessment": "a"},
     "assessment"),
    ({"global_per_minute": 1},
     {"tool": "nuclei", "target": "other.com", "assessment": "b"},
     "global"),
])
def test_each_dimension_limits(config, kwargs, dimension):
    svc = service(**config)
    first = svc.acquire_execution(
        tool="nmap", target="example.com", assessment="a")
    assert first.allowed
    first.lease.release()
    denied = svc.acquire_execution(**kwargs)
    assert not denied.allowed
    error = denied.error
    assert error.dimension == dimension
    assert error.code == "rate_limited"
    assert error.retry_after_seconds > 0
    assert "rate limited" in error.message
    assert error.to_dict()["dimension"] == dimension
    # Audit table records both outcomes.
    events = svc.audit_log()
    assert [e["allowed"] for e in events] == [True, False]
    assert events[-1]["dimension"] == dimension


def test_total_budget_never_refills():
    now = [1000.0]
    svc = service(clock=lambda: now[0], per_assessment_total_budget=2)
    for _ in range(2):
        d = svc.acquire_execution(tool="nmap", target="example.com",
                                  assessment="a")
        assert d.allowed
        d.lease.release()
    now[0] += 3600  # buckets refill; total budget does not
    denied = svc.acquire_execution(tool="nmap", target="example.com",
                                   assessment="a")
    assert not denied.allowed
    assert denied.error.code == "budget_exhausted"
    assert denied.error.dimension == "assessment"
    # A different assessment still has budget.
    assert svc.acquire_execution(tool="nmap", target="example.com",
                                 assessment="b").allowed


def test_concurrency_lease_blocks_and_releases():
    svc = service(per_tool_concurrency=1)
    first = svc.acquire_execution(tool="nmap", target="example.com",
                                  assessment="a")
    assert first.allowed
    denied = svc.acquire_execution(tool="nmap", target="other.com",
                                   assessment="a")
    assert not denied.allowed
    assert denied.error.code == "concurrency"
    assert denied.error.dimension == "tool"
    first.lease.release()
    second = svc.acquire_execution(tool="nmap", target="other.com",
                                   assessment="a")
    assert second.allowed
    second.lease.release()
    assert svc.active_leases() == []


def test_lease_expires_by_ttl():
    now = [1000.0]
    svc = service(clock=lambda: now[0], per_tool_concurrency=1,
                  lease_ttl_seconds=10)
    held = svc.acquire_execution(tool="nmap", target="example.com",
                                 assessment="a")
    assert held.allowed  # lease retained, never released
    assert not svc.acquire_execution(tool="nmap", target="example.com",
                                     assessment="a").allowed
    now[0] += 11
    assert svc.acquire_execution(tool="nmap", target="example.com",
                                 assessment="a").allowed


def test_cooldown_outlasts_token_refill():
    now = [1000.0]
    svc = service(clock=lambda: now[0], per_target_per_minute=60,
                  cooldown_seconds=30)
    for _ in range(60):
        d = svc.acquire_execution(tool="nmap", target="example.com",
                                  assessment="a")
        assert d.allowed
        d.lease.release()
    denied = svc.acquire_execution(tool="nmap", target="example.com",
                                   assessment="a")
    assert not denied.allowed and denied.error.code == "rate_limited"
    assert denied.error.cooldown_until == 1030.0
    now[0] += 5  # 5 tokens refilled, still cooling down
    cooled = svc.acquire_execution(tool="nmap", target="example.com",
                                   assessment="a")
    assert not cooled.allowed and cooled.error.code == "cooldown"
    assert cooled.error.retry_after_seconds == pytest.approx(25.0)
    now[0] += 26
    assert svc.acquire_execution(tool="nmap", target="example.com",
                                 assessment="a").allowed


def test_persistence_across_service_instances(tmp_path):
    db = str(tmp_path / "rate.db")
    config = RateLimitConfig(per_target_per_minute=1, cooldown_seconds=0,
                             per_tool_concurrency=1)
    first = RateLimitService(config=config, db_path=db)
    held = first.acquire_execution(tool="nmap", target="example.com",
                                   assessment="a")
    assert held.allowed
    # A second process/instance sharing the file sees bucket + lease.
    second = RateLimitService(config=config, db_path=db)
    denied = second.acquire_execution(tool="nmap", target="example.com",
                                      assessment="a")
    assert not denied.allowed
    held.lease.release()
    denied = second.acquire_execution(tool="nmap", target="example.com",
                                      assessment="a")
    assert not denied.allowed  # per-target bucket still empty
    assert denied.error.dimension == "target"
    assert len(second.audit_log()) >= 3
    first.close()
    second.close()


def test_config_from_dict_and_env_validation():
    config = config_from_dict({"per_target_per_minute": 10})
    assert config.per_target_per_minute == 10
    with pytest.raises(ValueError):
        config_from_dict({"per_target_per_minute": 0})
    with pytest.raises(ValueError):
        config_from_dict({"unknown_field": 1})
    with pytest.raises(ValueError):
        config_from_dict({"global_concurrency": True})
    env_config = config_from_env(
        {"SENTINEL_RATE_LIMIT_PER_TOOL_PER_MINUTE": "7",
         "SENTINEL_RATE_LIMIT_COOLDOWN_SECONDS": "2.5"})
    assert env_config.per_tool_per_minute == 7
    assert env_config.cooldown_seconds == 2.5
    with pytest.raises(ValueError):
        config_from_env({"SENTINEL_RATE_LIMIT_GLOBAL_PER_MINUTE": "fast"})


def test_legacy_limiter_still_per_target_only():
    limiter = RateLimiter(2)
    assert limiter.try_acquire("https://EXAMPLE.com:443/x")
    assert limiter.try_acquire("example.com")
    assert not limiter.try_acquire("example.com:8443")
    assert limiter.try_acquire("other.com")
    assert limiter.remaining("example.com") == pytest.approx(0.0, abs=0.01)


def test_context_installs_limiter_by_default(monkeypatch, tmp_path):
    monkeypatch.delenv("SENTINEL_RATE_LIMIT_DB", raising=False)
    ctx = ExecutionContext(scope=Scope(domains=["example.com"]))
    assert ctx.rate_limiter is not None
    assert hasattr(ctx.rate_limiter, "acquire_execution")
    # Env DB makes the default context limiter persistent/shared.
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_DB", str(tmp_path / "r.db"))
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_PER_TARGET_PER_MINUTE", "1")
    ctx1 = ExecutionContext(scope=Scope(domains=["example.com"]))
    result = REGISTRY.run_tool("hash_identifier", ctx1, {"hash": "a" * 32})
    assert result.ok, result.error
    ctx2 = ExecutionContext(scope=Scope(domains=["example.com"]))
    result = REGISTRY.run_tool("hash_identifier", ctx2, {"hash": "b" * 32})
    assert not result.ok
    assert "rate limited" in result.error
    assert result.metadata["rate_limit"]["dimension"] == "target"


def test_policy_structured_rate_limit_and_lease_release_on_deny():
    svc = service(per_tool_concurrency=1)
    scope = Scope(usernames=["alice;id", "alice"])
    denied = decision("sherlock", {"username": "alice;id"}, scope=scope,
                      rate_limiter=svc)
    assert not denied.allowed
    assert "unsafe parameter" in denied.reason
    # Lease was released despite the post-rate-limit denial.
    assert svc.active_leases() == []
    allowed = decision("sherlock", {"username": "alice"}, scope=scope,
                       rate_limiter=svc)
    assert allowed.allowed
    assert allowed.subjects[0].type == "username"
    if allowed.lease:
        allowed.lease.release()


def test_registry_releases_lease_after_execution():
    svc = service(per_tool_concurrency=1)
    ctx = ExecutionContext(scope=SCOPE, rate_limiter=svc)
    for _ in range(2):
        result = REGISTRY.run_tool("hash_identifier", ctx,
                                   {"hash": "a" * 32})
        assert result.ok, result.error
    assert svc.active_leases() == []


# ---------------------------------------------------------------------------
# Rate limiting: CLI / MCP / dashboard pathways
# ---------------------------------------------------------------------------

def _rate_env(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_DB", str(tmp_path / "rate.db"))
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_PER_TARGET_PER_MINUTE", "1")
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_COOLDOWN_SECONDS", "0")
    monkeypatch.delenv("SENTINEL_SCOPE_FILE", raising=False)


def test_cli_enforces_rate_limit(tmp_path, monkeypatch, capsys):
    from sentinel import cli
    _rate_env(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scope", "init", "example.com"]) == 0
    capsys.readouterr()
    args = ["run", "hash_identifier", "--param", "hash=" + "a" * 32,
            "--json"]
    assert cli.main(args) == 0
    capsys.readouterr()
    assert cli.main(args) == 1
    out = capsys.readouterr().out
    assert "rate limited" in out


def test_mcp_enforces_rate_limit(tmp_path, monkeypatch):
    from sentinel.mcp.server import _make_context, handle_message
    _rate_env(monkeypatch, tmp_path)
    ctx = _make_context(Scope(domains=["example.com"]))
    assert ctx.rate_limiter is not None
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "hash_identifier",
                          "arguments": {"hash": "a" * 32}}}
    first = handle_message(message, REGISTRY, ctx)
    assert first["result"]["isError"] is False
    second = handle_message(message, REGISTRY, ctx)
    assert second["result"]["isError"] is True
    assert "rate limited" in second["result"]["content"][0]["text"]


def test_dashboard_enforces_rate_limit(tmp_path, monkeypatch):
    from sentinel.dashboard import make_server
    _rate_env(monkeypatch, tmp_path)
    server = make_server(REGISTRY, Scope(domains=["example.com"]), port=0)
    try:
        assert server.rate_limiter is not None
        ctx = server.context()
        assert ctx.rate_limiter is server.rate_limiter
        first = REGISTRY.run_tool("hash_identifier", ctx,
                                  {"hash": "a" * 32})
        assert first.ok, first.error
        # Fresh dashboard context shares the same service.
        second = REGISTRY.run_tool("hash_identifier", server.context(),
                                   {"hash": "b" * 32})
        assert not second.ok
        assert "rate limited" in second.error
    finally:
        server.server_close()


def test_default_service_is_shared_and_persistent(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_DB", str(tmp_path / "r.db"))
    one = default_service(persistent=True)
    two = default_service(persistent=True)
    assert one is two
    assert one.db_path == str(tmp_path / "r.db")


# ---------------------------------------------------------------------------
# Authorization subjects: coverage
# ---------------------------------------------------------------------------

def test_all_tools_have_subject_definition():
    assert len(REGISTRY.all()) == 222
    assert tools_missing_subjects(REGISTRY) == []
    report = subject_report(REGISTRY)
    assert report["total_tools"] == 222
    assert report["missing_subjects"] == []
    assert set(SUBJECT_ASSIGNMENTS) == set(REGISTRY.names())
    for adapter in REGISTRY.all():
        assert adapter.spec.subjects, adapter.spec.name
        assert adapter.spec.subject_types, adapter.spec.name
    markdown = render_subject_report(REGISTRY)
    assert "Tools without a subject definition: 0" in markdown
    for name in REGISTRY.names():
        assert f"| {name} |" in markdown


@pytest.mark.parametrize("name,types", [
    ("prowler", {"cloud_account"}), ("scoutsuite", {"cloud_account"}),
    ("cloudsploit", {"cloud_account"}), ("pacu", {"cloud_account"}),
    ("aws", {"cloud_account"}), ("gcloud", {"cloud_project"}),
    ("az", {"cloud_account"}), ("kubectl", {"cloud_project"}),
    ("sherlock", {"username"}), ("maigret", {"username"}),
    ("holehe", {"email"}), ("h8mail", {"email"}),
    ("socialscan", {"username", "email"}),
])
def test_named_gap_tools_declare_subjects(name, types):
    assert types <= set(spec(name).subject_types)
    assert spec(name).target_param is None  # the original gap


def test_subject_only_params_in_input_schema():
    schema = spec("prowler").input_schema()
    assert "cloud_account" in schema["properties"]
    assert "cloud_account" in spec("aws").input_schema()["properties"]
    assert "local_artifact" in spec("kube-bench").input_schema()["properties"]


# ---------------------------------------------------------------------------
# Authorization subjects: cloud / OSINT acceptance + rejection
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,params", [
    ("prowler", {"cloud_account": "123456789012"}),
    ("scoutsuite", {"profile": "123456789012"}),
    ("cloudsploit", {"cloud_account": "123456789012"}),
    ("pacu", {"cloud_account": "123456789012"}),
    ("aws", {"cloud_account": "123456789012"}),
    ("az", {"subscription": "123456789012"}),
    ("gcloud", {"project": "acme-prod"}),
    ("kubectl", {"context": "acme-prod"}),
    ("sherlock", {"username": "alice"}),
    ("maigret", {"username": "alice"}),
    ("holehe", {"email": "security@other.org"}),
    ("h8mail", {"email": "bob@example.com"}),  # domain in scope
    ("socialscan", {"target": "alice"}),
    ("socialscan", {"target": "bob@example.com"}),
])
def test_cloud_osint_subjects_accepted_when_declared(name, params):
    d = decision(name, params)
    assert d.allowed, d.reason
    assert "scope" in d.checks
    if d.lease:
        d.lease.release()


@pytest.mark.parametrize("name,params", [
    ("prowler", {"cloud_account": "999999999999"}),
    ("prowler", {}),  # missing subject: no silent fallback
    ("scoutsuite", {"profile": "someone-else"}),
    ("cloudsploit", {}),
    ("pacu", {"session": "sentinel"}),
    ("aws", {"service": "sts", "operation": "get-caller-identity"}),
    ("az", {"subscription": "other-sub"}),
    ("gcloud", {"project": "other-proj"}),
    ("gcloud", {}),
    ("kubectl", {"context": "other-cluster"}),
    ("kubectl", {}),
    ("sherlock", {"username": "mallory"}),
    ("maigret", {"username": "mallory"}),
    ("holehe", {"email": "victim@elsewhere.net"}),
    ("h8mail", {"email": "victim@elsewhere.net"}),
    ("socialscan", {"target": "mallory"}),
])
def test_cloud_osint_subjects_rejected_when_undeclared(name, params):
    d = decision(name, params)
    assert not d.allowed
    assert "out of scope" in d.reason or "missing authorization subject" \
        in d.reason


def test_registry_refuses_unscoped_cloud_execution():
    ctx = ExecutionContext(scope=SCOPE)
    result = REGISTRY.run_tool("prowler", ctx, {})
    assert not result.ok
    assert "missing authorization subject" in result.error
    result = REGISTRY.run_tool(
        "prowler", ctx, {"cloud_account": "999999999999"})
    assert not result.ok
    assert "cloud_account subject" in result.error
    assert result.metadata["subjects"][0]["type"] == "cloud_account"


# ---------------------------------------------------------------------------
# Authorization subjects: local / interface / repository / organization
# ---------------------------------------------------------------------------

def test_local_artifact_subject():
    assert decision("trivy", {"path": "/srv/evidence/app"}).allowed
    denied = decision("trivy", {"path": "/etc"})
    assert not denied.allowed and "local_artifact" in denied.reason
    # .. cannot escape the declared directory.
    denied = decision("trivy", {"path": "/srv/evidence/../secrets"})
    assert not denied.allowed
    # Tools with no artifact param take a subject-only parameter.
    scope = Scope(local_artifacts=["local-node"])
    assert decision("kube-bench", {"local_artifact": "local-node"},
                    scope=scope).allowed
    assert not decision("kube-bench", {}, scope=scope).allowed
    assert not decision("docker-bench-security", {},
                        scope=scope).allowed


def test_interface_repository_organization_subjects():
    assert decision("airodump-ng", {"interface": "wlan0mon"}).allowed
    assert not decision("airodump-ng", {"interface": "wlan1"}).allowed
    assert decision("cosign", {"image": "ghcr.io/acme/app:v1"}).allowed
    assert not decision("cosign",
                        {"image": "ghcr.io/other/app:v1"}).allowed
    assert decision("theharvester", {"domain": "Acme Inc"}).allowed
    assert decision("theharvester", {"domain": "example.com"}).allowed
    assert not decision("theharvester", {"domain": "evil.com"}).allowed


def test_cidr_subject_must_fit_declared_range():
    assert decision("nmap", {"target": "10.0.0.0/25"}).allowed
    assert not decision("nmap", {"target": "10.0.0.0/23"}).allowed
    assert decision("nmap", {"target": "10.0.0.9"}).allowed
    assert not decision("nmap", {"target": "10.0.1.9"}).allowed


def test_inline_artifact_builtins_need_no_declaration():
    empty = Scope()
    d = decision("hash_identifier", {"hash": "a" * 32}, scope=empty)
    assert d.allowed and "scope" not in d.checks
    assert d.subjects[0].to_dict()["value"] == "***"  # redacted
    # External inline tools still require the artifact value.
    assert not decision("jwt_tool", {}, scope=empty).allowed
    assert decision("jwt_tool", {"token": "a.b.c"}, scope=empty).allowed


def test_unknown_external_tool_without_subject_denied():
    mystery = ToolSpec(name="mystery_cloud", category="cloud",
                       description="?", kind="external", binary="mystery",
                       network=True, target_param=None, params=[])
    d = PolicyEngine(scope=SCOPE).decision(mystery, {})
    assert not d.allowed
    assert "no authorization subject defined" in d.reason
    # A custom network tool declaring target_param gets a host subject.
    custom = ToolSpec(name="custom_scan", category="web", description="?",
                      kind="builtin", network=True, target_param="target",
                      params=[ParamSpec("target", required=True)])
    assert PolicyEngine(scope=SCOPE).decision(
        custom, {"target": "example.com"}).allowed
    assert not PolicyEngine(scope=SCOPE).decision(
        custom, {"target": "evil.com"}).allowed


# ---------------------------------------------------------------------------
# Engagement scope file: back-compat, round-trip, assess auto-add
# ---------------------------------------------------------------------------

def test_legacy_scope_file_still_works(tmp_path):
    from sentinel.core.config import load_scope_file
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(
        {"engagement": "legacy", "domains": ["example.com"],
         "ips": [], "cidrs": [], "allow_localhost": False}))
    scope = load_scope_file(str(path))
    assert decision("nmap", {"target": "example.com"},
                    scope=scope).allowed
    assert not decision("prowler", {"cloud_account": "123456789012"},
                        scope=scope).allowed


def test_scope_file_subjects_and_rate_limits_round_trip(tmp_path):
    from sentinel.core.config import load_scope_file
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({
        "engagement": "acme", "domains": ["example.com"],
        "cloud_accounts": ["123456789012"], "usernames": ["alice"],
        "local_artifacts": ["/srv/evidence"],
        "rate_limits": {"per_target_per_minute": 42}}))
    scope = load_scope_file(str(path))
    assert scope.allows_subject("cloud_account", "123456789012")
    assert scope.rate_limits == {"per_target_per_minute": 42}
    ctx = ExecutionContext(scope=scope)
    assert ctx.rate_limiter.config.per_target_per_minute == 42
    # Invalid rate config / subject entries fail at load.
    path.write_text(json.dumps({"rate_limits": {"bogus": 1}}))
    with pytest.raises(ValueError):
        load_scope_file(str(path))
    path.write_text(json.dumps({"emails": ["not-an-email"]}))
    with pytest.raises(ValueError):
        load_scope_file(str(path))
    path.write_text(json.dumps({"local_artifacts": ["*"]}))
    with pytest.raises(ValueError):
        load_scope_file(str(path))


def test_assess_scope_auto_adds_target_subjects(tmp_path):
    from sentinel.core.scopefile import (ensure_target_subjects,
                                         init_scope, scope_summary)
    path, created = init_scope("example.com",
                               path=tmp_path / "scope.json")
    assert created
    data = json.loads(path.read_text())
    assert data["domains"] == ["example.com", "*.example.com",
                               "www.example.com"]
    assert data["urls"] == ["https://example.com", "http://example.com"]
    assert data["api_endpoints"] == data["urls"]
    # Legacy file: ensure_target_subjects adds only what's missing.
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps(
        {"engagement": "x", "domains": ["example.com"], "ips": [],
         "cidrs": [], "allow_localhost": False}))
    added = ensure_target_subjects(legacy, "example.com")
    assert "urls" in added and "api_endpoints" in added
    assert ensure_target_subjects(legacy, "example.com") == {}
    summary = scope_summary(legacy)
    assert summary["subjects"]["urls"]


def test_cli_scope_subject_commands_and_report(tmp_path, monkeypatch,
                                               capsys):
    from sentinel import cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SENTINEL_SCOPE_FILE", raising=False)
    assert cli.main(["scope", "init", "example.com"]) == 0
    assert cli.main(["scope", "add-subject", "cloud_accounts",
                     "123456789012"]) == 0
    assert cli.main(["scope", "add-subject", "username", "alice"]) == 0
    capsys.readouterr()
    assert cli.main(["scope", "list"]) == 0
    out = capsys.readouterr().out
    assert "cloud_accounts: 123456789012" in out
    assert "usernames: alice" in out
    assert cli.main(["scope", "remove-subject", "usernames",
                     "alice"]) == 0
    capsys.readouterr()
    assert cli.main(["authorization-subjects"]) == 0
    out = capsys.readouterr().out
    assert "tools without a subject definition: 0" in out
    assert cli.main(["authorization-subjects", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["missing_subjects"] == []


def test_check_subjects_direct():
    check = check_subjects(SCOPE, spec("aws"),
                           {"cloud_account": "123456789012"})
    assert check.allowed
    assert check.subjects[0].type == "cloud_account"
    check = check_subjects(None, spec("aws"),
                           {"cloud_account": "123456789012"})
    assert not check.allowed
