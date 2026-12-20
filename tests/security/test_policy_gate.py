"""PolicyEngine gate tests: order, approval exactness, fail-closed."""
import pytest

from sentinel.core.models import ParamSpec, ToolSpec
from sentinel.core.policy import (
    INTRUSIVE_TOOLS, PolicyEngine, RiskClass, check_param_safety,
    classify_risk, is_intrusive,
)
from sentinel.core.ratelimit import RateLimiter
from sentinel.core.scope import Scope


def spec(name, network=True, target_param="target", kind="external"):
    return ToolSpec(name=name, category="test", description="t", kind=kind,
                    binary=name if kind == "external" else None,
                    network=network, target_param=target_param,
                    params=[ParamSpec("target", required=True)])


SCOPE = Scope(domains=["example.com", "*.example.com"],
              ips=["93.184.216.34"], allow_localhost=True)
PARAMS = {"target": "example.com"}


# -- risk classification ------------------------------------------------------

def test_intrusive_set_is_superset_of_agent_set():
    from sentinel.agents.agent import INTRUSIVE_TOOLS as AGENT_SET
    assert AGENT_SET <= INTRUSIVE_TOOLS


@pytest.mark.parametrize("name", ["sqlmap", "hydra", "impacket-secretsdump",
                                  "responder", "responder-detect", "ncrack",
                                  "SQLMAP", " hashcat "])
def test_is_intrusive(name):
    assert is_intrusive(name)


@pytest.mark.parametrize("name", ["nmap", "dns_records", "", None, 42])
def test_not_intrusive(name):
    assert not is_intrusive(name)


def test_classify_risk():
    assert classify_risk("sqlmap") is RiskClass.INTRUSIVE
    assert classify_risk("dns_records") is RiskClass.PASSIVE
    assert classify_risk(spec("nmap")) is RiskClass.ACTIVE
    assert classify_risk(spec("custom_offline", network=False)) \
        is RiskClass.PASSIVE
    # Unknown bare name: never passive.
    assert classify_risk("totally-unknown") is RiskClass.ACTIVE
    assert classify_risk(None) is RiskClass.ACTIVE


# -- happy paths ---------------------------------------------------------------

def test_passive_network_tool_allowed_in_scope():
    d = PolicyEngine(scope=SCOPE).decision(spec("dns_records"), PARAMS)
    assert d.allowed and d.risk_class is RiskClass.PASSIVE
    assert not d.requires_approval
    # rate limiting is always installed, so it is always checked.
    assert d.checks == ("known_tool", "scope", "rate_limit",
                        "param_safety")


def test_active_tool_allowed_in_scope_subdomain_and_ip():
    engine = PolicyEngine(scope=SCOPE)
    assert engine.decision(spec("nmap"), {"target": "api.example.com"}).allowed
    assert engine.decision(spec("nmap"),
                           {"target": "https://example.com:8443/x"}).allowed
    assert engine.decision(spec("nmap"),
                           {"target": "93.184.216.34"}).allowed


def test_offline_tool_needs_no_scope():
    d = PolicyEngine().decision(
        spec("hash_identifier", network=False, target_param="hash",
             kind="builtin"), {"hash": "abc123"})
    assert d.allowed and "scope" not in d.checks


def test_intrusive_allowed_with_exact_true_approval():
    seen = []

    def approve(tool, params):
        seen.append((tool, dict(params)))
        return True

    d = PolicyEngine(scope=SCOPE, approval_callback=approve).decision(
        spec("sqlmap"), PARAMS)
    assert d.allowed and d.requires_approval
    assert seen == [("sqlmap", PARAMS)]


def test_name_resolved_via_registry_and_known_tools():
    class FakeRegistry:
        def get(self, name):
            return type("A", (), {"spec": spec(name)})() \
                if name == "nmap" else None

    engine = PolicyEngine(registry=FakeRegistry(), scope=SCOPE)
    assert engine.decision("nmap", PARAMS).allowed
    assert not engine.decision("nope", PARAMS).allowed

    engine = PolicyEngine(known_tools=["nmap"], scope=SCOPE)
    assert engine.decision("nmap", PARAMS).allowed


def test_ctx_supplies_collaborators():
    class Ctx:
        scope = SCOPE
        approval_callback = staticmethod(lambda tool, params: True)
        rate_limiter = None
        audit_sink = None

    d = PolicyEngine().decision(spec("hydra"), PARAMS, ctx=Ctx())
    assert d.allowed


# -- known tool / malformed input ----------------------------------------------

@pytest.mark.parametrize("tool", [None, "", "   ", 42, {}, object()])
def test_unknown_or_malformed_tool_denied(tool):
    d = PolicyEngine(scope=SCOPE).decision(tool, PARAMS)
    assert not d.allowed and "unknown tool" in d.reason


def test_bare_name_without_registry_denied():
    d = PolicyEngine(scope=SCOPE).decision("nmap", PARAMS)
    assert not d.allowed and "unknown tool" in d.reason


@pytest.mark.parametrize("params", ["target=example.com", [("target", "x")],
                                    42, {"target": None}])
def test_malformed_params_denied(params):
    d = PolicyEngine(scope=SCOPE).decision(spec("nmap"), params)
    assert not d.allowed


# -- scope gate -----------------------------------------------------------------

@pytest.mark.parametrize("target", ["evil.com", "example.com.evil.com",
                                    "10.0.0.1", "169.254.169.254", "",
                                    "  ", "-example.com"])
def test_out_of_scope_denied(target):
    d = PolicyEngine(scope=SCOPE).decision(spec("nmap"), {"target": target})
    assert not d.allowed and d.reason.startswith("out of scope")


def test_network_tool_without_scope_denied():
    d = PolicyEngine().decision(spec("nmap"), PARAMS)
    assert not d.allowed and "no scope" in d.reason


def test_scope_checked_before_approval():
    called = []
    engine = PolicyEngine(
        scope=SCOPE,
        approval_callback=lambda t, p: called.append(t) or True)
    d = engine.decision(spec("sqlmap"), {"target": "evil.com"})
    assert not d.allowed and called == []  # approval never consulted


def test_broken_scope_fails_closed():
    class BrokenScope:
        def allows(self, target):
            raise RuntimeError("boom")

    d = PolicyEngine(scope=BrokenScope()).decision(spec("nmap"), PARAMS)
    assert not d.allowed

    class TruthyScope:  # truthy is not True
        def allows(self, target):
            return "yes"

    d = PolicyEngine(scope=TruthyScope()).decision(spec("nmap"), PARAMS)
    assert not d.allowed


def test_require_only_scope_supported():
    class RequireScope:
        def require(self, target):
            if target != "example.com":
                raise ValueError("no")

    engine = PolicyEngine(scope=RequireScope())
    assert engine.decision(spec("nmap"), PARAMS).allowed
    assert not engine.decision(spec("nmap"), {"target": "evil.com"}).allowed


# -- approval bypass attempts ----------------------------------------------------

@pytest.mark.parametrize("verdict", [1, "true", "yes", [True], object(),
                                     False, None, 0, ""])
def test_truthy_non_true_approval_denied(verdict):
    engine = PolicyEngine(scope=SCOPE,
                          approval_callback=lambda t, p: verdict)
    d = engine.decision(spec("sqlmap"), PARAMS)
    assert not d.allowed and "not approved" in d.reason


def test_missing_or_noncallable_approval_denied():
    for callback in (None, True, "yes", 1):
        engine = PolicyEngine(scope=SCOPE, approval_callback=callback)
        d = engine.decision(spec("sqlmap"), PARAMS)
        assert not d.allowed and d.requires_approval


def test_raising_approval_callback_denied():
    def approve(tool, params):
        raise RuntimeError("nope")

    d = PolicyEngine(scope=SCOPE, approval_callback=approve).decision(
        spec("sqlmap"), PARAMS)
    assert not d.allowed and "raised" in d.reason


def test_approval_callback_cannot_mutate_params():
    params = {"target": "example.com", "nested": {"x": 1}}

    def approve(tool, given):
        given["target"] = "evil.com"
        given["nested"]["x"] = 999
        return True

    d = PolicyEngine(scope=SCOPE, approval_callback=approve).decision(
        spec("sqlmap"), params)
    assert d.allowed and d.target == "example.com"
    assert params == {"target": "example.com", "nested": {"x": 1}}


def test_active_tools_do_not_need_approval_by_default():
    d = PolicyEngine(scope=SCOPE).decision(spec("nmap"), PARAMS)
    assert d.allowed and not d.requires_approval


def test_require_approval_for_active_configurable():
    engine = PolicyEngine(scope=SCOPE,
                          require_approval_for=(RiskClass.ACTIVE,
                                                RiskClass.INTRUSIVE))
    assert not engine.decision(spec("nmap"), PARAMS).allowed
    engine.approval_callback = lambda t, p: True
    assert engine.decision(spec("nmap"), PARAMS).allowed


# -- rate limiting ----------------------------------------------------------------

def test_rate_limit_denial():
    limiter = RateLimiter(per_target_per_minute=1)
    engine = PolicyEngine(scope=SCOPE, rate_limiter=limiter)
    assert engine.decision(spec("nmap"), PARAMS).allowed
    d = engine.decision(spec("nmap"), PARAMS)
    assert not d.allowed and "rate limited" in d.reason
    # Different target has its own bucket.
    assert engine.decision(spec("nmap"),
                           {"target": "api.example.com"}).allowed


def test_rate_limit_checked_after_approval():
    limiter = RateLimiter(per_target_per_minute=1)
    engine = PolicyEngine(scope=SCOPE, rate_limiter=limiter,
                          approval_callback=lambda t, p: False)
    assert not engine.decision(spec("sqlmap"), PARAMS).allowed
    # Denied at approval: no token consumed.
    assert limiter.remaining("example.com") == 1


@pytest.mark.parametrize("limiter", [
    object(),  # no acquire methods
    type("L", (), {"try_acquire": lambda self, k: 1})(),  # truthy, not True
    type("L", (), {"try_acquire": lambda self, k: (_ for _ in ()).throw(
        RuntimeError("x"))})(),
])
def test_broken_rate_limiter_fails_closed(limiter):
    d = PolicyEngine(scope=SCOPE, rate_limiter=limiter).decision(
        spec("nmap"), PARAMS)
    assert not d.allowed


# -- param safety -------------------------------------------------------------------

@pytest.mark.parametrize("target", [
    "example.com;id", "example.com|id", "example.com`id`",
    "example.com$(id)", "example.com&&id", "example.com||id",
    "example.com\\@evil.com", "exam ple.com", "example.com\nid",
    "example.com\x00", "--script=vuln", "-oX/tmp/x",
])
def test_flag_and_shell_injection_denied(target):
    # Scope would reject most of these first; use a permissive scope to
    # prove the param-safety check itself catches them.
    class PermissiveScope:
        def allows(self, t):
            return True

    d = PolicyEngine(scope=PermissiveScope()).decision(
        spec("nmap"), {"target": target})
    assert not d.allowed and "unsafe parameter" in d.reason


def test_param_safety_other_params_and_urls():
    assert check_param_safety({"target": "https://example.com/a?x=1&y=2"}) \
        is None
    # Typed options may start with '-'; only target-like params are strict.
    assert check_param_safety({"target": "example.com",
                               "extra_args": "-sV"}) is None
    assert check_param_safety({"host": "-evil"}) is not None
    assert check_param_safety({"anything": "a\x00b"}) is not None
    assert check_param_safety({"target": 123}) is not None
    assert check_param_safety({1: "x"}) is not None
    assert check_param_safety({"custom": "-x"}, target_param="custom") \
        is not None


# -- audit ---------------------------------------------------------------------------

def test_every_decision_audited_once():
    events = []
    engine = PolicyEngine(scope=SCOPE, audit_sink=events.append)
    engine.decision(spec("nmap"), PARAMS)
    engine.decision(spec("nmap"), {"target": "evil.com"})
    engine.decision("unknown-tool", PARAMS)
    assert len(events) == 3
    assert [e["allowed"] for e in events] == [True, False, False]
    assert all(e["event"] == "policy_decision" for e in events)
    assert events[0]["risk_class"] == "active"


def test_audit_failure_downgrades_allow_to_deny():
    def bad_sink(event):
        raise OSError("disk full")

    d = PolicyEngine(scope=SCOPE, audit_sink=bad_sink).decision(
        spec("nmap"), PARAMS)
    assert not d.allowed and "audit failed" in d.reason
    assert d.audit_error is not None


def test_audit_failure_keeps_deny_and_records_error():
    def bad_sink(event):
        raise OSError("disk full")

    d = PolicyEngine(scope=SCOPE, audit_sink=bad_sink).decision(
        spec("nmap"), {"target": "evil.com"})
    assert not d.allowed and d.reason.startswith("out of scope")
    assert d.audit_error is not None


def test_evidence_store_style_audit_sink():
    calls = []

    class Store:
        def audit(self, tool, target, argv_hash, ok, detail=""):
            calls.append((tool, target, ok, detail))

    d = PolicyEngine(scope=SCOPE, audit_sink=Store()).decision(
        spec("nmap"), PARAMS)
    assert d.allowed
    assert calls and calls[0][0] == "nmap" and calls[0][2] is True


def test_decision_to_dict():
    d = PolicyEngine(scope=SCOPE).decision(spec("nmap"), PARAMS)
    as_dict = d.to_dict()
    assert as_dict["allowed"] is True
    assert as_dict["risk_class"] == "active"
    assert as_dict["tool"] == "nmap" and as_dict["target"] == "example.com"
