"""Central policy gate for tool execution.

``PolicyEngine.decision`` is the single gate ``Registry.run_tool`` should
consult before executing an adapter. It never raises and fails closed:
any exception, malformed input, missing scope, non-``True`` approval, or
audit failure denies execution.

Checks run in this exact order:

1. **Known tool** -- the tool must resolve to a spec (passed directly, or
   found via the configured registry / known-tools set). A bare name with
   no registry to resolve it against is denied.
2. **Authorization subjects / scope**  -- every tool
   declares subject type(s) (domain/IP/CIDR/URL/cloud account/project/
   organization/username/email/repository/API endpoint/interface/
   local artifact; see ``sentinel.core.subjects``). The concrete
   subject value(s) from the parameters must be declared in the
   engagement scope. No subject definition, a missing subject value,
   or an undeclared subject denies -- there is no unscoped external
   execution and no silent fallback. (Offline inline-artifact
   analyzers -- hash/JWT/password -- are the one exception: the
   operator-supplied value is the artifact.)
3. **Risk + approval** -- intrusive tools (see :data:`INTRUSIVE_TOOLS`)
   require approval. In *store mode* (an ``approval_store`` is
   configured, as every CLI/MCP/dashboard entrypoint does) that means a
   consumed per-action approval record bound to the exact
   tool/target/params/assessment (see ``sentinel.core.approvals``):
   present ``approval_id`` for an already-approved record, or an
   interactive callback that creates + approves the exact operation
   and returns its ID. A callback returning bare ``True`` is *not*
   sufficient in store mode, and with no ID/callback a pending approval
   is created and the decision denies with its ID + operator
   instructions. The approval is validated here but only consumed
   after every later check passes, so a rate-limit/param-safety denial
   does not burn it. Without a store (library back-compat, documented
   in ``sentinel.core.context``) the legacy contract applies:
   ``approval_callback(tool_name, params_copy) is True`` exactly.
   Either way the callback receives a deep copy, and the target used by
   later checks is captured *before* the callback runs, so mutating the
   copy cannot redirect the approved execution.
4. **Rate limit**  -- the centralized rate-limit service
   (``sentinel.core.ratelimit``; installed by default on every
   ``ExecutionContext`` and on this engine) atomically checks
   per-target, per-tool, per-assessment and global token budgets,
   total budgets, cooldowns and concurrency, and takes a lease held
   for the execution (the registry releases it; a denial after this
   check releases it here). Legacy limiters exposing only
   ``try_acquire`` keep the legacy per-target contract. Note tokens are
   consumed even if check 5 then denies: failing closed is preferred
   over refunding tokens to a caller sending malformed parameters.
5. **Param safety** -- target-like parameters must not smuggle flags or
   shell syntax (leading ``-``, whitespace/control/NUL, ``;``, ``|``,
   backticks, ``$(...)``, ``&&``/``||``). Adapters still validate their
   own argv; this is defense in depth at the gate.

Every decision (allow or deny) is sent to the audit sink exactly once.
The sink may be a callable taking one ``dict`` event, or an object with
an ``audit(tool, target, argv_hash, ok, detail)`` method (e.g.
``EvidenceStore``). If auditing an *allowed* decision fails, the decision
is downgraded to deny: unaudited execution must not happen.

Risk classification is canonical here. ``sentinel/agents/agent.py``
currently keeps its own copy of ``INTRUSIVE_TOOLS`` /
``INTRUSIVE_PREFIXES`` / ``is_intrusive``; it should import them from
this module once the coordinator wires Phase 2 integration, so the agent
and the registry gate can never disagree. The intrusive set below is a
superset of the agent's (it adds ``ncrack``, ``patator``, ``crowbar``
and ``nosqlmap`` -- credential-attack / injection tools of the same
class), so wiring this gate in can only require *more* approvals, never
fewer.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from enum import Enum

__all__ = [
    "RiskClass",
    "PolicyDecision",
    "PolicyEngine",
    "INTRUSIVE_TOOLS",
    "INTRUSIVE_PREFIXES",
    "PASSIVE_TOOLS",
    "is_intrusive",
    "classify_risk",
    "check_param_safety",
]


class RiskClass(str, Enum):
    """How aggressively a tool interacts with its target."""

    PASSIVE = "passive"      # offline analysis or pure lookup; no probing
    ACTIVE = "active"        # probes/scans the target, does not attack it
    INTRUSIVE = "intrusive"  # credential attacks, exploitation, spoofing


# Tools that attack rather than observe. Superset of agents/agent.py.
INTRUSIVE_TOOLS = frozenset({
    "sqlmap", "hydra", "medusa", "evil-winrm", "responder",
    "responder-detect", "aireplay-ng", "aircrack-ng", "hashcat", "john",
    "dalfox", "netexec", "masscan", "bloodhound-python",
    "kube-hunter", "gobuster", "ffuf", "feroxbuster",
    # Added for the same class: credential attack / injection):
    "ncrack", "patator", "crowbar", "nosqlmap", "kerbrute",
    "onesixtyone", "wifite", "hcxdumptool", "reaver", "bettercap",
    "hping3", "zmap", "wapiti", "burp",
})
INTRUSIVE_PREFIXES = ("impacket-", "responder")

# Offline analysis and pure-lookup tools. Anything not listed here and
# not intrusive is ACTIVE when it touches the network; a non-network
# tool not listed here is PASSIVE (it cannot probe a target).
PASSIVE_TOOLS = frozenset({
    # Offline builtins
    "url_analyzer", "jwt_analyzer", "jwt_weakness_check",
    "hash_identifier", "hash-identifier", "password_strength",
    "ip_intel_offline", "email_header_analyzer",
    # Pure DNS / registry lookups
    "dns_records", "email_auth_check", "reverse_dns", "dnssec_check",
    "caa_check", "mta_sts_check", "tls_rpt_check", "bimi_check",
    "whois", "dig",
    # Offline external analysis (local file/path input)
    "binwalk", "exiftool", "strings", "checksec", "objdump", "yara",
    "trivy", "checkov", "terrascan", "tfsec", "hadolint", "syft",
    "grype", "dive", "kubeaudit", "kubescape", "polaris",
    "docker-bench-security", "kube-bench",
})

# Parameter names whose values end up as a host/URL argv element and so
# must never look like a flag or carry shell syntax.
_TARGET_LIKE_PARAMS = frozenset({
    "target", "host", "hostname", "url", "domain", "ip", "address",
    "endpoint", "site", "server", "base_url", "webhook", "callback",
})

_SHELL_SYNTAX_RE = re.compile(r"(;|\||`|\$\(|\$\{|&&|\|\||<\(|>\()")


def _tool_name(tool) -> str:
    """Best-effort tool name from a spec, adapter, dict, or string."""
    if isinstance(tool, str):
        return tool.strip()
    if isinstance(tool, dict):
        return str(tool.get("name") or "").strip()
    spec = getattr(tool, "spec", None)  # adapter instance
    if spec is not None:
        return str(getattr(spec, "name", "") or "").strip()
    return str(getattr(tool, "name", "") or "").strip()


def _tool_spec(tool):
    """The spec-like object for ``tool`` (or None for a bare name)."""
    if tool is None or isinstance(tool, str):
        return None
    spec = getattr(tool, "spec", None)
    if spec is not None:
        return spec
    if isinstance(tool, dict):
        return tool
    if hasattr(tool, "name"):
        return tool
    return None


def _spec_field(spec, field_name, default=None):
    if spec is None:
        return default
    if isinstance(spec, dict):
        return spec.get(field_name, default)
    return getattr(spec, field_name, default)


def is_intrusive(tool) -> bool:
    """True if ``tool`` (name, spec, or adapter) is intrusive-class.

    Signature-compatible with ``sentinel.agents.agent.is_intrusive`` so
    that module can re-export this one.
    """
    name = _tool_name(tool).lower()
    if not name:
        return False
    return name in INTRUSIVE_TOOLS or name.startswith(INTRUSIVE_PREFIXES)


def classify_risk(tool) -> RiskClass:
    """Classify ``tool`` (name, spec, or adapter) into a RiskClass.

    Unknown bare names classify ACTIVE (the fail-safe middle): they are
    denied by the known-tool check anyway, but if a caller only asks for
    the class it must never read PASSIVE for something unrecognized.
    """
    name = _tool_name(tool).lower()
    if is_intrusive(name):
        return RiskClass.INTRUSIVE
    if name in PASSIVE_TOOLS:
        return RiskClass.PASSIVE
    spec = _tool_spec(tool)
    if spec is not None and not _spec_field(spec, "network", False):
        return RiskClass.PASSIVE
    return RiskClass.ACTIVE


def check_param_safety(params: dict, target_param: str | None = None,
                       strict_params=None,
                       allow_whitespace_params=None) -> str | None:
    """Return a denial reason if params smuggle flags/shell syntax.

    Only target-like parameters (plus the spec's declared
    ``target_param`` and any ``strict_params`` -- subject parameters
    such as ``username``/``cloud_account``) are held to the strict
    rule; other string params may legitimately start with ``-`` (typed
    options are the adapter's responsibility). NUL bytes are rejected
    in every string value.
    """
    strict = set(_TARGET_LIKE_PARAMS)
    if target_param:
        strict.add(str(target_param))
    for param in strict_params or ():
        strict.add(str(param))
    for key, value in params.items():
        if not isinstance(key, str) or not key:
            return "invalid parameter name"
        if isinstance(value, str) and "\x00" in value:
            return f"unsafe parameter {key!r}: NUL byte"
        if key not in strict or value is None:
            continue
        if not isinstance(value, str):
            return f"unsafe parameter {key!r}: expected string"
        text = value.strip()
        if not text:
            continue  # emptiness is the scope/required checks' problem
        if text.startswith("-"):
            return f"unsafe parameter {key!r}: flag injection"
        if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in text):
            # Organization names legitimately contain spaces; control
            # characters are still rejected for every parameter.
            if key in (allow_whitespace_params or ()) and not any(
                    ord(c) < 0x20 or ord(c) == 0x7F for c in text):
                pass
            else:
                return (f"unsafe parameter {key!r}: "
                        f"whitespace/control characters")
        if "\\" in text:
            return f"unsafe parameter {key!r}: backslash"
        if _SHELL_SYNTAX_RE.search(text):
            return f"unsafe parameter {key!r}: shell syntax"
    return None


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of one gate evaluation. ``allowed`` is the only go signal."""

    allowed: bool
    reason: str
    risk_class: RiskClass
    requires_approval: bool
    tool: str = ""
    target: str = ""
    audit_error: str | None = None
    checks: tuple = field(default_factory=tuple)  # names of checks passed
    approval_id: str | None = None      # per-action approval, if any
    approval_status: str | None = None  # pending/approved/consumed/...
    subjects: tuple = ()                # AuthorizationSubject, 
    rate_limit: dict | None = None      # structured denial, if limited
    # Concurrency lease held for the execution; the registry releases
    # it when execution finishes. Not serialized.
    lease: object = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "risk_class": self.risk_class.value,
            "requires_approval": self.requires_approval,
            "tool": self.tool,
            "target": self.target,
            "audit_error": self.audit_error,
            "checks": list(self.checks),
            "approval_id": self.approval_id,
            "approval_status": self.approval_status,
            "subjects": [s.to_dict() if hasattr(s, "to_dict") else s
                         for s in self.subjects],
            "rate_limit": self.rate_limit,
        }


class PolicyEngine:
    """Single fail-closed gate for tool execution.

    All collaborators are optional at construction and may be overridden
    per call (the registry will typically build one engine per run from
    the ``ExecutionContext``). Per-call arguments win over constructor
    values; a ``ctx`` object may supply ``scope``, ``approval_callback``,
    ``rate_limiter`` and ``audit_sink`` attributes.

    ``require_approval_for`` names the risk classes needing approval
    (default: intrusive only). ``known_tools`` is an optional iterable of
    tool names accepted as known when no registry is configured.
    """

    def __init__(self, registry=None, scope=None, approval_callback=None,
                 rate_limiter=None, audit_sink=None, known_tools=None,
                 require_approval_for=(RiskClass.INTRUSIVE,),
                 approval_store=None, approval_id=None, assessment_id="",
                 requesting_agent=""):
        self.registry = registry
        self.scope = scope
        self.approval_callback = approval_callback
        # per-action approvals (store mode; see module docstring).
        self.approval_store = approval_store
        self.approval_id = approval_id
        self.assessment_id = assessment_id or ""
        self.requesting_agent = requesting_agent or ""
        # rate limiting is always on. No limiter supplied
        # means the shared default service (file-backed when
        # SENTINEL_RATE_LIMIT_DB is set), never "unlimited".
        if rate_limiter is None:
            from sentinel.core.ratelimit import default_service
            rate_limiter = default_service()
        self.rate_limiter = rate_limiter
        self.audit_sink = audit_sink
        self.known_tools = (
            frozenset(str(t).strip().lower() for t in known_tools)
            if known_tools is not None else None
        )
        self.require_approval_for = frozenset(
            r if isinstance(r, RiskClass) else RiskClass(str(r).lower())
            for r in require_approval_for
        )

    # -- main entry point --------------------------------------------------

    def decision(self, tool, params=None, *, ctx=None, scope=None,
                 approval_callback=None, rate_limiter=None,
                 audit_sink=None, registry=None, approval_store=None,
                 approval_id=None, assessment_id=None,
                 requesting_agent=None) -> PolicyDecision:
        """Evaluate the gate. Never raises; every path is audited once."""
        scope = self._pick(scope, ctx, "scope", self.scope)
        approval_callback = self._pick(
            approval_callback, ctx, "approval_callback",
            self.approval_callback)
        rate_limiter = self._pick(
            rate_limiter, ctx, "rate_limiter", self.rate_limiter)
        audit_sink = self._pick(audit_sink, ctx, "audit_sink",
                                self.audit_sink)
        if audit_sink is None and ctx is not None:
            # An ExecutionContext's store doubles as an audit sink.
            store = getattr(ctx, "store", None)
            if store is not None and callable(getattr(store, "audit", None)):
                audit_sink = store
        registry = registry if registry is not None else self.registry
        approval_store = self._pick(
            approval_store, ctx, "approval_store", self.approval_store)
        approval_id = self._pick(
            approval_id, ctx, "approval_id", self.approval_id)
        assessment_id = self._pick(
            assessment_id, ctx, "assessment_id", self.assessment_id) or ""
        requesting_agent = self._pick(
            requesting_agent, ctx, "requesting_agent",
            self.requesting_agent) or ""

        try:
            result = self._evaluate(
                tool, params, scope=scope,
                approval_callback=approval_callback,
                rate_limiter=rate_limiter, registry=registry,
                approval_store=approval_store, approval_id=approval_id,
                assessment_id=assessment_id,
                requesting_agent=requesting_agent)
        except Exception as exc:  # fail closed on any internal error
            result = PolicyDecision(
                allowed=False,
                reason=f"policy error: {type(exc).__name__}: denied",
                risk_class=classify_risk(tool),
                requires_approval=is_intrusive(tool),
                tool=_tool_name(tool),
            )

        audit_error = self._audit(audit_sink, result)
        if audit_error is not None:
            if result.allowed:
                # Unaudited execution must not happen.
                self._release_lease(result.lease)
                result = PolicyDecision(
                    allowed=False,
                    reason=f"audit failed ({audit_error}): denied",
                    risk_class=result.risk_class,
                    requires_approval=result.requires_approval,
                    tool=result.tool, target=result.target,
                    audit_error=audit_error, checks=result.checks,
                    approval_id=result.approval_id,
                    approval_status=result.approval_status,
                    subjects=result.subjects,
                    rate_limit=result.rate_limit,
                )
            else:
                result = PolicyDecision(
                    allowed=False, reason=result.reason,
                    risk_class=result.risk_class,
                    requires_approval=result.requires_approval,
                    tool=result.tool, target=result.target,
                    audit_error=audit_error, checks=result.checks,
                    approval_id=result.approval_id,
                    approval_status=result.approval_status,
                    subjects=result.subjects,
                    rate_limit=result.rate_limit,
                )
        return result

    @staticmethod
    def _release_lease(lease) -> None:
        release = getattr(lease, "release", None)
        if callable(release):
            try:
                release()
            except Exception:
                pass  # lease TTL expiry is the backstop

    # ``decide`` reads better at some call sites; same gate.
    decide = decision

    # -- internals ---------------------------------------------------------

    @staticmethod
    def _pick(explicit, ctx, attr, fallback):
        if explicit is not None:
            return explicit
        if ctx is not None:
            value = getattr(ctx, attr, None)
            if value is not None:
                return value
        return fallback

    def _evaluate(self, tool, params, *, scope, approval_callback,
                  rate_limiter, registry, approval_store=None,
                  approval_id=None, assessment_id="",
                  requesting_agent="") -> PolicyDecision:
        checks: list[str] = []
        name = _tool_name(tool)
        risk = classify_risk(tool)
        requires_approval = risk in self.require_approval_for
        # state carried into every decision.
        state = {"subjects": (), "rate_limit": None, "lease": None}

        def deny(reason, target="", appr_id=None, appr_status=None):
            # A denial after the rate-limit check must not hold the
            # concurrency lease for an execution that will not happen.
            if state["lease"] is not None:
                self._release_lease(state["lease"])
                state["lease"] = None
            return PolicyDecision(
                allowed=False, reason=reason, risk_class=risk,
                requires_approval=requires_approval, tool=name,
                target=target, checks=tuple(checks),
                approval_id=appr_id, approval_status=appr_status,
                subjects=state["subjects"],
                rate_limit=state["rate_limit"])

        if params is None:
            params = {}
        if not isinstance(params, dict):
            return deny("params must be an object")

        # 1. Known tool ---------------------------------------------------
        spec = _tool_spec(tool)
        if not name:
            return deny("unknown tool: (empty)")
        if spec is None:
            spec = self._resolve_spec(name, registry)
            if spec is None:
                return deny(f"unknown tool: {name}")
        # Re-classify with the resolved spec (network flag matters).
        risk = classify_risk(spec)
        requires_approval = risk in self.require_approval_for
        checks.append("known_tool")

        network = bool(_spec_field(spec, "network", False))
        target_param = _spec_field(spec, "target_param", None)
        target = ""
        if target_param and params.get(target_param) is not None:
            raw = params[target_param]
            target = raw if isinstance(raw, str) else str(raw)

        # 2. Authorization subjects / scope (every tool) ------------------
        from sentinel.core.subjects import check_subjects
        subject_check = check_subjects(scope, spec, params)
        state["subjects"] = subject_check.subjects
        if subject_check.inline_only:
            # Never record/rate-limit by the inline artifact value
            # (a hash/token); the tool name is the bucket key.
            target = ""
        elif not target.strip():
            for subject in subject_check.subjects:
                if not subject.inline:
                    target = subject.value
                    break
        if not subject_check.allowed:
            failing = subject_check.failing
            # Preserve the legacy host-scope phrasing exactly
            # ("out of scope: <target>") for host subjects.
            if failing is not None and failing.type in (
                    "domain", "ip", "cidr", "url", "api_endpoint"):
                if scope is None:
                    return deny(
                        f"out of scope: {target} (no scope configured)",
                        target)
                return deny(f"out of scope: {target}", target)
            if network and target_param and not str(
                    params.get(target_param) or "").strip():
                return deny(f"out of scope: {target}", target)
            return deny(subject_check.reason, target)
        if subject_check.subjects and not subject_check.inline_only:
            checks.append("scope")

        # 3. Risk + approval ------------------------------------------------
        # Store mode: a consumed per-action approval is required.
        # Validated here, consumed after checks 4-5 pass (below), so a
        # later denial does not burn the single-use approval.
        consume_approval_id = None
        subject = target
        if requires_approval and approval_store is not None:
            from sentinel.core.approvals import (
                ApprovalError, approval_instructions, subject_from_params)
            subject = target or subject_from_params(params)
            presented = approval_id or params.get("approval_id") \
                or params.get("_approval_id")

            def _callback_attr(attr):
                value = getattr(approval_callback, attr, None)
                if value is None:
                    owner = getattr(approval_callback, "__self__", None)
                    value = getattr(owner, attr, None)
                return value
            if not presented and callable(approval_callback):
                try:
                    # Deep copy: mutating it cannot redirect execution;
                    # `target` was captured before the callback ran.
                    verdict = approval_callback(
                        name, copy.deepcopy(params))
                except Exception as exc:
                    return deny(
                        f"approval callback raised "
                        f"{type(exc).__name__}: denied", target)
                if isinstance(verdict, str) and verdict.strip():
                    presented = verdict.strip()
                elif verdict is True:
                    # Bare True is the old global approval; in store
                    # mode it counts only if the callback created +
                    # approved a record and exposes its ID.
                    presented = _callback_attr("last_approval_id")
                    if not presented:
                        return deny(
                            f"{risk.value} tool requires a per-action "
                            "approval record; a bare approval callback "
                            "is not sufficient", target)
                else:
                    pending_id = _callback_attr("last_approval_id")
                    pending_status = _callback_attr(
                        "last_approval_status")
                    if pending_id and pending_status == "pending":
                        return deny(
                            f"{risk.value} tool requires per-action "
                            f"approval: pending approval {pending_id} "
                            f"created; {approval_instructions(pending_id)}",
                            target, pending_id, "pending")
                    return deny(f"{risk.value} tool not approved", target,
                                pending_id, pending_status)
            if not presented:
                try:
                    record = approval_store.request_approval(
                        name, subject, params,
                        assessment_id=assessment_id,
                        risk_class=risk.value,
                        requesting_agent=requesting_agent)
                except Exception as exc:
                    return deny(
                        f"approval store error "
                        f"({type(exc).__name__}): denied", target)
                return deny(
                    f"{risk.value} tool requires per-action approval: "
                    f"pending approval {record.id} created; "
                    f"{approval_instructions(record.id)}",
                    target, record.id, record.status)
            try:
                approval_store.validate(
                    str(presented), name, subject, params,
                    assessment_id=assessment_id)
            except ApprovalError as exc:
                status = None
                try:
                    existing = approval_store.get(str(presented))
                    status = existing.status if existing else None
                except Exception:
                    pass
                return deny(f"approval denied: {exc}", target,
                            str(presented), status)
            except Exception as exc:
                return deny(
                    f"approval store error ({type(exc).__name__}): "
                    "denied", target, str(presented), None)
            consume_approval_id = str(presented)
            checks.append("approval")
        elif requires_approval:
            # Library back-compat (no approval store configured):
            # exact-True callback, as in the legacy contract. Entrypoints always
            # configure a store, so this never applies there.
            if approval_callback is None or not callable(approval_callback):
                return deny(
                    f"{risk.value} tool requires approval (no callback)",
                    target)
            try:
                verdict = approval_callback(name, copy.deepcopy(params))
            except Exception as exc:
                return deny(
                    f"approval callback raised {type(exc).__name__}: denied",
                    target)
            if verdict is not True:  # exact True only, truthy is not enough
                return deny(f"{risk.value} tool not approved", target)
            checks.append("approval")

        # 4. Rate limit ------------------------------------------------------
        if rate_limiter is not None:
            key = target.strip() or name
            acquire_execution = getattr(
                rate_limiter, "acquire_execution", None)
            try:
                if callable(acquire_execution):
                    # Centralized service: per-target/tool/assessment/
                    # global budgets + cooldowns + concurrency lease.
                    assessment = assessment_id or getattr(
                        scope, "engagement", "") or "default"
                    outcome = acquire_execution(
                        tool=name, target=key, assessment=assessment)
                    if getattr(outcome, "allowed", None) is not True:
                        error = getattr(outcome, "error", None)
                        if error is not None and hasattr(error, "to_dict"):
                            state["rate_limit"] = error.to_dict()
                            return deny(error.message, target)
                        return deny(f"rate limited for target: {key}",
                                    target)
                    state["lease"] = getattr(outcome, "lease", None)
                else:
                    # Legacy limiter contract: per-target token.
                    acquire = getattr(rate_limiter, "try_acquire", None)
                    if not callable(acquire):
                        acquire = getattr(rate_limiter, "acquire", None)
                    if not callable(acquire):
                        return deny("rate limiter misconfigured: denied",
                                    target)
                    granted = acquire(key)
                    if granted is not True:
                        return deny(f"rate limited for target: {key}",
                                    target)
            except Exception as exc:
                return deny(
                    f"rate limiter error ({type(exc).__name__}): denied",
                    target)
            checks.append("rate_limit")

        # 5. Param safety -----------------------------------------------------
        strict_subject_params = [
            param for binding in subject_check.bindings
            if set(binding.types) != {"local_artifact"}
            for param in binding.params]
        unsafe = check_param_safety(
            params, target_param, strict_params=strict_subject_params,
            allow_whitespace_params=[
                param for binding in subject_check.bindings
                if "organization" in binding.types
                for param in binding.params])
        if unsafe is not None:
            return deny(unsafe, target)
        checks.append("param_safety")

        # 6. Consume the per-action approval (single-use, atomic).
        # Done last so checks 4-5 denying does not burn it; a replay /
        # race / just-expired approval denies here.
        if consume_approval_id is not None:
            from sentinel.core.approvals import ApprovalError
            try:
                approval_store.consume(
                    consume_approval_id, name, subject, params,
                    assessment_id=assessment_id)
            except ApprovalError as exc:
                return deny(f"approval denied: {exc}", target,
                            consume_approval_id, None)
            except Exception as exc:
                return deny(
                    f"approval store error ({type(exc).__name__}): "
                    "denied", target, consume_approval_id, None)
            checks.append("approval_consumed")

        return PolicyDecision(
            allowed=True, reason="allowed", risk_class=risk,
            requires_approval=requires_approval, tool=name, target=target,
            checks=tuple(checks), approval_id=consume_approval_id,
            approval_status=("consumed" if consume_approval_id else None),
            subjects=state["subjects"], lease=state["lease"])

    def _resolve_spec(self, name, registry):
        if registry is not None:
            get = getattr(registry, "get", None)
            if callable(get):
                adapter = get(name)
                if adapter is not None:
                    return _tool_spec(adapter) or adapter
            names = getattr(registry, "names", None)
            if callable(names) and name in names():
                # Known by name but no spec available: treat as a
                # network tool with a conventional target param so the
                # scope gate still applies (fail closed).
                return {"name": name, "network": True,
                        "target_param": "target"}
            return None
        if self.known_tools is not None and name.lower() in self.known_tools:
            return {"name": name, "network": True, "target_param": "target"}
        return None

    @staticmethod
    def _scope_allows(scope, target) -> bool:
        allows = getattr(scope, "allows", None)
        if callable(allows):
            try:
                return allows(target) is True
            except Exception:
                return False
        require = getattr(scope, "require", None)
        if callable(require):
            try:
                require(target)
                return True
            except Exception:
                return False
        return False

    @staticmethod
    def _audit(audit_sink, result: PolicyDecision) -> str | None:
        """Send one audit event; return an error string or None."""
        if audit_sink is None:
            return None
        event = {"event": "policy_decision", **result.to_dict()}
        try:
            if callable(audit_sink):
                audit_sink(event)
            elif callable(getattr(audit_sink, "audit", None)):
                audit_sink.audit(
                    tool=result.tool, target=result.target, argv_hash="",
                    ok=result.allowed,
                    detail=f"policy: {result.reason} "
                           f"[{result.risk_class.value}]")
            else:
                return "audit sink is not callable"
        except Exception as exc:
            return f"{type(exc).__name__}: {exc}"
        return None
