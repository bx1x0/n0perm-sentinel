"""Tool registry: registration, parameter validation, scope enforcement.

``run_tool`` never raises. Every failure mode (unknown tool, invalid
params, out-of-scope target, missing binary, adapter crash) becomes a
structured ``ToolResult(ok=False, error=...)`` and is audit-logged.
"""
from __future__ import annotations

import time

from sentinel.core.context import ExecutionContext
from sentinel.core.executor import Executor
from sentinel.core.models import ToolResult
from sentinel.core.scope import ScopeError

_BOOL_STRINGS = {
    "true": True, "1": True, "yes": True, "on": True,
    "false": False, "0": False, "no": False, "off": False,
}


def _coerce(spec_param, value):
    """Coerce one value to its ParamSpec type. Returns (ok, value_or_error)."""
    ptype = spec_param.type
    if ptype == "integer":
        if isinstance(value, bool):
            return False, f"invalid parameter {spec_param.name!r}: expected integer"
        if isinstance(value, int):
            coerced = value
        elif isinstance(value, str):
            try:
                coerced = int(value.strip(), 10)
            except ValueError:
                return False, f"invalid parameter {spec_param.name!r}: expected integer"
        else:
            return False, f"invalid parameter {spec_param.name!r}: expected integer"
    elif ptype == "boolean":
        if isinstance(value, bool):
            coerced = value
        elif isinstance(value, str) and value.strip().lower() in _BOOL_STRINGS:
            coerced = _BOOL_STRINGS[value.strip().lower()]
        elif isinstance(value, int) and value in (0, 1):
            coerced = bool(value)
        else:
            return False, f"invalid parameter {spec_param.name!r}: expected boolean"
    else:  # string (and any unknown type is treated as string)
        if isinstance(value, str):
            coerced = value
        elif isinstance(value, bool) or value is None or isinstance(value, (list, dict)):
            return False, f"invalid parameter {spec_param.name!r}: expected string"
        elif isinstance(value, (int, float)):
            coerced = str(value)
        else:
            return False, f"invalid parameter {spec_param.name!r}: expected string"

    if spec_param.enum is not None and coerced not in spec_param.enum:
        return False, (f"invalid parameter {spec_param.name!r}: "
                       f"must be one of {list(spec_param.enum)!r}")
    return True, coerced


class Registry:
    def __init__(self):
        self._adapters: dict[str, object] = {}

    # -- registration -----------------------------------------------------

    def register(self, adapter):
        spec = getattr(adapter, "spec", None)
        name = getattr(spec, "name", None)
        if not name:
            raise ValueError("adapter must have a spec with a name")
        if name in self._adapters:
            raise ValueError(f"tool already registered: {name}")
        # bundled tools get their authorization-subject
        # assignment onto the spec metadata at registration.
        from sentinel.core.subjects import apply_subject_assignments
        apply_subject_assignments(spec)
        self._adapters[name] = adapter
        return adapter

    def get(self, name: str):
        return self._adapters.get(name)

    def all(self) -> list:
        return list(self._adapters.values())

    def names(self) -> list:
        return list(self._adapters.keys())

    def by_category(self) -> dict:
        grouped: dict[str, list] = {}
        for adapter in self._adapters.values():
            grouped.setdefault(adapter.spec.category, []).append(adapter)
        return grouped

    def capabilities(self) -> list:
        executor = Executor()
        caps = []
        for adapter in self._adapters.values():
            spec = adapter.spec
            if spec.kind == "external":
                available = bool(spec.binary) and executor.available(spec.binary)
            else:
                available = True
            caps.append({
                "name": spec.name,
                "kind": spec.kind,
                "binary": spec.binary,
                "available": available,
            })
        return caps

    # -- execution --------------------------------------------------------

    def run_tool(self, name: str, ctx, params: dict) -> ToolResult:
        start = time.monotonic()
        if ctx is None:
            ctx = ExecutionContext(scope=None)  # deny-all scope
        if params is None:
            params = {}

        adapter = self._adapters.get(name)
        if adapter is None:
            return self._finish(ctx, ToolResult(
                tool=str(name), ok=False, error=f"unknown tool: {name}"), start)
        spec = adapter.spec

        if not isinstance(params, dict):
            return self._finish(ctx, ToolResult(
                tool=spec.name, ok=False, error="params must be an object"), start)

        target = ""
        if spec.target_param and params.get(spec.target_param) is not None:
            target = str(params[spec.target_param])

        validated, error = self._validate_params(spec, params)
        if error is not None:
            return self._finish(ctx, ToolResult(
                tool=spec.name, target=target, ok=False, error=error), start)

        if spec.target_param and validated.get(spec.target_param) is not None:
            target = str(validated[spec.target_param])

        # Central policy gate: known-tool, scope, risk/approval,
        # rate limit, param safety -- one decision for every caller
        # (CLI, MCP, dashboard, agents, workflows). Scope refusal error
        # strings are preserved ("out of scope: ...").
        from sentinel.core.policy import PolicyEngine, RiskClass
        require_approval = bool(getattr(ctx, "require_approval", False))
        engine = PolicyEngine(
            registry=self,
            require_approval_for=(RiskClass.INTRUSIVE,) if require_approval else ())
        decision = engine.decision(
            spec, validated, ctx=ctx,
            approval_callback=getattr(ctx, "approval_callback", None),
            rate_limiter=getattr(ctx, "rate_limiter", None),
            audit_sink=lambda event: None)  # ctx.record audits the result
        # Subject value (cloud account, username, path, ...) is the
        # recorded target for tools without a host target_param.
        # Inline artifacts (hash/token) are never the recorded target.
        if decision.subjects and all(s.inline for s in decision.subjects):
            target = ""
        elif not target and decision.target:
            target = decision.target
        subject_metadata = {
            "subjects": [s.to_dict() for s in decision.subjects],
        }
        if decision.rate_limit:
            subject_metadata["rate_limit"] = decision.rate_limit
        if not decision.allowed:
            return self._finish(ctx, ToolResult(
                tool=spec.name, target=target, ok=False,
                error=decision.reason, metadata=subject_metadata), start)

        # The rate-limit concurrency lease is held for the whole
        # execution and released on every exit path below.
        lease = decision.lease
        try:
            return self._execute_authorized(
                spec, adapter, ctx, validated, target, start,
                subject_metadata)
        finally:
            release = getattr(lease, "release", None)
            if callable(release):
                try:
                    release()
                except Exception:
                    pass  # lease TTL expiry is the backstop

    def _execute_authorized(self, spec, adapter, ctx, validated, target,
                            start, subject_metadata) -> ToolResult:
        if spec.kind == "external":
            if not spec.binary:
                return self._finish(ctx, ToolResult(
                    tool=spec.name, target=target, ok=False,
                    error=f"tool not installed: {spec.binary}",
                    metadata=subject_metadata), start)
            executor = getattr(ctx, "executor", None) or Executor()
            try:
                available = executor.available(spec.binary)
            except Exception:
                available = Executor().available(spec.binary)
            if not available:
                return self._finish(ctx, ToolResult(
                    tool=spec.name, target=target, ok=False,
                    error=f"tool not installed: {spec.binary}",
                    metadata=subject_metadata), start)

        # Mandatory DNS/outbound guard : every network tool
        # with a target is preflight-validated -- two independent
        # resolutions compared for rebinding, every answer checked
        # against private/loopback/link-local/reserved/metadata
        # categories and the engagement scope. This is no longer
        # opt-in: ctx.dns_guard=False (legacy CLI/MCP flags) cannot
        # disable it. Built-ins additionally pin connections to the
        # validated addresses (ctx.dns_pins); external binaries
        # re-resolve themselves, so for them this is a preflight with
        # a documented residual TOCTOU (see SECURITY.md).
        # Only host subjects get DNS preflight: cloud/OSINT subjects
        # (account id, username, email) are not hostnames to resolve.
        dns_target = ""
        host_subject = any(
            s.get("type") in ("domain", "ip", "cidr", "url", "api_endpoint")
            for s in subject_metadata["subjects"])
        if host_subject and spec.target_param \
                and validated.get(spec.target_param):
            dns_target = str(validated[spec.target_param])
        if spec.network and dns_target:
            dns_error = self._dns_preflight(spec, ctx, dns_target)
            if dns_error is not None:
                return self._finish(ctx, ToolResult(
                    tool=spec.name, target=target, ok=False,
                    error=dns_error, metadata=subject_metadata), start)

        try:
            result = adapter.execute(ctx, validated)
        except Exception as exc:
            return self._finish(ctx, ToolResult(
                tool=spec.name, target=target, ok=False,
                error=f"{type(exc).__name__}: {exc}",
                metadata=subject_metadata), start)

        if not isinstance(result, ToolResult):
            return self._finish(ctx, ToolResult(
                tool=spec.name, target=target, ok=False,
                error=f"adapter returned invalid result: {type(result).__name__}",
                metadata=subject_metadata), start)

        if not result.tool:
            result.tool = spec.name
        if not result.target:
            result.target = target
        elif not target and subject_metadata["subjects"] and all(
                s["inline"] for s in subject_metadata["subjects"]):
            result.target = ""  # inline artifact value, not a target
        if isinstance(result.metadata, dict):
            result.metadata.setdefault("subjects",
                                       subject_metadata["subjects"])
        return self._finish(ctx, result, start)

    @staticmethod
    def _dns_preflight(spec, ctx, target: str):
        """Mandatory DNS validation. Returns an error string or None.

        Pure DNS-query tools (category ``dns``, plus ``dig``/``whois``)
        connect to a resolver, not to the target, so a target that
        simply does not resolve is tolerated for them; a target that
        resolves to a blocked/out-of-scope address, or whose answers
        change between resolutions, is refused for every tool.
        """
        from sentinel.core.dns_guard import DnsGuardError, validate_target
        try:
            pinned = validate_target(
                target, scope=getattr(ctx, "scope", None),
                resolver=getattr(ctx, "dns_resolver", None),
                resolutions=2)
        except DnsGuardError as exc:
            if exc.kind == "resolution" and (
                    getattr(spec, "category", "") == "dns"
                    or spec.name in ("dig", "whois")):
                return None
            return f"dns guard: {exc}"
        except Exception as exc:  # fail closed, never raise
            return f"dns guard: {type(exc).__name__}: {exc}"
        pins = getattr(ctx, "dns_pins", None)
        if isinstance(pins, dict):
            pins[pinned.host] = pinned
        return None

    @staticmethod
    def _validate_params(spec, params: dict):
        """Returns (validated_params, error_or_None).

        Only parameters declared in the spec are passed to the adapter
        (plus the target param), so undeclared input cannot smuggle
        extra options into a tool.
        """
        validated: dict = {}
        declared = set()
        for param in spec.params or []:
            declared.add(param.name)
            if param.name not in params or params[param.name] is None:
                if param.required:
                    return None, f"missing required parameter: {param.name}"
                if param.default is not None:
                    ok, value = _coerce(param, param.default)
                    if not ok:
                        return None, value
                    validated[param.name] = value
                continue
            ok, value = _coerce(param, params[param.name])
            if not ok:
                return None, value
            validated[param.name] = value

        if spec.target_param and spec.target_param not in declared \
                and params.get(spec.target_param) is not None:
            validated[spec.target_param] = params[spec.target_param]
        # subject-only parameters (cloud_account,
        # local_artifact, ...) are preserved for the policy gate.
        # They must be scalar strings; anything else is invalid input,
        # not a subject the gate could misread.
        from sentinel.core.subjects import resolve_subject_bindings
        for binding in resolve_subject_bindings(spec):
            for param in binding.params:
                if param in declared or param in validated:
                    continue
                if params.get(param) is None:
                    continue
                value = params[param]
                if isinstance(value, bool) \
                        or isinstance(value, (list, dict)):
                    return None, (f"invalid parameter {param!r}: "
                                  f"expected string")
                validated[param] = str(value)
        return validated, None

    @staticmethod
    def _finish(ctx, result: ToolResult, start: float) -> ToolResult:
        if not result.duration:
            result.duration = time.monotonic() - start
        try:
            ctx.record(result)
        except Exception as exc:
            # Recording must never turn a result into a raise; surface it.
            if isinstance(result.metadata, dict):
                result.metadata["record_error"] = f"{type(exc).__name__}: {exc}"
        return result


def default_registry() -> Registry:
    """Build a registry with every bundled adapter.

    Imports ``sentinel.adapters`` lazily so importing this module never
    depends on the adapter package being present.
    """
    from sentinel.adapters import ALL_ADAPTER_CLASSES

    registry = Registry()
    for adapter_class in ALL_ADAPTER_CLASSES:
        adapter = adapter_class() if isinstance(adapter_class, type) else adapter_class
        registry.register(adapter)
    return registry
