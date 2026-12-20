"""SENTINEL dashboard enterprise surfaces.

Approval management, agent monitoring, LLM provider status (masked,
never keys), tool verification status, assessment history, asset
inventory helpers, vulnerability-intelligence view, finding
lifecycle/remediation tracking, audit filtering and rate-limit/budget
monitoring.

Parallel packs add approvals / rate-limit / LLM / verification
modules; this module therefore codes defensively:

* an explicitly injected store/provider on the server wins;
* otherwise well-known module paths are imported *if available* and
  duck-typed (factory functions / module-level instances only -- an
  unknown class is never instantiated blindly);
* otherwise a clean local interface is used (e.g.
  :class:`InMemoryApprovalStore`) so the dashboard works standalone,
  and status views honestly report ``source: "not_configured"`` /
  ``verification_level: "not_recorded"`` instead of inventing data.

Approving a request here records an operator decision.  It never
executes a tool and never grants a blanket approval: execution still
goes through the registry/policy gate, which (in the integrated
build) consumes a per-action approval bound to the exact operation.
"""
from __future__ import annotations

import hashlib
import html
import importlib
import inspect
import json
import os
import re
import threading
import uuid
from collections import Counter
from datetime import date, datetime, timedelta, timezone

__all__ = [
    "InMemoryApprovalStore", "ApprovalError", "mask_secrets",
    "approvals_view", "approval_detail", "create_approval",
    "decide_approval", "llm_status_view", "verification_view",
    "ratelimit_view", "assessments_view", "intel_view",
    "remediation_view", "agent_monitoring_view", "enterprise_html",
    "BRAND",
]

# Modern Technical Academy palette: warm ivory / forest / burnt orange.
BRAND = {"ivory": "#FAF6EE", "forest": "#12261D", "orange": "#A63D0A",
         "orange_light": "#E08A4C", "ink": "#12261D", "muted": "#43544B"}

_SECRET_KEY_RE = re.compile(
    r"api[_-]?key|secret|password|passwd|credential|authorization|"
    r"access[_-]?token|refresh[_-]?token|private[_-]?key", re.IGNORECASE)
_KEY_VALUE_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|"
    r"AIza[A-Za-z0-9_-]{8,}|gsk_[A-Za-z0-9_-]{8,}|"
    r"gh[pousr]_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,})\b")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mask_secrets(value, depth=0):
    """Deep-copy with secret-looking keys/values masked. Never keys out."""
    if depth > 8:
        return "[truncated]"
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = str(key)
            if _SECRET_KEY_RE.search(name) and not re.search(
                    r"present|configured|set|masked|hint|last4", name, re.I):
                out[name] = "***masked***" if item else item
            else:
                out[name] = mask_secrets(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [mask_secrets(v, depth + 1) for v in value]
    if isinstance(value, str):
        return _KEY_VALUE_RE.sub("***masked***", value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return mask_secrets(str(value), depth + 1)


def _to_plain(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_to_plain(v) for v in value]
    if hasattr(value, "to_dict") and callable(value.to_dict):
        try:
            return _to_plain(value.to_dict())
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        return {k: _to_plain(v) for k, v in vars(value).items()
                if not k.startswith("_")}
    return str(value)


def _call_adaptive(func, *positional, **keyword):
    """Call a duck-typed store method with the args it accepts.

    Signature inspection (not try/except retry) so a decision method
    is never invoked twice.
    """
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return func(*positional)
    names = [p for p in params.values()
             if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    has_kwargs = any(p.kind == p.VAR_KEYWORD for p in params.values())
    args = positional[:len(names)] if names else ()
    filled = {p.name for p in names[:len(args)]}
    kwargs = {k: v for k, v in keyword.items()
              if k not in filled and (has_kwargs or k in params)}
    # Fill remaining named params from keywords positionally if needed.
    return func(*args, **kwargs)


def _discover(module_names, factory_names, instance_names=()):
    """Import-if-available discovery; returns (object, source) or (None, '')."""
    for module_name in module_names:
        try:
            module = importlib.import_module(module_name)
        except Exception:
            continue
        for name in instance_names:
            obj = getattr(module, name, None)
            if obj is not None and not inspect.isclass(obj):
                return obj, module_name
        for name in factory_names:
            func = getattr(module, name, None)
            if callable(func) and not inspect.isclass(func):
                try:
                    obj = func()
                except Exception:
                    continue
                if obj is not None:
                    return obj, module_name
    return None, ""


# ---------------------------------------------------------------------------
# Approvals: clean interface + in-memory fallback
# ---------------------------------------------------------------------------

class ApprovalError(ValueError):
    """Approval operation failed; ``status`` is the HTTP status to use."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class InMemoryApprovalStore:
    """Fallback approval store implementing the dashboard interface.

    Interface (what a real approvals store should provide):
    ``create(tool, target, params, risk, agent, assessment_id)``,
    ``list(status=None)``, ``get(id)``, ``approve(id, operator, note)``,
    ``reject(id, operator, note)``.  Decisions are single-transition:
    only a pending request can be approved/rejected (else 409), and
    expired requests cannot be approved.  Params are stored redacted
    plus a SHA-256 operation hash binding the exact request.
    """

    def __init__(self):
        self._items: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, tool, target="", params=None, risk="",
               agent="", assessment_id="", ttl_seconds=None,
               requested_by=""):
        tool = str(tool or "").strip()
        if not tool:
            raise ApprovalError("tool is required")
        params = dict(params or {})
        canonical = json.dumps(
            {"tool": tool, "target": str(target or ""), "params": params,
             "assessment_id": str(assessment_id or "")},
            sort_keys=True, default=str)
        expires = None
        if ttl_seconds is not None:
            try:
                ttl = float(ttl_seconds)
            except (TypeError, ValueError):
                raise ApprovalError("ttl_seconds must be a number")
            if ttl <= 0:
                raise ApprovalError("ttl_seconds must be positive")
            expires = (datetime.now(timezone.utc)
                       + timedelta(seconds=ttl)).isoformat(timespec="seconds")
        record = {
            "id": uuid.uuid4().hex[:16], "tool": tool,
            "target": str(target or ""),
            "params": mask_secrets(params),
            "operation_hash": hashlib.sha256(canonical.encode()).hexdigest(),
            "risk": str(risk or ""), "agent": str(agent or ""),
            "requested_by": str(requested_by or agent or ""),
            "assessment_id": str(assessment_id or ""),
            "status": "pending", "created_at": _now(),
            "expires_at": expires, "decided_by": None,
            "decided_at": None, "decision_note": "",
            "source": "dashboard_in_memory",
        }
        with self._lock:
            self._items[record["id"]] = record
        return dict(record)

    # Aliases other packs may use.
    request = create
    add = create

    def _expired(self, record) -> bool:
        return bool(record.get("expires_at")
                    and record["expires_at"] <= _now()
                    and record["status"] == "pending")

    def list(self, status=None):
        with self._lock:
            items = [dict(r) for r in self._items.values()]
        for item in items:
            if self._expired(item):
                item["status"] = "expired"
        if status:
            items = [i for i in items if i["status"] == status]
        items.sort(key=lambda i: i["created_at"])
        return items

    list_all = list

    def list_pending(self):
        return self.list(status="pending")

    def get(self, approval_id):
        with self._lock:
            record = self._items.get(str(approval_id))
            record = dict(record) if record else None
        if record and self._expired(record):
            record["status"] = "expired"
        return record

    def _decide(self, approval_id, decision, operator, note):
        operator = str(operator or "").strip()
        if not operator:
            raise ApprovalError("operator identity is required")
        with self._lock:
            record = self._items.get(str(approval_id))
            if record is None:
                raise ApprovalError("approval not found", status=404)
            if self._expired(record):
                record["status"] = "expired"
                raise ApprovalError("approval request has expired",
                                    status=409)
            if record["status"] != "pending":
                raise ApprovalError(
                    f"approval already {record['status']}", status=409)
            record["status"] = decision
            record["decided_by"] = operator[:200]
            record["decided_at"] = _now()
            record["decision_note"] = str(note or "")[:2000]
            return dict(record)

    def approve(self, approval_id, operator="", note=""):
        return self._decide(approval_id, "approved", operator, note)

    def reject(self, approval_id, operator="", note=""):
        return self._decide(approval_id, "rejected", operator, note)


def _cached_discovery(server, key, producer):
    cache = getattr(server, "_discovered_cache", None)
    if cache is None:
        cache = {}
        try:
            server._discovered_cache = cache
        except Exception:
            return producer()
    if key not in cache:
        cache[key] = producer()
    return cache[key]


def _approvals_store(server):
    store = getattr(server, "approvals_store", None)
    if store is not None:
        source = ("injected" if getattr(server, "_approvals_injected", True)
                  else "sentinel.core.approvals")
        return store, source
    return _cached_discovery(server, "approvals",
                             lambda: _discover_approvals(server))


def _discover_approvals(server):
    store, source = _discover(
        ("sentinel.core.approvals", "sentinel.approvals",
         "sentinel.core.approval", "sentinel.governance.approvals"),
        ("get_store", "default_store", "get_approval_store",
         "approval_store"),
        ("STORE", "store", "default"))
    if store is not None:
        return store, source
    fallback = getattr(server, "_fallback_approvals", None)
    if fallback is None:
        fallback = InMemoryApprovalStore()
        server._fallback_approvals = fallback
    return fallback, "dashboard_in_memory"


def _normalise_approval(record) -> dict:
    plain = _to_plain(record)
    if not isinstance(plain, dict):
        plain = {"value": plain}
    plain.setdefault("id", str(plain.get("approval_id") or ""))
    plain.setdefault("status", "pending")
    return mask_secrets(plain)


def approvals_view(server, status=None) -> dict:
    store, source = _approvals_store(server)
    items = None
    if status == "pending" and callable(getattr(store, "list_pending", None)):
        items = _call_adaptive(store.list_pending)
    if items is None:
        for name in ("list", "list_all", "all", "pending"):
            func = getattr(store, name, None)
            if callable(func):
                try:
                    items = _call_adaptive(func, status, status=status)
                except TypeError:
                    items = _call_adaptive(func)
                break
    if items is None:
        items = []
    normalised = [_normalise_approval(i) for i in items or []]
    if status:
        normalised = [i for i in normalised if i.get("status") == status]
    counts = Counter(i.get("status", "pending") for i in normalised)
    return {"approvals": normalised, "count": len(normalised),
            "pending": counts.get("pending", 0),
            "by_status": dict(counts), "source": source,
            "note": "Approving records an operator decision; execution "
                    "still requires the exact operation through the "
                    "policy gate."}


def approval_detail(server, approval_id):
    store, source = _approvals_store(server)
    record = None
    get = getattr(store, "get", None)
    if callable(get):
        record = _call_adaptive(get, approval_id)
    if record is None:
        for item in approvals_view(server)["approvals"]:
            if str(item.get("id")) == str(approval_id):
                record = item
                break
    if record is None:
        raise ApprovalError("approval not found", status=404)
    return {"approval": _normalise_approval(record), "source": source}


def create_approval(server, payload: dict) -> dict:
    store, source = _approvals_store(server)
    tool = payload.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        raise ApprovalError("tool is required")
    params = payload.get("params") or {}
    if not isinstance(params, dict):
        raise ApprovalError("params must be an object")
    create = None
    for name in ("create", "request", "add", "request_approval"):
        if callable(getattr(store, name, None)):
            create = getattr(store, name)
            break
    if create is None:
        raise ApprovalError("approvals store does not accept new "
                            "requests via the dashboard", status=501)
    record = _call_adaptive(
        create, tool, str(payload.get("target") or ""), params,
        tool=tool, target=str(payload.get("target") or ""),
        params=params, risk=str(payload.get("risk") or ""),
        agent=str(payload.get("agent") or ""),
        assessment_id=str(payload.get("assessment_id") or ""),
        ttl_seconds=payload.get("ttl_seconds"),
        requested_by=str(payload.get("requested_by")
                         or payload.get("agent") or ""))
    return {"approval": _normalise_approval(record), "source": source}


def decide_approval(server, approval_id, decision, operator, note=""):
    if decision not in ("approve", "reject"):
        raise ApprovalError("decision must be approve or reject")
    store, source = _approvals_store(server)
    func = getattr(store, decision, None)
    if not callable(func) and callable(getattr(store, "decide", None)):
        record = _call_adaptive(
            store.decide, approval_id, decision == "approve",
            operator=operator, note=note,
            approved=decision == "approve", decision=decision)
    elif callable(func):
        try:
            record = _call_adaptive(func, approval_id, operator, note,
                                    operator=operator, note=note)
        except ApprovalError:
            raise
        except Exception as exc:
            message = str(exc)
            status = 404 if "not found" in message.lower() else 409 \
                if "already" in message.lower() \
                or "expired" in message.lower() else 400
            raise ApprovalError(message or "decision failed",
                                status=status)
    else:
        raise ApprovalError("approvals store does not support "
                            "dashboard decisions", status=501)
    if record is None:  # store mutated in place; re-read
        record = approval_detail(server, approval_id)["approval"]
    # Audit the operator decision (never the params/secrets).
    try:
        server.store.audit(
            f"approval_{decision}", str(approval_id), "", True,
            f"operator={operator}" + (f" note={note}" if note else ""))
    except Exception:
        pass
    if hasattr(server, "record_event"):
        server.record_event(f"approval_{decision}", agent="dashboard",
                            message=f"{approval_id} {decision}d by "
                                    f"{operator}")
    return {"approval": _normalise_approval(record), "source": source,
            "decision": "approved" if decision == "approve" else "rejected"}


# ---------------------------------------------------------------------------
# LLM provider status (masked)
# ---------------------------------------------------------------------------

_LLM_ENV = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "groq": ("GROQ_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
    "ollama": ("OLLAMA_HOST", "OLLAMA_BASE_URL"),
    "custom": ("SENTINEL_LLM_CUSTOM_API_KEY", "SENTINEL_LLM_CUSTOM_BASE_URL"),
}


def llm_status_view(server) -> dict:
    provider = getattr(server, "llm_provider", None)
    if provider is not None:
        data = provider
        for name in ("provider_status", "status", "list_providers",
                     "get_status", "snapshot", "usage", "public_status"):
            func = getattr(provider, name, None)
            if callable(func):
                try:
                    data = _call_adaptive(func)
                    break
                except Exception:
                    data = {"error": "provider status unavailable"}
                    break
        plain = mask_secrets(_to_plain(data))
        if isinstance(plain, list):
            plain = {"providers": plain}
        if isinstance(plain, dict):
            plain.setdefault("source", "injected")
            plain["keys_exposed"] = False
            return plain
        return {"providers": plain, "source": "injected",
                "keys_exposed": False}
    # Integrated LLM pack: masked public status + provider catalog.
    try:
        llm_module = importlib.import_module("sentinel.llm")
        config = llm_module.load_llm_config()
        status = config.public_status()
        status["providers"] = config.provider_catalog()
        status["source"] = "sentinel.llm"
        status["keys_exposed"] = False
        return mask_secrets(status)
    except Exception:
        pass
    # Env-presence fallback: configured booleans only, never values.
    providers = []
    for name, env_vars in _LLM_ENV.items():
        configured = any(bool(os.environ.get(var)) for var in env_vars)
        providers.append({
            "provider": name, "configured": configured,
            "credential_present": configured if name != "ollama" else None,
            "env_vars": list(env_vars), "status": "configured"
            if configured else "not_configured"})
    return {"providers": providers, "source": "environment_presence",
            "keys_exposed": False,
            "note": "Presence only; credential values are never shown. "
                    "MCP-only mode works without any provider."}


# ---------------------------------------------------------------------------
# Tool verification status
# ---------------------------------------------------------------------------

def verification_view(server) -> dict:
    store = getattr(server, "verification_store", None)
    if store is None:
        store, source = _cached_discovery(
            server, "verification", lambda: _discover(
            ("sentinel.core.verification", "sentinel.verification",
             "sentinel.core.verify_tools", "sentinel.verify"),
            ("verification_status", "status", "tool_verification",
             "matrix", "get_store", "default_store"),
            ("STORE", "store", "MATRIX")))
    else:
        source = "injected"
    if store is not None:
        data = store
        if not isinstance(store, (dict, list)):
            for name in ("verification_status", "status", "matrix",
                         "latest", "load", "list", "all", "snapshot"):
                func = getattr(store, name, None)
                if callable(func):
                    try:
                        data = _call_adaptive(func)
                    except Exception:
                        data = {"error": "verification status unavailable"}
                    break
        plain = mask_secrets(_to_plain(data))
        if isinstance(plain, dict) and plain and all(
                isinstance(v, dict) for v in plain.values()) and \
                "tools" not in plain and "source" not in plain:
            # VerificationStore.latest(): {tool: record}
            plain = {"tools": [dict(v, tool=k) for k, v in
                               sorted(plain.items())]}
        if isinstance(plain, dict) and isinstance(plain.get("tools"), list):
            counts = Counter(str(i.get("status")
                                 or i.get("verification_level") or "unknown")
                             for i in plain["tools"]
                             if isinstance(i, dict))
            plain.setdefault("count", len(plain["tools"]))
            plain.setdefault("by_level", dict(counts))
            plain.setdefault("source", source)
            return plain
        if isinstance(plain, list):
            counts = Counter(str(i.get("verification_level")
                                 or i.get("level") or i.get("status")
                                 or "unknown")
                             for i in plain if isinstance(i, dict))
            return {"tools": plain, "count": len(plain),
                    "by_level": dict(counts), "source": source}
        if isinstance(plain, dict):
            plain.setdefault("source", source)
            return plain
    # Honest fallback: registry capability only.  Nothing is labelled
    # fixture- or real-binary-verified without a verification record.
    tools = []
    try:
        caps = server.registry.capabilities()
    except Exception:
        caps = []
    for cap in caps:
        tools.append({
            "tool": cap.get("name"), "kind": cap.get("kind"),
            "binary": cap.get("binary"),
            "available": bool(cap.get("available")),
            "implemented": True,
            "verification_level": "not_recorded",
            "real_binary_verified": False})
    return {"tools": tools, "count": len(tools),
            "by_level": {"not_recorded": len(tools)},
            "available": sum(1 for t in tools if t["available"]),
            "source": "registry_capabilities",
            "note": "No verification records available; tools are not "
                    "labelled fixture- or real-binary-verified."}


# ---------------------------------------------------------------------------
# Rate-limit / budget monitoring
# ---------------------------------------------------------------------------

def ratelimit_view(server) -> dict:
    limiter = getattr(server, "rate_limiter", None)
    source = "injected" if limiter is not None else ""
    if limiter is None:
        limiter, source = _cached_discovery(
            server, "ratelimit", lambda: _discover(
            ("sentinel.core.ratelimit_service", "sentinel.ratelimit",
             "sentinel.core.rate_limit", "sentinel.governance.ratelimit",
             "sentinel.core.ratelimit"),
            ("get_service", "default_service", "status", "get_limiter"),
            ("SERVICE", "service", "LIMITER")))
    view: dict = {"source": source or "not_configured"}
    if limiter is not None:
        data = None
        for name in ("status", "snapshot", "stats", "usage"):
            func = getattr(limiter, name, None)
            if callable(func):
                try:
                    data = _call_adaptive(func)
                    break
                except Exception:
                    data = None
        if data is not None:
            plain = mask_secrets(_to_plain(data))
            if isinstance(plain, dict):
                config = plain.get("config") or {}
                if "per_target_per_minute" not in plain and \
                        isinstance(config, dict):
                    plain["per_target_per_minute"] = config.get(
                        "per_target_per_minute")
                plain.pop("db_path", None)  # local path, not needed
            view["rate_limit"] = plain
        else:
            per_minute = getattr(limiter, "per_target_per_minute", None)
            targets = sorted({f.target for f in server.store.findings()
                              if f.target})[:50]
            remaining = {}
            if callable(getattr(limiter, "remaining", None)):
                for target in targets:
                    try:
                        remaining[target] = round(
                            float(limiter.remaining(target)), 2)
                    except Exception:
                        pass
            view["rate_limit"] = {
                "per_target_per_minute": per_minute,
                "targets_tracked": len(remaining),
                "remaining_by_target": remaining}
    else:
        view["rate_limit"] = None
        view["note"] = ("No rate-limit service attached to the "
                        "dashboard; policy wiring is reported by the "
                        "integrated build.")
    budget = getattr(server, "budget", None)
    context = getattr(server, "shared_context", None)
    if budget is None and context is not None:
        budget = getattr(context, "budget", None)
    if budget is not None:
        snapshot = getattr(budget, "snapshot", None)
        view["budget"] = mask_secrets(_to_plain(
            snapshot() if callable(snapshot) else budget))
    else:
        view["budget"] = None
    audit = server.store.audit_log()
    view["audit"] = {
        "total": len(audit),
        "ok": sum(1 for e in audit if e.get("ok")),
        "failed": sum(1 for e in audit if not e.get("ok")),
        "by_tool": dict(Counter(e.get("tool") or "" for e in audit)),
    }
    return view


# ---------------------------------------------------------------------------
# Assessment history / intel / remediation / agent monitoring
# ---------------------------------------------------------------------------

def assessments_view(server) -> dict:
    progress = server.progress_snapshot()
    audit = server.store.audit_log()
    findings = server.store.findings()
    by_day = Counter((f.created_at or "")[:10] for f in findings)
    return {
        "runs": progress["runs"], "total_runs": progress["total_runs"],
        "active_runs": progress["active_runs"],
        "state": progress["state"],
        "findings_total": len(findings),
        "findings_by_day": dict(sorted(by_day.items())),
        "audit_total": len(audit),
        "recent_audit": audit[-50:],
        "recent_events": progress["recent_events"],
    }


def intel_view(server) -> dict:
    findings = server.store.findings()
    engine = getattr(server, "intel_engine", None)
    enriched = None
    if engine is not None:
        enrich = getattr(engine, "enrich", None) or (
            engine if callable(engine) else None)
        if enrich is not None:
            try:
                result = enrich(findings)
                enriched = mask_secrets(_to_plain(result))
            except Exception:
                enriched = None
    items, cves, cwes = [], Counter(), Counter()
    kev = 0
    for finding in findings:
        text = " ".join([finding.title, finding.description or "",
                         finding.evidence or ""])
        found_cves = sorted({c.upper() for c in _CVE_RE.findall(text)})
        found_cwes = sorted({c.upper() for c in _CWE_RE.findall(text)})
        for cve in found_cves:
            cves[cve] += 1
        for cwe in found_cwes:
            cwes[cwe] += 1
        is_kev = bool(re.search(r"known exploited|\bkev\b", text, re.I))
        kev += 1 if is_kev else 0
        if found_cves or found_cwes or is_kev:
            record = server.finding_status.get(finding.id, {})
            items.append({
                "finding_id": finding.id, "tool": finding.tool,
                "target": finding.target, "title": finding.title,
                "severity": finding.severity.value,
                "cve_ids": found_cves, "cwe_ids": found_cwes,
                "kev": is_kev,
                "status": record.get("status", "open")})
    items.sort(key=lambda i: (_SEVERITIES.index(i["severity"]),
                              not i["kev"], i["title"].lower()))
    return {"items": items, "count": len(items),
            "cves": dict(cves.most_common()), "cwes": dict(cwes.most_common()),
            "kev_findings": kev, "enriched": enriched,
            "source": "intel_engine" if enriched is not None
                      else "offline_extraction",
            "note": "Offline extraction from stored findings; no "
                    "network lookup is performed by this view."}


def remediation_view(server) -> dict:
    today = date.today()
    items = []
    for finding in server.store.findings():
        record = server.finding_status.get(finding.id, {})
        status = record.get("status", "open")
        due = record.get("due_date") or None
        overdue = False
        if due and status not in ("resolved", "false_positive",
                                  "accepted_risk"):
            try:
                overdue = date.fromisoformat(str(due)[:10]) < today
            except ValueError:
                overdue = False
        items.append({
            "finding_id": finding.id, "tool": finding.tool,
            "target": finding.target, "title": finding.title,
            "severity": finding.severity.value, "status": status,
            "owner": record.get("owner", ""), "due_date": due,
            "note": record.get("note", ""),
            "updated_at": record.get("updated_at"),
            "overdue": overdue,
            "created_at": finding.created_at})
    items.sort(key=lambda i: (not i["overdue"],
                              _SEVERITIES.index(i["severity"]),
                              i["due_date"] or "9999", i["title"].lower()))
    open_items = [i for i in items if i["status"] not in
                  ("resolved", "false_positive", "accepted_risk")]
    return {
        "items": items, "count": len(items),
        "open": len(open_items),
        "overdue": sum(1 for i in items if i["overdue"]),
        "unassigned_open": sum(1 for i in open_items if not i["owner"]),
        "by_status": dict(Counter(i["status"] for i in items)),
        "by_severity_open": dict(Counter(i["severity"]
                                         for i in open_items)),
        "by_owner_open": dict(Counter(i["owner"] or "(unassigned)"
                                      for i in open_items)),
    }


def agent_monitoring_view(server) -> dict:
    snapshot = server.agent_snapshot()
    specialists = []
    try:
        from sentinel.agents.specialists import SPECIALISTS
        specialists = [d.to_dict() for d in SPECIALISTS.values()]
    except Exception:
        specialists = []
    context = getattr(server, "shared_context", None)
    shared = None
    if context is not None:
        try:
            snap = context.snapshot()
            shared = {
                "assessment_id": snap.get("assessment_id"),
                "objective": snap.get("objective"),
                "target": snap.get("target"),
                "agents": snap.get("agents"),
                "task_summary": snap.get("task_summary"),
                "budget": snap.get("budget"),
                "history": snap.get("history"),
                "messages": len(snap.get("messages") or []),
                "findings": len(snap.get("findings") or []),
                "correlations": snap.get("correlations"),
            }
        except Exception:
            shared = {"error": "shared context snapshot unavailable"}
    progress = server.progress_snapshot()
    return {**snapshot, "specialists": specialists,
            "runs": progress["runs"], "state": progress["state"],
            "shared_context": shared}


# ---------------------------------------------------------------------------
# Enterprise HTML page (ivory / forest / burnt orange; no purple)
# ---------------------------------------------------------------------------

def _table(headers, rows) -> str:
    esc = html.escape
    head = "".join(f"<th>{esc(str(h))}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{esc(str(c))}</td>" for c in row) + "</tr>"
        for row in rows)
    if not rows:
        body = (f'<tr><td colspan="{len(headers)}">Nothing recorded yet.'
                f"</td></tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def enterprise_html(server) -> str:
    esc = html.escape
    token_q = esc(server.token, quote=True)
    approvals = approvals_view(server)
    llm = llm_status_view(server)
    verification = verification_view(server)
    ratelimit = ratelimit_view(server)
    remediation = remediation_view(server)
    intel = intel_view(server)
    agents = agent_monitoring_view(server)
    assessments = assessments_view(server)

    approval_rows = [[a.get("id", ""), a.get("tool", ""),
                      a.get("target", ""), a.get("status", ""),
                      a.get("agent", ""), a.get("created_at", "")]
                     for a in approvals["approvals"][:50]]
    provider_rows = []
    for provider in llm.get("providers") or []:
        if isinstance(provider, dict):
            provider_rows.append([
                provider.get("provider") or provider.get("name") or "",
                provider.get("status") or provider.get("configured") or "",
                provider.get("model") or "",
                "masked" if provider.get("configured") else ""])
    verification_rows = [[t.get("tool", ""), t.get("kind", ""),
                          "available" if t.get("available") else "missing",
                          t.get("verification_level")
                          or t.get("level") or t.get("status") or ""]
                         for t in (verification.get("tools") or [])[:60]]
    remediation_rows = [[i["severity"], i["title"], i["target"],
                         i["status"], i["owner"] or "(unassigned)",
                         i["due_date"] or "",
                         "OVERDUE" if i["overdue"] else ""]
                        for i in remediation["items"][:50]]
    intel_rows = [[i["severity"], ", ".join(i["cve_ids"]),
                   ", ".join(i["cwe_ids"]), "KEV" if i["kev"] else "",
                   i["title"], i["target"]] for i in intel["items"][:50]]
    agent_rows = [[a["agent"], a["events"]] for a in agents["agents"]]
    run_rows = [[r.get("run_id", ""), r.get("state", ""),
                 r.get("agent", ""), r.get("target", ""),
                 r.get("percent") if r.get("percent") is not None else ""]
                for r in assessments["runs"]]

    def api_link(path, label):
        return f'<a href="{path}?token={token_q}">{esc(label)}</a>'

    links = " &middot; ".join([
        api_link("/api/approvals", "approvals"),
        api_link("/api/llm/providers", "LLM providers"),
        api_link("/api/verification", "verification"),
        api_link("/api/ratelimit", "rate limit / budget"),
        api_link("/api/assessments", "assessments"),
        api_link("/api/intel", "vuln intel"),
        api_link("/api/remediation", "remediation"),
        api_link("/api/agents/monitoring", "agent monitoring"),
        api_link("/api/audit", "audit"),
        api_link("/api/assets", "assets"),
        api_link("/api/compare", "compare"),
    ])
    budget = ratelimit.get("budget")
    budget_line = esc(json.dumps(budget)) if budget else "not attached"
    rate_line = esc(json.dumps(ratelimit.get("rate_limit"))) \
        if ratelimit.get("rate_limit") else "not attached"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>N0PERM SENTINEL Enterprise</title>
<style>
body{{background:{BRAND['ivory']};color:{BRAND['forest']};
 font-family:Georgia,serif;margin:0;padding:2rem 1rem;line-height:1.55}}
main{{max-width:68rem;margin:0 auto}}
header{{background:{BRAND['forest']};color:{BRAND['ivory']};
 border-radius:8px;padding:1.5rem 2rem}}
header h1{{margin:0 0 .25rem;font-size:1.6rem;letter-spacing:.04em}}
header .accent{{color:{BRAND['orange_light']}}}
header p{{margin:.15rem 0;color:#D8D2C4}}
h2{{border-bottom:2px solid {BRAND['orange']};padding-bottom:.3rem;
 margin-top:2rem}}
table{{border-collapse:collapse;width:100%;background:#FFFFFF;
 border:1px solid #DDD6C2;font-size:.9rem}}
th{{background:{BRAND['forest']};color:{BRAND['ivory']};text-align:left;
 padding:.45rem .6rem}}
td{{border-top:1px solid #E7E0CC;padding:.4rem .6rem;vertical-align:top}}
a{{color:{BRAND['orange']}}}
.meta{{color:{BRAND['muted']};font-size:.9rem}}
code{{font-family:ui-monospace,monospace;font-size:.85rem}}
</style>
</head>
<body>
<main>
<header>
<h1>N0PERM <span class="accent">SENTINEL</span> Enterprise</h1>
<p>Approvals, agents, LLM providers, verification, budgets,
remediation and vulnerability intelligence.</p>
<p>{approvals['pending']} pending approval(s) &middot;
{remediation['open']} open finding(s), {remediation['overdue']} overdue
&middot; {intel['count']} intel-linked finding(s)</p>
</header>
<p class="meta">JSON views: {links}</p>

<h2>Approval management</h2>
<p class="meta">Source: {esc(str(approvals['source']))}. Approving records
an operator decision; execution still requires the exact operation
through the policy gate. Decide via
<code>POST /api/approvals/&lt;id&gt;/approve|reject</code>.</p>
{_table(["ID", "Tool", "Target", "Status", "Agent", "Created"], approval_rows)}

<h2>Agent monitoring</h2>
{_table(["Agent", "Events"], agent_rows)}
<p class="meta">{len(agents['specialists'])} specialists registered;
assessment state: {esc(str(agents['state']))}.</p>

<h2>Assessment history</h2>
{_table(["Run", "State", "Agent", "Target", "Percent"], run_rows)}

<h2>LLM providers (masked)</h2>
<p class="meta">Credential values are never shown.</p>
{_table(["Provider", "Status", "Model", "Credential"], provider_rows)}

<h2>Tool verification</h2>
<p class="meta">Source: {esc(str(verification.get('source')))}.
{esc(str(verification.get('note') or ''))}</p>
{_table(["Tool", "Kind", "Binary", "Verification level"], verification_rows)}

<h2>Rate limit / budget monitoring</h2>
<p class="meta">Rate limit: <code>{rate_line}</code></p>
<p class="meta">Budget: <code>{budget_line}</code></p>

<h2>Vulnerability intelligence</h2>
{_table(["Severity", "CVE", "CWE", "KEV", "Title", "Target"], intel_rows)}

<h2>Remediation tracking</h2>
{_table(["Severity", "Title", "Target", "Status", "Owner", "Due", ""],
        remediation_rows)}
</main>
</body>
</html>
"""
