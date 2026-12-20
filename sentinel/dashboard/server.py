"""Local web dashboard for N0PERM SENTINEL (stdlib ``http.server`` only).

Security model
--------------
* Binds ``127.0.0.1`` by default; a different host must be passed
  explicitly by the operator.
* Every route requires a token: ``?token=...`` or the
  ``X-Sentinel-Token`` header, compared in constant time. A token is
  generated when none is supplied and exposed as ``server.token`` so the
  operator (who started the process) can open the printed URL.
* Tool/workflow execution goes through the registry with the configured
  scope, so out-of-scope network targets are refused exactly as on the
  CLI -- the dashboard adds no bypass.
* No static file serving at all (exact route matching only), so there is
  no directory-traversal surface. JSON bodies are size-capped, unknown
  paths 404, wrong methods 405, and every response carries CSP /
  nosniff / frame-deny / no-store headers. Request logging is disabled
  so the query-string token never lands in a log file.

Routes
------
GET  /                        catalogue HTML (tools, workflows, run form)
GET  /api/tools               {"tools": [...], "count": n}
GET  /api/capabilities        {"capabilities": [...], "summary": {...}}
POST /api/run                 {"tool": name, "params": {...}} -> ToolResult
                              (403 when refused as out of scope, 404 for an
                              unknown tool, 400 for invalid params)
POST /api/workflow            {"name": workflow, "target": target}
GET  /api/findings            {"findings": [...], "summary": {...}}
                              (optional ?severity= / ?target= filters)
GET  /api/report?format=json|md|html|sarif|csv|pdf|consultancy|
                              consultancy-html|consultancy-csv  download
GET  /api/summary             counts + executive summary text
GET  /api/progress            assessment run state (in-memory registry)
GET  /api/agents              agent activity log + per-agent summary
GET  /api/history             execution history (store audit + runs)
GET  /api/risk                severity/risk overview + top findings
GET  /api/assets              asset inventory grouped from findings
GET  /api/compare             compare finding sets (see below)
GET  /api/findings/<id>       one finding incl. evidence + lifecycle status
POST /api/findings/<id>/status {"status": enum, "note": str} lifecycle update
GET  /api/audit               store audit log (?limit=&tool=)
GET  /api/health/tools        capability/health summary (registry + any
                              importable health module, duck-typed)
GET  /api/config              assessment config / scope summary (no secrets)
GET  /api/events              SSE stream (text/event-stream): initial
                              progress snapshot, recorded events, heartbeats.
                              ?once=1 sends snapshot+heartbeat then closes
                              (testable); ?heartbeat=<s>&duration=<s> bound
                              a live stream.
POST /api/snapshots           {"label": str} snapshot current findings
GET  /enterprise              enterprise HTML (approvals/agents/LLM/...)
GET  /api/approvals           approval requests (?status=pending|...)
POST /api/approvals           create a pending approval request
GET  /api/approvals/<id>      one approval request
POST /api/approvals/<id>/approve|reject {"operator": str, "note": str}
GET  /api/llm/providers       LLM provider status (masked, never keys)
GET  /api/verification        tool verification status
GET  /api/ratelimit           rate-limit / budget monitoring
GET  /api/assessments         assessment history (runs/audit/findings)
GET  /api/intel               vulnerability-intelligence view (offline)
GET  /api/remediation         remediation tracking (owner/due/overdue)
POST /api/remediation/<id>    update status/owner/due_date/note
POST /api/findings/bulk-status {"ids": [...], "status": enum}
GET  /api/agents/monitoring   agent monitoring + specialists + shared ctx

Enterprise wiring (``sentinel.dashboard.enterprise``) is defensive:
injected approvals/LLM/verification/rate-limit objects win, parallel
packs' modules are imported if available, and clean local fallbacks
keep every view working standalone.  There is no global env approval:
intrusive execution is denied unless the policy gate consumes a
per-action approval (integrated build) -- approving in the dashboard
records an operator decision and never executes a tool itself.

Compare design (``GET /api/compare``): either ``?a=<label>&b=<label>``
naming snapshots taken via ``POST /api/snapshots`` (``b=current`` compares
against the live store), or ``?split=<ISO timestamp>`` comparing findings
recorded at/before the split (baseline) with those after it (current).
With neither, 400 explains the options and lists available snapshots.

Run-state wiring for the coordinator/orchestrator: call
``server.record_event("progress", run_id=..., percent=..., agent=...,
message=...)`` (also ``start_run``/``update_progress``/``finish_run``/
``snapshot_findings``); events feed /api/progress, /api/agents and the
/api/events SSE stream. Finding lifecycle status is in-memory on the
server (the shared store schema is unchanged) and each change is also
written to the store audit log.
"""
from __future__ import annotations

import html
import hmac
import importlib
import json
import re
import secrets
import threading
import time
import uuid
from collections import Counter, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from sentinel.core.context import ExecutionContext
from sentinel.core.scope import Scope
from sentinel.core.store import EvidenceStore
from sentinel.reporting import render_html, render_json, render_markdown
from sentinel.reporting.extra import (executive_summary, render_csv,
                                      render_pdf, render_sarif)
from sentinel.reporting.consultancy import (affected_assets,
                                            assessment_comparison,
                                            render_consultancy_csv,
                                            render_consultancy_html,
                                            render_consultancy_markdown,
                                            risk_score)
from sentinel.dashboard import enterprise as _enterprise
from sentinel.workflows import WORKFLOWS, run_workflow

__all__ = ["make_server", "serve", "DashboardServer", "MAX_BODY_BYTES",
           "FINDING_STATUSES"]

MAX_BODY_BYTES = 64 * 1024

_REPORT_FORMATS = {
    "json": ("application/json", "sentinel-report.json"),
    "md": ("text/markdown; charset=utf-8", "sentinel-report.md"),
    "html": ("text/html; charset=utf-8", "sentinel-report.html"),
    "sarif": ("application/sarif+json", "sentinel-report.sarif"),
    "csv": ("text/csv; charset=utf-8", "sentinel-report.csv"),
    "pdf": ("application/pdf", "sentinel-report.pdf"),
    "consultancy": ("text/markdown; charset=utf-8",
                    "sentinel-consultancy-report.md"),
    "consultancy-html": ("text/html; charset=utf-8",
                         "sentinel-consultancy-report.html"),
    "consultancy-csv": ("text/csv; charset=utf-8",
                        "sentinel-risk-register.csv"),
}

_GET_ROUTES = {"/", "/api/tools", "/api/capabilities", "/api/findings",
               "/api/report", "/api/summary", "/api/progress", "/api/agents",
               "/api/history", "/api/risk", "/api/assets", "/api/compare",
               "/api/audit", "/api/health/tools", "/api/config",
               "/api/events", "/api/snapshots",
               "/enterprise", "/api/approvals", "/api/llm/providers",
               "/api/llm/status", "/api/verification",
               "/api/tools/verification", "/api/ratelimit", "/api/budgets",
               "/api/assessments", "/api/intel", "/api/vuln-intel",
               "/api/remediation", "/api/agents/monitoring"}
_POST_ROUTES = {"/api/run", "/api/workflow", "/api/snapshots",
                "/api/approvals", "/api/findings/bulk-status"}
_APPROVAL_RE = re.compile(r"^/api/approvals/([^/]+)(/(approve|reject))?$")
_REMEDIATION_RE = re.compile(r"^/api/remediation/([^/]+)$")

FINDING_STATUSES = ("open", "triaged", "in_progress", "resolved",
                    "accepted_risk", "false_positive")
_FINDING_RE = re.compile(r"^/api/findings/([^/]+)(/status)?$")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_MAX_EVENTS = 500


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalise_status(value):
    if not isinstance(value, str):
        return None
    status = value.strip().lower().replace("-", "_").replace(" ", "_")
    return status if status in FINDING_STATUSES else None


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, registry, scope, store, token,
                 approvals_store=None, llm_provider=None,
                 verification_store=None, rate_limiter=None, budget=None,
                 intel_engine=None, shared_context=None, operator=""):
        self.registry = registry
        self.scope = scope
        self.store = store
        self.token = token
        # Enterprise integrations (all optional/defensive).
        self._approvals_injected = approvals_store is not None
        if approvals_store is None:
            # Persistent per-action approvals (Pack A), co-located in
            # the evidence DB when it is a file. Lazy: no file is
            # created until an intrusive op / approvals view needs it.
            from sentinel.core.approvals import open_approval_store
            db_path = getattr(store, "path", None)
            approvals_store = open_approval_store(
                db_path if db_path and db_path != ":memory:" else None,
                audit_sink=store)
        self.approvals_store = approvals_store
        self.llm_provider = llm_provider
        self.verification_store = verification_store
        # one shared persistent rate-limit service for
        # every dashboard execution context (never unlimited).
        if rate_limiter is None:
            from sentinel.core.ratelimit import (config_from_dict,
                                                 default_service)
            rate_limiter = default_service(
                persistent=True,
                base_config=config_from_dict(
                    getattr(scope, "rate_limits", None)))
        self.rate_limiter = rate_limiter
        self.budget = budget
        self.intel_engine = intel_engine
        self.shared_context = shared_context
        self.operator = str(operator or "")
        self._fallback_approvals = _enterprise.InMemoryApprovalStore()
        self.engagement = getattr(scope, "engagement", "") or ""
        # In-memory run-state registry (Phase 6): bounded event/agent
        # logs, run records, finding lifecycle, compare snapshots.
        self._state_lock = threading.Lock()
        self._events_cond = threading.Condition(self._state_lock)
        self._events = deque(maxlen=_MAX_EVENTS)
        self._agent_activity = deque(maxlen=_MAX_EVENTS)
        self._runs = {}
        self._event_seq = 0
        self.finding_status = {}
        self._snapshots = {}
        super().__init__(address, _Handler)

    # -- run-state registry (coordinator/orchestrator wiring) -----------

    def record_event(self, event="event", **data) -> dict:
        """Record a progress/agent event; feeds progress/agents/SSE.

        Accepts ``record_event("progress", run_id=..., percent=...,
        agent=..., message=...)`` or ``record_event({...})``. Recognised
        fields: run_id, agent, tool, target, percent/progress, message,
        status/state; anything else JSON-able is kept under ``data``.
        Event types ``run_started``/``run_finished`` also maintain the
        run record (see :meth:`start_run`/:meth:`finish_run`).
        """
        if isinstance(event, dict):
            data = {**event, **data}
            event = data.pop("event", data.pop("type", "event"))
        with self._events_cond:
            self._event_seq += 1
            entry = {
                "seq": self._event_seq, "ts": _now_iso(),
                "event": str(event),
                "run_id": str(data.get("run_id") or ""),
                "agent": str(data.get("agent") or ""),
                "tool": str(data.get("tool") or ""),
                "target": str(data.get("target") or ""),
                "message": str(data.get("message") or ""),
            }
            percent = data.get("percent", data.get("progress"))
            if percent is not None:
                try:
                    entry["percent"] = max(0.0, min(100.0, float(percent)))
                except (TypeError, ValueError):
                    pass
            extra = {k: v for k, v in data.items() if k not in
                     ("run_id", "agent", "tool", "target", "message",
                      "percent", "progress")
                     and isinstance(v, (str, int, float, bool, type(None)))}
            if extra:
                entry["data"] = extra
            self._events.append(entry)
            if entry["agent"] or entry["event"].startswith("agent"):
                self._agent_activity.append(entry)
            run_id = entry["run_id"]
            if run_id:
                run = self._runs.setdefault(run_id, {
                    "run_id": run_id, "state": "running",
                    "started_at": entry["ts"], "finished_at": None,
                    "percent": None, "label": "", "target": "",
                    "agent": "", "message": "", "events": 0})
                run["events"] += 1
                run["updated_at"] = entry["ts"]
                for key in ("target", "agent", "message"):
                    if entry[key]:
                        run[key] = entry[key]
                if "percent" in entry:
                    run["percent"] = entry["percent"]
                if entry["event"] in ("run_started", "started"):
                    run["state"] = "running"
                    run["started_at"] = entry["ts"]
                elif entry["event"] in ("run_finished", "finished",
                                        "run_failed", "failed"):
                    run["state"] = ("failed" if "fail" in entry["event"]
                                    else "finished")
                    run["finished_at"] = entry["ts"]
                    if run["state"] == "finished" and run["percent"] is None:
                        run["percent"] = 100.0
            self._events_cond.notify_all()
            return dict(entry)

    def start_run(self, run_id=None, label="", target="", agent="",
                  message="", **extra) -> str:
        run_id = str(run_id or uuid.uuid4().hex[:12])
        self.record_event("run_started", run_id=run_id, target=target,
                          agent=agent, message=message or label,
                          label=str(label or ""), **extra)
        with self._state_lock:
            if label:
                self._runs[run_id]["label"] = str(label)
        return run_id

    def update_progress(self, run_id, percent=None, message="",
                        agent="", tool="") -> dict:
        return self.record_event("progress", run_id=run_id,
                                 percent=percent, message=message,
                                 agent=agent, tool=tool)

    def finish_run(self, run_id, ok=True, message="") -> dict:
        return self.record_event("run_finished" if ok else "run_failed",
                                 run_id=run_id, message=message,
                                 percent=100.0 if ok else None)

    def progress_snapshot(self) -> dict:
        with self._state_lock:
            runs = [dict(r) for r in self._runs.values()]
            events = [dict(e) for e in list(self._events)[-50:]]
        runs.sort(key=lambda r: r.get("started_at") or "")
        active = [r for r in runs if r["state"] == "running"]
        percents = [r["percent"] for r in runs if r["percent"] is not None]
        return {
            "state": "running" if active else
                     ("finished" if runs else "idle"),
            "active_runs": len(active), "total_runs": len(runs),
            "percent": (sum(percents) / len(percents)) if percents else None,
            "runs": runs, "recent_events": events,
        }

    def agent_snapshot(self) -> dict:
        with self._state_lock:
            activity = [dict(e) for e in self._agent_activity]
        by_agent = Counter(e["agent"] or "(unnamed)" for e in activity)
        return {"agents": [{"agent": name, "events": count}
                           for name, count in sorted(by_agent.items())],
                "activity": activity, "count": len(activity)}

    def snapshot_findings(self, label) -> dict:
        """Snapshot current store findings under ``label`` for /api/compare."""
        label = str(label or "").strip()
        if not label or len(label) > 100:
            raise ValueError("label is required (max 100 chars)")
        findings = [f.to_dict() for f in self.store.findings()]
        with self._state_lock:
            self._snapshots[label] = {"label": label, "taken_at": _now_iso(),
                                      "findings": findings}
        self.record_event("snapshot", message=f"snapshot {label!r} taken",
                          label=label)
        return {"label": label, "taken_at": self._snapshots[label]["taken_at"],
                "count": len(findings)}

    def context(self, approval_id=None) -> ExecutionContext:
        """A fresh execution context sharing this server's scope/store.

        No global/env approval: intrusive tools need a consumed
        per-action approval from the persistent approvals store
        (present ``approval_id`` for the exact operation, else a
        pending approval is created). A foreign injected approvals
        store supplying its own ``approval_callback`` keeps that
        contract instead. ``SENTINEL_APPROVE_INTRUSIVE`` is ignored
        with a warning.
        """
        from sentinel.core.approvals import (ApprovalStore,
                                             warn_if_global_approval_env)
        warn_if_global_approval_env()
        if isinstance(self.approvals_store, ApprovalStore):
            return ExecutionContext(
                scope=self.scope, store=self.store,
                require_approval=True, approval_callback=None,
                rate_limiter=self.rate_limiter,
                approval_store=self.approvals_store,
                approval_id=str(approval_id) if approval_id else None,
                assessment_id=self.engagement,
                requesting_agent="dashboard")
        callback = None
        store = self.approvals_store
        if store is not None:
            candidate = getattr(store, "approval_callback", None)
            if callable(candidate):
                # A factory (no-arg) or the callback itself; decide by
                # arity without invoking it speculatively with args.
                import inspect as _inspect
                try:
                    arity = len([p for p in
                                 _inspect.signature(candidate).parameters
                                 .values()
                                 if p.kind in (p.POSITIONAL_ONLY,
                                               p.POSITIONAL_OR_KEYWORD)])
                except (TypeError, ValueError):
                    arity = 2
                if arity == 0:
                    try:
                        produced = candidate()
                    except Exception:
                        produced = None
                    callback = produced if callable(produced) else None
                else:
                    callback = candidate
        approval_store = None
        try:
            candidate, _source = _enterprise._approvals_store(self)
            # Only a policy-compatible store (validate/consume) is
            # handed to the gate; the dashboard fallback store is not.
            if callable(getattr(candidate, "validate", None)) and \
                    callable(getattr(candidate, "consume", None)):
                approval_store = candidate
        except Exception:
            approval_store = None
        return ExecutionContext(
            scope=self.scope, store=self.store, require_approval=True,
            approval_callback=callback,
            rate_limiter=self.rate_limiter,
            approval_store=approval_store,
            requesting_agent="dashboard",
            operator_identity=self.operator or None)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}/?token={self.token}"


def make_server(registry=None, scope=None, store=None, host="127.0.0.1",
                port=0, token=None, approvals_store=None,
                llm_provider=None, verification_store=None,
                rate_limiter=None, budget=None, intel_engine=None,
                shared_context=None, operator="") -> DashboardServer:
    """Create (but do not start) the dashboard server.

    ``registry=None`` builds the default registry; ``scope=None`` means
    deny-all (never allow-all); ``store=None`` creates an in-memory
    evidence store; ``token=None``/empty generates a fresh token,
    available afterwards as ``server.token``. ``port=0`` picks an
    ephemeral port (read it back from ``server.server_address``).
    """
    if registry is None:
        from sentinel.core.registry import default_registry
        registry = default_registry()
    if scope is None:
        scope = Scope()
    elif isinstance(scope, dict):
        scope = Scope(**scope)
    if store is None:
        store = EvidenceStore()
    if not token:
        token = secrets.token_urlsafe(32)
    return DashboardServer(
        (host, int(port)), registry, scope, store, str(token),
        approvals_store=approvals_store, llm_provider=llm_provider,
        verification_store=verification_store, rate_limiter=rate_limiter,
        budget=budget, intel_engine=intel_engine,
        shared_context=shared_context, operator=operator)


def serve(registry=None, scope=None, store=None, host="127.0.0.1",
          port=8765, token=None, **enterprise_kwargs) -> None:
    """Run the dashboard in the foreground until Ctrl-C.

    Accepts either the same arguments as :func:`make_server` or an
    already-created server as the first argument. Prints the tokenised
    URL for the operator; that print is the intended token delivery.
    """
    if hasattr(registry, "serve_forever"):
        server = registry
    else:
        server = make_server(registry, scope, store=store, host=host,
                             port=port, token=token, **enterprise_kwargs)
    print(f"N0PERM SENTINEL dashboard: {server.url}")
    if server.server_address[0] not in ("127.0.0.1", "::1", "localhost"):
        print("WARNING: bound to a non-loopback address; anyone with the "
              "token can run tools within the configured scope.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------
# Catalogue page
# --------------------------------------------------------------------------

_CSS = """
body{background:#FAF6EE;color:#12261D;font-family:Georgia,serif;margin:0;
 padding:2rem 1rem;line-height:1.55}
main{max-width:62rem;margin:0 auto}
header{background:#12261D;color:#FAF6EE;border-radius:8px;padding:1.5rem 2rem}
header h1{margin:0 0 .25rem;font-size:1.6rem;letter-spacing:.04em}
header .accent{color:#E08A4C}
header p{margin:.15rem 0;color:#D8D2C4;font-size:.95rem}
h2{border-bottom:2px solid #A63D0A;padding-bottom:.3rem;margin-top:2rem}
.tool{background:#FFFFFF;border:1px solid #DDD6C2;border-left:5px solid #A63D0A;
 border-radius:6px;padding:.8rem 1.1rem;margin:.7rem 0}
.tool h3{margin:.1rem 0 .3rem;font-size:1.05rem;font-family:ui-monospace,monospace}
.meta{color:#43544B;font-size:.88rem;margin:.1rem 0}
.badge{display:inline-block;background:#12261D;color:#FAF6EE;border-radius:999px;
 padding:.05rem .6rem;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em}
.badge.net{background:#A63D0A}
label{display:block;margin:.6rem 0 .2rem;font-weight:bold}
select,input,textarea{width:100%;box-sizing:border-box;padding:.5rem;border:1px solid #C9C2AE;
 border-radius:6px;background:#FFFFFF;color:#12261D;font-family:ui-monospace,monospace}
button{background:#A63D0A;color:#FAF6EE;border:0;border-radius:6px;padding:.55rem 1.4rem;
 font-size:1rem;cursor:pointer;margin-top:.7rem}
pre{background:#12261D;color:#FAF6EE;border-radius:6px;padding:.8rem 1rem;overflow:auto;
 white-space:pre-wrap;word-break:break-word;font-size:.85rem;min-height:2rem}
a{color:#A63D0A}
""".strip()

_JS = """
const token = new URLSearchParams(location.search).get('token') || '';
async function call(path, payload, out) {
  out.textContent = 'Running...';
  try {
    const r = await fetch(path, {method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Sentinel-Token': token},
      body: JSON.stringify(payload)});
    out.textContent = JSON.stringify(await r.json(), null, 2);
  } catch (e) { out.textContent = 'Request failed: ' + e; }
}
document.getElementById('run-btn').addEventListener('click', () => {
  let params;
  try { params = JSON.parse(document.getElementById('run-params').value || '{}'); }
  catch (e) { document.getElementById('run-out').textContent = 'Params must be JSON: ' + e; return; }
  call('/api/run', {tool: document.getElementById('run-tool').value, params},
       document.getElementById('run-out'));
});
document.getElementById('wf-btn').addEventListener('click', () => {
  call('/api/workflow', {name: document.getElementById('wf-name').value,
       target: document.getElementById('wf-target').value},
       document.getElementById('wf-out'));
});
""".strip()



_APPROVAL_ID_RE = re.compile(r"pending approval (appr_[0-9a-f]+)")


def _approval_payload_fields(error_text, presented_id=None):
    """Surface pending-approval ID + instructions from a policy denial."""
    fields = {}
    match = _APPROVAL_ID_RE.search(str(error_text or ""))
    approval_id = match.group(1) if match else presented_id
    if approval_id:
        fields["approval_id"] = approval_id
    if match:
        fields["approval_status"] = "pending"
        try:
            from sentinel.core.approvals import approval_instructions
            fields["approval_instructions"] = approval_instructions(
                approval_id)
        except Exception:
            pass
    return fields

def _tool_dict(adapter) -> dict:
    spec = adapter.spec
    return {
        "name": spec.name,
        "category": spec.category,
        "description": spec.description,
        "kind": spec.kind,
        "binary": spec.binary,
        "network": bool(spec.network),
        "target_param": spec.target_param,
        "params": [{
            "name": p.name, "type": p.type, "required": bool(p.required),
            "default": p.default, "description": p.description,
            "enum": p.enum,
        } for p in spec.params or []],
    }


def _catalogue_html(server: DashboardServer) -> str:
    esc = html.escape
    adapters = sorted(server.registry.all(),
                      key=lambda a: (a.spec.category, a.spec.name))
    summary = server.store.summary()
    by_severity = summary.get("by_severity", {})

    cards = []
    options = []
    for adapter in adapters:
        spec = adapter.spec
        options.append(f'<option value="{esc(spec.name, quote=True)}">'
                       f'{esc(spec.name)}</option>')
        badges = [f'<span class="badge">{esc(spec.category)}</span>',
                  f'<span class="badge">{esc(spec.kind)}</span>']
        if spec.network:
            badges.append('<span class="badge net">network</span>')
        if spec.binary:
            badges.append(f'<span class="badge">{esc(spec.binary)}</span>')
        param_text = ", ".join(
            p.name + ("*" if p.required else "") for p in spec.params or [])
        cards.append(
            '<article class="tool">'
            f"<h3>{esc(spec.name)}</h3>"
            f'<p class="meta">{" ".join(badges)}</p>'
            f"<p>{esc(spec.description)}</p>"
            + (f'<p class="meta">Params: {esc(param_text)} '
               f"(* = required)</p>" if param_text else "")
            + "</article>")

    workflow_options = "".join(
        f'<option value="{esc(name, quote=True)}">{esc(name)}</option>'
        for name in sorted(WORKFLOWS))
    workflow_cards = "".join(
        f'<article class="tool"><h3>{esc(name)}</h3>'
        f"<p>{esc(WORKFLOWS[name].get('description', ''))}</p></article>"
        for name in sorted(WORKFLOWS))

    token_q = esc(server.token, quote=True)
    report_links = " &middot; ".join(
        f'<a href="/api/report?format={fmt}&amp;token={token_q}">{fmt}</a>'
        for fmt in ("json", "md", "html", "sarif", "csv", "pdf",
                    "consultancy", "consultancy-html", "consultancy-csv"))
    view_links = " &middot; ".join(
        f'<a href="{path}?token={token_q}">{name}</a>'
        for name, path in (("progress", "/api/progress"),
                           ("risk", "/api/risk"), ("assets", "/api/assets"),
                           ("agents", "/api/agents"),
                           ("history", "/api/history"),
                           ("audit", "/api/audit"),
                           ("tool health", "/api/health/tools"),
                           ("config", "/api/config"),
                           ("compare", "/api/compare"),
                           ("enterprise", "/enterprise"),
                           ("approvals", "/api/approvals"),
                           ("LLM providers", "/api/llm/providers"),
                           ("verification", "/api/verification"),
                           ("rate limit/budget", "/api/ratelimit"),
                           ("assessments", "/api/assessments"),
                           ("vuln intel", "/api/intel"),
                           ("remediation", "/api/remediation"),
                           ("agent monitoring", "/api/agents/monitoring"),
                           ("events (SSE)", "/api/events")))
    engagement_line = (f"<p>Engagement: {esc(server.engagement)}</p>"
                       if server.engagement else "")
    severity_line = ", ".join(
        f"{name} {by_severity.get(name, 0)}"
        for name in ("critical", "high", "medium", "low", "info"))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>N0PERM SENTINEL Dashboard</title>
<style>
{_CSS}
</style>
</head>
<body>
<main>
<header>
<h1>N0PERM <span class="accent">SENTINEL</span> Dashboard</h1>
{engagement_line}
<p>{len(adapters)} tools &middot; {summary.get('total', 0)} findings recorded
({esc(severity_line)})</p>
<p>Network tools only run against targets inside the configured scope.</p>
</header>

<h2>Run a tool</h2>
<label for="run-tool">Tool</label>
<select id="run-tool">{''.join(options)}</select>
<label for="run-params">Params (JSON)</label>
<textarea id="run-params" rows="3">{{"target": "127.0.0.1"}}</textarea>
<button id="run-btn" type="button">Run tool</button>
<pre id="run-out"></pre>

<h2>Run a workflow</h2>
<label for="wf-name">Workflow</label>
<select id="wf-name">{workflow_options}</select>
<label for="wf-target">Target</label>
<input id="wf-target" type="text" placeholder="example.com">
<button id="wf-btn" type="button">Run workflow</button>
<pre id="wf-out"></pre>

<h2>Reports</h2>
<p>Download: {report_links}</p>

<h2>Assessment views (JSON)</h2>
<p>{view_links}</p>

<h2>Workflows</h2>
{workflow_cards}

<h2>Tool catalogue</h2>
{''.join(cards) if cards else '<p>No tools registered.</p>'}
</main>
<script>
{_JS}
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------
# Request handler
# --------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "N0PERM-SENTINEL"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # Never log requests: the URL may carry the auth token.
    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    # -- plumbing ---------------------------------------------------------

    def _send(self, status, body: bytes, content_type, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json", extra_headers)

    def _error(self, status, message, extra_headers=None):
        self._send_json(status, {"ok": False, "error": message},
                        extra_headers)

    def _authorized(self, query: dict) -> bool:
        expected = self.server.token.encode("utf-8")
        header = self.headers.get("X-Sentinel-Token")
        candidates = []
        if header is not None:
            candidates.append(header)
        candidates.extend(query.get("token", []))
        return any(hmac.compare_digest(str(c).encode("utf-8"), expected)
                   for c in candidates)

    def _read_json_body(self):
        """Returns (payload, error_status, error_message)."""
        content_type = (self.headers.get("Content-Type") or "").split(";")[0]
        if content_type.strip().lower() not in ("", "application/json"):
            return None, 415, "Content-Type must be application/json"
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return None, 411, "Content-Length required"
        try:
            length = int(raw_length)
        except ValueError:
            return None, 400, "invalid Content-Length"
        if length < 0:
            return None, 400, "invalid Content-Length"
        if length > MAX_BODY_BYTES:
            return None, 413, f"request body too large (max {MAX_BODY_BYTES} bytes)"
        raw = self.rfile.read(length) if length else b""
        if len(raw) != length:
            return None, 400, "request body truncated"
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            return None, 400, "request body must be valid JSON"
        if not isinstance(payload, dict):
            return None, 400, "request body must be a JSON object"
        return payload, None, None

    # -- routing ----------------------------------------------------------

    def _dispatch(self, method: str):
        try:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            query = parse_qs(parsed.query)
        except ValueError:
            return self._error(400, "malformed request path")

        # Exact-route matching only; anything path-like beyond that
        # (traversal segments, backslashes, NULs) is simply not a route.
        if "\\" in path or "\x00" in path or ".." in path.split("/"):
            return self._error(404, "not found")
        if len(path) > 1:
            path = path.rstrip("/") or "/"

        if not self._authorized(query):
            return self._error(401, "unauthorized: token required")

        approval_match = _APPROVAL_RE.match(path)
        if approval_match:
            approval_id = unquote(approval_match.group(1))
            decision = approval_match.group(3)
            if method == "GET" and not decision:
                return self._handle_get_approval(approval_id)
            if method == "POST" and decision:
                return self._handle_decide_approval(approval_id, decision)
            allow = "POST" if decision else "GET"
            return self._error(405, "method not allowed", {"Allow": allow})
        remediation_match = _REMEDIATION_RE.match(path)
        if remediation_match:
            if method == "POST":
                return self._handle_post_remediation(
                    unquote(remediation_match.group(1)))
            return self._error(405, "method not allowed",
                               {"Allow": "POST"})
        finding_match = _FINDING_RE.match(path)
        if finding_match and path not in _POST_ROUTES \
                and path not in _GET_ROUTES:
            finding_id = unquote(finding_match.group(1))
            is_status = bool(finding_match.group(2))
            if method == "GET" and not is_status:
                return self._handle_get_finding(finding_id)
            if method == "POST" and is_status:
                return self._handle_post(path, finding_id=finding_id)
            allow = "POST" if is_status else "GET"
            return self._error(405, "method not allowed", {"Allow": allow})

        known = _GET_ROUTES | _POST_ROUTES
        if path not in known:
            return self._error(404, "not found")
        if method == "GET" and path in _GET_ROUTES:
            return self._handle_get(path, query)
        if method == "POST" and path in _POST_ROUTES:
            return self._handle_post(path)
        allow = "GET" if path in _GET_ROUTES else "POST"
        return self._error(405, "method not allowed", {"Allow": allow})

    def do_GET(self):
        self._guarded("GET")

    def do_POST(self):
        self._guarded("POST")

    def do_PUT(self):
        self._guarded("PUT")

    def do_PATCH(self):
        self._guarded("PATCH")

    def do_DELETE(self):
        self._guarded("DELETE")

    def do_HEAD(self):
        self._guarded("HEAD")

    def do_OPTIONS(self):
        self._guarded("OPTIONS")

    def _guarded(self, method):
        try:
            self._dispatch(method)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # never leak a traceback to the client
            try:
                self._error(500, "internal error")
            except Exception:
                pass

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def _limit(query, default=200):
        raw = (query.get("limit") or [None])[0]
        if raw is None:
            return default, None
        try:
            value = int(raw)
        except ValueError:
            return None, "limit must be an integer"
        if value < 1:
            return None, "limit must be >= 1"
        return min(value, 1000), None

    def _finding_payload(self, finding) -> dict:
        payload = finding.to_dict()
        record = self.server.finding_status.get(payload.get("id"), {})
        payload["status"] = record.get("status", "open")
        payload["status_note"] = record.get("note", "")
        payload["status_updated_at"] = record.get("updated_at")
        payload["owner"] = record.get("owner", "")
        payload["due_date"] = record.get("due_date")
        payload["risk_score"] = risk_score(payload)
        return payload

    def _handle_get_finding(self, finding_id):
        for finding in self.server.store.findings():
            if finding.id == finding_id:
                return self._send_json(200, {
                    "finding": self._finding_payload(finding),
                    "statuses": list(FINDING_STATUSES)})
        return self._error(404, "finding not found")

    def _handle_events(self, query):
        """SSE: snapshot, then recorded events + heartbeats.

        ``?once=1`` closes after snapshot+heartbeat; ``?duration=<s>``
        (max 3600) and ``?heartbeat=<s>`` (0.1-60) bound a live stream.
        """
        server: DashboardServer = self.server
        once = (query.get("once") or [""])[0] in ("1", "true", "yes")
        try:
            heartbeat = float((query.get("heartbeat") or ["15"])[0])
            duration = float((query.get("duration") or ["0"])[0])
        except ValueError:
            return self._error(400, "heartbeat/duration must be numbers")
        heartbeat = max(0.1, min(60.0, heartbeat))
        duration = max(0.0, min(3600.0, duration))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        def emit(event, payload):
            data = json.dumps(payload, ensure_ascii=False)
            self.wfile.write(f"event: {event}\ndata: {data}\n\n"
                             .encode("utf-8"))
            self.wfile.flush()

        with server._state_lock:
            last_seq = server._event_seq
        emit("progress", server.progress_snapshot())
        emit("heartbeat", {"ts": _now_iso()})
        if once:
            return
        deadline = time.monotonic() + duration if duration else None
        while deadline is None or time.monotonic() < deadline:
            wait = heartbeat
            if deadline is not None:
                wait = min(wait, max(0.0, deadline - time.monotonic()))
            with server._events_cond:
                server._events_cond.wait(timeout=wait)
                fresh = [dict(e) for e in server._events
                         if e["seq"] > last_seq]
                if fresh:
                    last_seq = fresh[-1]["seq"]
            if fresh:
                for entry in fresh:
                    emit(entry["event"], entry)
                emit("progress", server.progress_snapshot())
            else:
                emit("heartbeat", {"ts": _now_iso()})

    # -- GET --------------------------------------------------------------

    def _handle_get(self, path, query):
        server: DashboardServer = self.server
        if path == "/":
            body = _catalogue_html(server).encode("utf-8")
            return self._send(200, body, "text/html; charset=utf-8")

        if path == "/api/tools":
            tools = [_tool_dict(a) for a in sorted(
                server.registry.all(),
                key=lambda a: (a.spec.category, a.spec.name))]
            return self._send_json(200, {"tools": tools, "count": len(tools)})

        if path == "/api/capabilities":
            caps = server.registry.capabilities()
            available = sum(1 for c in caps if c.get("available"))
            return self._send_json(200, {
                "capabilities": caps,
                "summary": {"total": len(caps), "available": available,
                            "unavailable": len(caps) - available},
            })

        if path == "/api/findings":
            severity = (query.get("severity") or [None])[0]
            target = (query.get("target") or [None])[0]
            status_filter = (query.get("status") or [None])[0]
            if status_filter is not None and \
                    _normalise_status(status_filter) is None:
                return self._error(
                    400, "status must be one of: "
                         + ", ".join(FINDING_STATUSES))
            try:
                findings = server.store.findings(target=target,
                                                 severity=severity)
            except ValueError as exc:
                return self._error(400, str(exc))
            payloads = [self._finding_payload(f) for f in findings]
            if status_filter is not None:
                wanted = _normalise_status(status_filter)
                payloads = [f for f in payloads if f["status"] == wanted]
            return self._send_json(200, {
                "findings": payloads,
                "count": len(payloads),
                "summary": server.store.summary(),
                "by_status": dict(Counter(f["status"] for f in payloads)),
                "statuses": list(FINDING_STATUSES),
            })

        if path == "/api/summary":
            summary = server.store.summary()
            findings = server.store.findings()
            return self._send_json(200, {
                "engagement": server.engagement,
                "total": summary.get("total", 0),
                "by_severity": summary.get("by_severity", {}),
                "by_tool": summary.get("by_tool", {}),
                "summary": summary,
                "executive_summary": executive_summary(
                    findings, server.engagement),
            })

        if path == "/api/progress":
            return self._send_json(200, server.progress_snapshot())

        if path == "/api/agents":
            snapshot = server.agent_snapshot()
            monitoring = _enterprise.agent_monitoring_view(server)
            snapshot["specialists"] = monitoring["specialists"]
            snapshot["shared_context"] = monitoring["shared_context"]
            snapshot["state"] = monitoring["state"]
            return self._send_json(200, snapshot)

        if path == "/api/audit":
            limit, err = self._limit(query)
            if err:
                return self._error(400, err)
            tool = (query.get("tool") or [None])[0]
            ok_filter = (query.get("ok") or [None])[0]
            search = (query.get("q") or [None])[0]
            try:
                offset = int((query.get("offset") or ["0"])[0])
                if offset < 0:
                    raise ValueError
            except ValueError:
                return self._error(400, "offset must be an integer >= 0")
            entries = server.store.audit_log()
            if tool:
                entries = [e for e in entries if e.get("tool") == tool]
            if ok_filter is not None:
                if ok_filter.lower() not in ("true", "false", "1", "0"):
                    return self._error(400, "ok must be true or false")
                wanted_ok = ok_filter.lower() in ("true", "1")
                entries = [e for e in entries
                           if bool(e.get("ok")) is wanted_ok]
            if search:
                needle = search.lower()
                entries = [e for e in entries if needle in json.dumps(
                    e, default=str).lower()]
            page = entries[offset:offset + limit] if offset else \
                entries[-limit:]
            return self._send_json(200, {"audit": page,
                                         "count": len(entries),
                                         "offset": offset,
                                         "limit": limit})

        if path == "/api/history":
            limit, err = self._limit(query)
            if err:
                return self._error(400, err)
            audit = server.store.audit_log()
            progress = server.progress_snapshot()
            return self._send_json(200, {
                "history": audit[-limit:], "count": len(audit),
                "runs": progress["runs"],
                "recent_events": progress["recent_events"]})

        if path == "/api/risk":
            findings = [self._finding_payload(f)
                        for f in server.store.findings()]
            summary = server.store.summary()
            by_sev = {name: summary.get("by_severity", {}).get(name, 0)
                      for name in _SEVERITIES}
            total = summary.get("total", 0)
            score = (round(sum(risk_score(f) for f in findings) / total)
                     if total else 0)
            top = sorted(findings, key=lambda f: -f["risk_score"])[:10]
            return self._send_json(200, {
                "total": total, "by_severity": by_sev,
                "distribution": {
                    name: (round(100 * by_sev[name] / total, 1)
                           if total else 0.0) for name in _SEVERITIES},
                "risk_score": score,
                "max_risk_score": max((f["risk_score"] for f in findings),
                                      default=0),
                "by_tool": summary.get("by_tool", {}),
                "by_status": dict(Counter(f["status"] for f in findings)),
                "top_findings": top})

        if path == "/api/assets":
            findings = server.store.findings()
            assets = affected_assets(findings)
            status_by_target: dict[str, Counter] = {}
            for finding in findings:
                record = server.finding_status.get(finding.id, {})
                status_by_target.setdefault(
                    finding.target or "(unspecified)", Counter())[
                        record.get("status", "open")] += 1
            for asset in assets:
                asset["by_status"] = dict(status_by_target.get(
                    asset["target"], {}))
            return self._send_json(200, {"assets": assets,
                                         "count": len(assets)})

        if path == "/api/snapshots":
            with server._state_lock:
                snaps = [{"label": v["label"], "taken_at": v["taken_at"],
                          "count": len(v["findings"])}
                         for v in server._snapshots.values()]
            return self._send_json(200, {"snapshots": snaps,
                                         "count": len(snaps)})

        if path == "/api/compare":
            return self._handle_compare(query)

        if path == "/api/health/tools":
            return self._handle_health_tools()

        if path == "/api/config":
            return self._handle_config()

        if path == "/api/events":
            return self._handle_events(query)

        if path == "/enterprise":
            body = _enterprise.enterprise_html(server).encode("utf-8")
            return self._send(200, body, "text/html; charset=utf-8")

        if path == "/api/approvals":
            status = (query.get("status") or [None])[0]
            if status is not None and status not in (
                    "pending", "approved", "rejected", "expired",
                    "consumed"):
                return self._error(400, "unknown approval status filter")
            return self._send_json(
                200, _enterprise.approvals_view(server, status=status))

        if path in ("/api/llm/providers", "/api/llm/status"):
            return self._send_json(200, _enterprise.llm_status_view(server))

        if path in ("/api/verification", "/api/tools/verification"):
            return self._send_json(
                200, _enterprise.verification_view(server))

        if path in ("/api/ratelimit", "/api/budgets"):
            return self._send_json(200, _enterprise.ratelimit_view(server))

        if path == "/api/assessments":
            return self._send_json(200, _enterprise.assessments_view(server))

        if path in ("/api/intel", "/api/vuln-intel"):
            return self._send_json(200, _enterprise.intel_view(server))

        if path == "/api/remediation":
            return self._send_json(200, _enterprise.remediation_view(server))

        if path == "/api/agents/monitoring":
            return self._send_json(
                200, _enterprise.agent_monitoring_view(server))

        if path == "/api/report":
            fmt = ((query.get("format") or ["json"])[0] or "json").lower()
            if fmt not in _REPORT_FORMATS:
                return self._error(
                    400, "format must be one of: "
                         + ", ".join(sorted(_REPORT_FORMATS)))
            engagement = (query.get("engagement") or
                          [server.engagement])[0]
            findings = server.store.findings()
            if fmt == "json":
                body = render_json(findings, engagement).encode("utf-8")
            elif fmt == "md":
                body = render_markdown(findings, engagement).encode("utf-8")
            elif fmt == "html":
                body = render_html(findings, engagement).encode("utf-8")
            elif fmt == "sarif":
                body = render_sarif(findings, engagement).encode("utf-8")
            elif fmt == "csv":
                body = render_csv(findings).encode("utf-8")
            elif fmt == "consultancy":
                body = render_consultancy_markdown(
                    findings, engagement,
                    metadata={"scope": server.scope.to_dict()}
                    if hasattr(server.scope, "to_dict") else None,
                    audit=server.store.audit_log()).encode("utf-8")
            elif fmt == "consultancy-html":
                body = render_consultancy_html(
                    findings, engagement,
                    metadata={"scope": server.scope.to_dict()}
                    if hasattr(server.scope, "to_dict") else None,
                    audit=server.store.audit_log()).encode("utf-8")
            elif fmt == "consultancy-csv":
                body = render_consultancy_csv(findings).encode("utf-8")
            else:  # pdf
                body = render_pdf(findings, engagement)
            content_type, filename = _REPORT_FORMATS[fmt]
            return self._send(200, body, content_type, {
                "Content-Disposition": f'attachment; filename="{filename}"',
            })

        return self._error(404, "not found")  # pragma: no cover

    def _handle_compare(self, query):
        server: DashboardServer = self.server
        split = (query.get("split") or [None])[0]
        label_a = (query.get("a") or query.get("baseline") or [None])[0]
        label_b = (query.get("b") or query.get("current") or [None])[0]
        if split:
            findings = [f.to_dict() for f in server.store.findings()]
            baseline = [f for f in findings
                        if (f.get("created_at") or "") <= split]
            current = [f for f in findings
                       if (f.get("created_at") or "") > split]
            method = f"split at {split}"
        elif label_a:
            with server._state_lock:
                snapshots = {k: list(v["findings"])
                             for k, v in server._snapshots.items()}
            if label_a not in snapshots:
                return self._error(
                    404, f"unknown snapshot {label_a!r}; available: "
                         + (", ".join(sorted(snapshots)) or "(none)"))
            baseline = snapshots[label_a]
            if label_b in (None, "current"):
                current = [f.to_dict() for f in server.store.findings()]
                label_b = "current"
            elif label_b in snapshots:
                current = snapshots[label_b]
            else:
                return self._error(
                    404, f"unknown snapshot {label_b!r}; available: "
                         + (", ".join(sorted(snapshots)) or "(none)"))
            method = f"snapshot {label_a!r} vs {label_b!r}"
        else:
            with server._state_lock:
                available = sorted(server._snapshots)
            return self._error(
                400, "compare needs ?split=<ISO timestamp> or "
                     "?a=<snapshot>&b=<snapshot|current> "
                     "(POST /api/snapshots {label} first); "
                     "available snapshots: "
                     + (", ".join(available) or "(none)"))
        result = assessment_comparison(baseline, current)
        result["method"] = method
        return self._send_json(200, result)

    def _handle_health_tools(self):
        server: DashboardServer = self.server
        caps = server.registry.capabilities()
        by_kind, by_category = Counter(), Counter()
        category_of = {}
        for adapter in server.registry.all():
            category_of[adapter.spec.name] = adapter.spec.category
        for cap in caps:
            by_kind[cap.get("kind") or "unknown"] += 1
            by_category[category_of.get(cap.get("name"), "unknown")] += 1
        available = sum(1 for c in caps if c.get("available"))
        health = None
        for module_name in ("sentinel.core.health", "sentinel.health"):
            try:
                module = importlib.import_module(module_name)
            except Exception:
                continue
            for func_name in ("health_check", "tool_health", "check_health",
                              "health", "capabilities"):
                func = getattr(module, func_name, None)
                if callable(func):
                    try:
                        result = func(server.registry)
                    except TypeError:
                        try:
                            result = func()
                        except Exception:
                            result = None
                    except Exception:
                        result = None
                    if isinstance(result, dict):
                        health = result
                        break
            if health is not None:
                break
        return self._send_json(200, {
            "ok": available > 0 or not caps,
            "summary": {"total": len(caps), "available": available,
                        "unavailable": len(caps) - available},
            "by_kind": dict(by_kind), "by_category": dict(by_category),
            "capabilities": caps, "health": health})

    def _handle_config(self):
        server: DashboardServer = self.server
        scope = server.scope
        scope_dict = {}
        if hasattr(scope, "to_dict"):
            try:
                scope_dict = dict(scope.to_dict())
            except Exception:
                scope_dict = {}
        # Never expose secrets: drop secret-looking keys defensively
        # (the token is never included in the first place).
        scope_dict = {k: v for k, v in scope_dict.items()
                      if not re.search(r"token|password|secret|api[_-]?key|"
                                       r"credential", str(k), re.I)}
        host, port = server.server_address[:2]
        return self._send_json(200, {
            "engagement": server.engagement,
            "scope": scope_dict,
            "scope_summary": {
                "domains": len(scope_dict.get("domains") or []),
                "ips": len(scope_dict.get("ips") or []),
                "cidrs": len(scope_dict.get("cidrs") or []),
                "allow_localhost": bool(scope_dict.get("allow_localhost")),
                "default_deny": True},
            "dashboard": {"host": host, "port": port,
                          "loopback": host in ("127.0.0.1", "::1",
                                               "localhost"),
                          "auth_required": True},
            "tools": len(server.registry.all()),
            "workflows": sorted(WORKFLOWS),
            "report_formats": sorted(_REPORT_FORMATS),
            "finding_statuses": list(FINDING_STATUSES),
            "findings": server.store.summary().get("total", 0),
            "enterprise": {
                "approvals_source": _enterprise.approvals_view(
                    server)["source"],
                "llm_source": _enterprise.llm_status_view(server)["source"],
                "verification_source": _enterprise.verification_view(
                    server)["source"],
                "rate_limiter_attached": server.rate_limiter is not None,
                "budget_attached": server.budget is not None
                                   or server.shared_context is not None,
                "shared_context_attached":
                    server.shared_context is not None,
                "global_env_approval": False}})

    # -- enterprise helpers -------------------------------------------------

    def _handle_get_approval(self, approval_id):
        try:
            return self._send_json(
                200, _enterprise.approval_detail(self.server, approval_id))
        except _enterprise.ApprovalError as exc:
            return self._error(exc.status, str(exc))

    def _operator_from(self, payload):
        operator = payload.get("operator") or self.server.operator \
            or "dashboard-operator"
        if not isinstance(operator, str) or len(operator) > 200:
            return None
        return operator.strip() or "dashboard-operator"

    def _handle_decide_approval(self, approval_id, decision):
        payload, status, message = self._read_json_body()
        if status is not None:
            self.close_connection = True
            return self._error(status, message)
        operator = self._operator_from(payload)
        if operator is None:
            return self._error(400, "operator must be a string (max 200)")
        note = payload.get("note", "")
        if not isinstance(note, str) or len(note) > 2000:
            return self._error(400, "note must be a string (max 2000)")
        try:
            result = _enterprise.decide_approval(
                self.server, approval_id, decision, operator, note)
        except _enterprise.ApprovalError as exc:
            return self._error(exc.status, str(exc))
        return self._send_json(200, {"ok": True, **result})

    def _update_finding_lifecycle(self, finding, payload):
        """Validate + apply status/owner/due_date/note. Returns error str."""
        server: DashboardServer = self.server
        record = dict(server.finding_status.get(finding.id, {}))
        previous = record.get("status", "open")
        if "status" in payload:
            status_value = _normalise_status(payload.get("status"))
            if status_value is None:
                return ("status must be one of: "
                        + ", ".join(FINDING_STATUSES))
            record["status"] = status_value
        else:
            record.setdefault("status", "open")
        if "note" in payload:
            note = payload.get("note", "")
            if not isinstance(note, str) or len(note) > 2000:
                return "note must be a string (max 2000)"
            record["note"] = note
        if "owner" in payload:
            owner = payload.get("owner", "")
            if not isinstance(owner, str) or len(owner) > 200:
                return "owner must be a string (max 200)"
            record["owner"] = owner.strip()
        if "due_date" in payload:
            due = payload.get("due_date")
            if due in (None, ""):
                record["due_date"] = None
            elif isinstance(due, str):
                try:
                    datetime.strptime(due[:10], "%Y-%m-%d")
                except ValueError:
                    return "due_date must be an ISO date (YYYY-MM-DD)"
                record["due_date"] = due[:10]
            else:
                return "due_date must be an ISO date (YYYY-MM-DD)"
        record["updated_at"] = _now_iso()
        server.finding_status[finding.id] = record
        server.store.audit(
            "finding_status", finding.target, "", True,
            f"finding {finding.id}: {previous} -> {record['status']}"
            + (f" owner={record.get('owner')}" if record.get("owner")
               else "")
            + (f" due={record.get('due_date')}" if record.get("due_date")
               else ""))
        server.record_event("finding_status", tool=finding.tool,
                            target=finding.target,
                            message=f"{finding.id}: {previous} -> "
                                    f"{record['status']}",
                            status=record["status"])
        return None

    def _handle_post_remediation(self, finding_id):
        payload, status, message = self._read_json_body()
        if status is not None:
            self.close_connection = True
            return self._error(status, message)
        finding = next((f for f in self.server.store.findings()
                        if f.id == finding_id), None)
        if finding is None:
            return self._error(404, "finding not found")
        error = self._update_finding_lifecycle(finding, payload)
        if error:
            return self._error(400, error)
        return self._send_json(200, {
            "ok": True, "finding": self._finding_payload(finding),
            "remediation": _enterprise.remediation_view(self.server)})

    # -- POST -------------------------------------------------------------

    def _handle_post(self, path, finding_id=None):
        server: DashboardServer = self.server
        payload, status, message = self._read_json_body()
        if status is not None:
            # Drain nothing further; close so an oversized/unread body
            # cannot be mistaken for the next request on this connection.
            self.close_connection = True
            return self._error(status, message)

        if finding_id is not None:  # POST /api/findings/<id>/status
            if "status" not in payload:
                return self._error(
                    400, "status must be one of: "
                         + ", ".join(FINDING_STATUSES))
            finding = next((f for f in server.store.findings()
                            if f.id == finding_id), None)
            if finding is None:
                return self._error(404, "finding not found")
            previous = server.finding_status.get(
                finding_id, {}).get("status", "open")
            error = self._update_finding_lifecycle(finding, payload)
            if error:
                return self._error(400, error)
            return self._send_json(200, {
                "ok": True, "finding": self._finding_payload(finding),
                "previous_status": previous,
                "status": server.finding_status[finding_id]["status"]})

        if path == "/api/approvals":
            try:
                result = _enterprise.create_approval(server, payload)
            except _enterprise.ApprovalError as exc:
                return self._error(exc.status, str(exc))
            server.record_event(
                "approval_requested", agent="dashboard",
                tool=str(payload.get("tool") or ""),
                target=str(payload.get("target") or ""),
                message=f"approval {result['approval'].get('id')} pending")
            return self._send_json(201, {"ok": True, **result})

        if path == "/api/findings/bulk-status":
            ids = payload.get("ids")
            if not isinstance(ids, list) or not ids \
                    or len(ids) > 500 \
                    or not all(isinstance(i, str) for i in ids):
                return self._error(
                    400, "ids must be a non-empty list of finding ids "
                         "(max 500)")
            if _normalise_status(payload.get("status")) is None:
                return self._error(
                    400, "status must be one of: "
                         + ", ".join(FINDING_STATUSES))
            by_id = {f.id: f for f in server.store.findings()}
            updated, missing = [], []
            for finding_id_value in ids:
                finding = by_id.get(finding_id_value)
                if finding is None:
                    missing.append(finding_id_value)
                    continue
                error = self._update_finding_lifecycle(finding, payload)
                if error:
                    return self._error(400, error)
                updated.append(finding_id_value)
            return self._send_json(200, {
                "ok": True, "updated": updated, "missing": missing,
                "status": _normalise_status(payload.get("status"))})

        if path == "/api/snapshots":
            try:
                snapshot = server.snapshot_findings(payload.get("label"))
            except ValueError as exc:
                return self._error(400, str(exc))
            return self._send_json(201, {"ok": True, "snapshot": snapshot})

        if path == "/api/run":
            tool = payload.get("tool") or payload.get("name")
            if not isinstance(tool, str) or not tool:
                return self._error(400, "tool is required")
            params = payload.get("params")
            if params is None:
                params = {}
                if "target" in payload:
                    params["target"] = payload["target"]
            if not isinstance(params, dict):
                return self._error(400, "params must be an object")
            params = dict(params)
            presented_id = payload.get("approval_id") \
                or params.pop("approval_id", None) \
                or params.pop("_approval_id", None)
            run_id = server.start_run(
                label=f"tool {tool}", agent="dashboard", tool=tool,
                target=str(params.get("target") or ""))
            result = server.registry.run_tool(
                tool, server.context(approval_id=presented_id), params)
            server.finish_run(run_id, ok=bool(result.ok),
                              message=result.error or
                              f"{len(result.findings or [])} finding(s)")
            body = result.to_dict()
            if result.ok:
                return self._send_json(200, body)
            error = str(result.error or "")
            body.update(_approval_payload_fields(
                error,
                presented_id=str(presented_id) if presented_id else None))
            if error.startswith("out of scope"):
                return self._send_json(403, body)
            if "per-action approval" in error or \
                    error.startswith("approval denied"):
                return self._send_json(403, body)
            if error.startswith("unknown tool"):
                return self._send_json(404, body)
            if error.startswith(("missing required parameter",
                                 "invalid parameter",
                                 "params must be")):
                return self._send_json(400, body)
            if error.startswith("tool not installed"):
                return self._send_json(503, body)
            return self._send_json(200, body)

        if path == "/api/workflow":
            name = payload.get("name") or payload.get("workflow")
            target = payload.get("target")
            if not isinstance(name, str) or not name:
                return self._error(400, "name is required")
            if not isinstance(target, str) or not target:
                return self._error(400, "target is required")
            extra = payload.get("extra_params") or payload.get("params")
            if extra is not None and not isinstance(extra, dict):
                return self._error(400, "extra_params must be an object")
            run_id = server.start_run(label=f"workflow {name}",
                                      agent="dashboard", target=target)
            try:
                outcome = run_workflow(
                    name, server.registry,
                    server.context(
                        approval_id=payload.get("approval_id")),
                    target, extra_params=extra)
            except ValueError as exc:
                server.finish_run(run_id, ok=False, message=str(exc))
                return self._error(404, str(exc))
            server.finish_run(run_id, ok=True,
                              message=f"{len(outcome.get('findings') or [])} "
                                      "finding(s)")
            for step in outcome.get("results") or []:
                fields = _approval_payload_fields(step.get("error"))
                if fields:
                    outcome.update(fields)
                    break
            return self._send_json(200, outcome)

        return self._error(404, "not found")  # pragma: no cover
