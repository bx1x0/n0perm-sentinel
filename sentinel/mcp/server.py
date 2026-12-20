"""MCP server for N0PERM SENTINEL (stdio, newline-delimited JSON-RPC 2.0).

Methods: ``initialize``, ``ping``, ``tools/list``, ``tools/call``.
Notifications (messages without an ``id``) never get a response.
Unknown methods return error ``-32601``; unparseable lines ``-32700``.

``tools/list`` exposes every registry tool plus three meta-tools:
``sentinel_capabilities``, ``sentinel_analyze_target`` and
``sentinel_run_workflow``.

Scope: passed in, else loaded from the ``SENTINEL_SCOPE_FILE`` env var,
else deny-all. Tool execution goes through ``registry.run_tool`` with an
``ExecutionContext`` carrying that scope, so out-of-scope targets are
refused by the registry exactly as on the CLI.

Intrusive tools need a consumed per-action approval: a call
without one creates a pending approval and returns its ID plus
operator instructions (``approval_id`` / ``approval_status`` /
``approval_instructions`` in the payload, ``isError`` true); the
operator approves via ``sentinel approvals approve ID
--operator-token ...`` and the client retries the exact same call
with ``approval_id`` in the arguments, which executes exactly once.
``SENTINEL_APPROVE_INTRUSIVE`` is ignored (with a stderr warning).
Approvals live in ``$SENTINEL_APPROVAL_DB`` / ``~/.sentinel/approvals.db``
unless an ``approval_store`` is passed to ``serve_stdio``.
"""
from __future__ import annotations

import json
import os
import re
import sys
from types import SimpleNamespace

__all__ = ["serve_stdio", "META_TOOLS", "handle_message"]

PROTOCOL_VERSION = "2024-11-05"

META_TOOLS = [
    {
        "name": "sentinel_capabilities",
        "description": "List registered tools, their kind/binary and whether "
                       "each is available, plus the available workflows.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "sentinel_analyze_target",
        "description": "Classify a target (domain/ip/url/email/hash) and "
                       "recommend workflows. Offline; sends no traffic.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string",
                           "description": "Domain, IP, URL, email or hash."},
            },
            "required": ["target"],
        },
    },
    {
        "name": "sentinel_run_workflow",
        "description": "Run a named workflow (recon, web-assessment, "
                       "email-impersonation-check, cloud-posture, "
                       "full-assessment) against an in-scope target.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workflow": {"type": "string",
                             "description": "Workflow name."},
                "target": {"type": "string",
                           "description": "Target domain, IP or URL."},
                "approval_id": {"type": "string",
                                "description": "Single-use per-action "
                                               "approval ID for one exact "
                                               "intrusive step."},
            },
            "required": ["workflow", "target"],
        },
    },
]
_META_NAMES = {tool["name"] for tool in META_TOOLS}


def _version() -> str:
    try:
        from sentinel import __version__
        return str(__version__)
    except Exception:
        return "unknown"


class _DenyAllScope:
    """Fallback scope used only if core.scope is unavailable: deny all."""

    engagement = ""

    def allows(self, target) -> bool:
        return False

    def require(self, target) -> None:
        raise PermissionError(f"out of scope: {target}")

    def to_dict(self) -> dict:
        return {"domains": [], "ips": [], "cidrs": [],
                "allow_localhost": False, "engagement": ""}


def _default_scope():
    scope_file = os.environ.get("SENTINEL_SCOPE_FILE")
    if scope_file:
        try:
            from sentinel.core.config import load_scope_file
            return load_scope_file(scope_file)
        except Exception:
            pass  # fall through to deny-all rather than crash the server
    try:
        from sentinel.core.scope import Scope
        return Scope()  # default deny
    except Exception:
        return _DenyAllScope()


def _default_registry():
    from sentinel.core.registry import default_registry
    return default_registry()


_APPROVAL_ID_RE = re.compile(r"pending approval (appr_[0-9a-f]+)")


def _make_context(scope, approval_store=None, assessment_id=None):
    try:
        from sentinel.core.approvals import (open_approval_store,
                                             warn_if_global_approval_env)
        from sentinel.core.context import ExecutionContext
        from sentinel.core.store import EvidenceStore
        warn_if_global_approval_env()  # env var no longer approves
        store = EvidenceStore()
        if approval_store is None:
            approval_store = open_approval_store(audit_sink=store)
        # shared persistent rate-limit service.
        from sentinel.core.ratelimit import (config_from_dict,
                                             default_service)
        rate_limiter = default_service(
            persistent=True,
            base_config=config_from_dict(
                getattr(scope, "rate_limits", None)))
        return ExecutionContext(
            scope, store=store, require_approval=True,
            approval_callback=None, rate_limiter=rate_limiter,
            dns_guard=os.environ.get("SENTINEL_DNS_GUARD") == "1",
            approval_store=approval_store,
            assessment_id=(assessment_id
                           or getattr(scope, "engagement", "") or ""),
            requesting_agent="mcp")
    except Exception:
        # Minimal contract-shaped context if core is unavailable.
        def _require(target):
            return scope.require(target)

        # Even the fallback context carries a rate limiter (the
        # policy gate also defaults one in); never unlimited.
        try:
            from sentinel.core.ratelimit import default_service
            fallback_limiter = default_service(persistent=True)
        except Exception:
            fallback_limiter = None
        return SimpleNamespace(scope=scope, executor=None, store=None,
                               timeout=120, require_scope=_require,
                               approval_id=None, approval_store=None,
                               rate_limiter=fallback_limiter,
                               assessment_id="",
                               record=lambda result, argv=None: None)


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


def _tool_listing(registry) -> list:
    tools = []
    adapters = []
    if hasattr(registry, "all"):
        try:
            adapters = list(registry.all())
        except Exception:
            adapters = []
    for adapter in adapters:
        spec = getattr(adapter, "spec", adapter)
        name = getattr(spec, "name", None)
        if not name or name in _META_NAMES:
            continue
        if hasattr(spec, "input_schema"):
            schema = spec.input_schema()
        else:
            schema = {"type": "object", "properties": {}, "required": []}
        tools.append({"name": name,
                      "description": getattr(spec, "description", "") or "",
                      "inputSchema": schema})
    tools.extend(META_TOOLS)
    return tools


def _call_tool(name, arguments, registry, ctx):
    """Return (payload_dict, is_error)."""
    arguments = arguments or {}
    if not isinstance(arguments, dict):
        return {"error": "arguments must be an object"}, True

    if name == "sentinel_capabilities":
        from sentinel.workflows import WORKFLOWS
        try:
            capabilities = registry.capabilities()
        except Exception as exc:
            return {"error": f"{type(exc).__name__}: {exc}"}, True
        return {"capabilities": capabilities,
                "workflows": sorted(WORKFLOWS)}, False

    if name == "sentinel_analyze_target":
        target = arguments.get("target")
        if not target:
            return {"error": "missing required argument: target"}, True
        from sentinel.workflows import analyze_target
        return analyze_target(str(target)), False

    # Per-action approval: presented ID is consumed by the policy gate
    # for this exact call only; never forwarded as a tool parameter.
    arguments = dict(arguments)
    presented_id = arguments.pop("approval_id", None) \
        or arguments.pop("_approval_id", None)
    try:
        ctx.approval_id = str(presented_id) if presented_id else None
    except Exception:
        pass

    if name == "sentinel_run_workflow":
        workflow = arguments.get("workflow") or arguments.get("name")
        target = arguments.get("target")
        if not workflow or not target:
            return {"error": "missing required arguments: workflow, target"}, True
        from sentinel.workflows import run_workflow
        try:
            result = run_workflow(str(workflow), registry, ctx, str(target))
        except ValueError as exc:
            return {"error": str(exc)}, True
        for step in result.get("results") or []:
            fields = _approval_payload_fields(step.get("error"))
            if fields:
                result.update(fields)
                break
        is_error = result["summary"]["failed_required"] > 0
        return result, is_error

    try:
        result = registry.run_tool(name, ctx, arguments)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}, True
    payload = result.to_dict() if hasattr(result, "to_dict") else dict(result)
    if not payload.get("ok"):
        payload.update(_approval_payload_fields(
            payload.get("error"),
            presented_id=str(presented_id) if presented_id else None))
    # Prompt-injection defense: tool output/evidence reaching an LLM
    # client is untrusted data -- sanitize + tag before returning.
    try:
        from sentinel.core.untrusted import sanitize_text
        for finding in payload.get("findings") or []:
            if isinstance(finding, dict) and finding.get("evidence"):
                finding["evidence"] = sanitize_text(
                    str(finding["evidence"])).text
                finding["evidence_untrusted"] = True
        if payload.get("raw_output"):
            payload["raw_output"] = sanitize_text(
                str(payload["raw_output"])).text
    except Exception:
        pass
    return payload, not payload.get("ok", False)


def handle_message(message, registry, ctx):
    """Handle one parsed JSON-RPC message; return response dict or None."""
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid Request"}}
    is_notification = "id" not in message
    msg_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    def respond(result):
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def fail(code, text):
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": text}}

    if method == "initialize":
        return respond({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "n0perm-sentinel", "version": _version()},
        })
    if method == "ping":
        return respond({})
    if method == "tools/list":
        return respond({"tools": _tool_listing(registry)})
    if method == "tools/call":
        if not isinstance(params, dict) or not params.get("name"):
            return fail(-32602, "Invalid params: tools/call requires a name")
        payload, is_error = _call_tool(str(params["name"]),
                                       params.get("arguments"),
                                       registry, ctx)
        return respond({
            "content": [{"type": "text",
                         "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": bool(is_error),
        })
    # notifications/initialized and any other notification: no response.
    return fail(-32601, f"Method not found: {method}")


def serve_stdio(registry=None, scope=None, instream=None, outstream=None,
                approval_store=None, assessment_id=None):
    """Serve MCP over newline-delimited JSON-RPC on stdio streams.

    ``registry`` defaults to ``default_registry()`` (imported lazily);
    ``scope`` defaults to ``$SENTINEL_SCOPE_FILE`` or deny-all. Streams
    default to ``sys.stdin`` / ``sys.stdout``. Returns when input closes.
    """
    if registry is None:
        registry = _default_registry()
    if scope is None:
        scope = _default_scope()
    ctx = _make_context(scope, approval_store=approval_store,
                        assessment_id=assessment_id)
    instream = instream if instream is not None else sys.stdin
    outstream = outstream if outstream is not None else sys.stdout

    for line in instream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except (ValueError, TypeError):
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "Parse error"}}
        else:
            response = handle_message(message, registry, ctx)
        if response is not None:
            outstream.write(json.dumps(response, ensure_ascii=False) + "\n")
            outstream.flush()
