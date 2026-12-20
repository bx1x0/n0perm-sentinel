"""Execution context: scope + executor + evidence store for one run.

Approval semantics: entrypoints (CLI/MCP/dashboard) always build
contexts with ``require_approval=True`` *and* an ``approval_store``, so
intrusive tools need a consumed per-action approval record bound to
the exact operation (see ``sentinel.core.approvals``) -- a global
env var / flag / bare-``True`` callback no longer approves anything.

Library back-compat (preserved, deliberate): ``require_approval``
defaults to ``False`` and ``approval_store`` to ``None``, so existing
library/test code that builds a context directly keeps legacy behavior
(scope gate always on; intrusive approval only when
``require_approval=True``, then via the exact-``True``
``approval_callback`` contract if no store is configured). Configuring
an ``approval_store`` opts into strict per-action approvals even with
a callback: the callback must return an approved approval ID (the
interactive confirmer does), bare ``True`` is denied.
"""
from __future__ import annotations

import hashlib

from sentinel.core.executor import Executor
from sentinel.core.scope import Scope
from sentinel.core.store import EvidenceStore


def _argv_hash(argv) -> str:
    """Hash an argv for the audit log; raw argv is never stored (it may
    contain secrets, e.g. password-tool arguments)."""
    if not argv:
        return ""
    if isinstance(argv, (list, tuple)):
        raw = "\x00".join(str(a) for a in argv)
    else:
        raw = str(argv)
    return hashlib.sha256(raw.encode()).hexdigest()


class ExecutionContext:
    def __init__(self, scope=None, executor=None, store=None, timeout: float = 120,
                 approval_callback=None, rate_limiter=None,
                 require_approval: bool = False, dns_guard: bool = True,
                 dns_resolver=None,
                 approval_store=None, approval_id=None, assessment_id="",
                 requesting_agent="", operator_identity=None,
                 interactive_approver=None):
        # A missing scope means deny everything, never allow everything.
        self.scope = scope if scope is not None else Scope()
        self.executor = executor if executor is not None else Executor(default_timeout=timeout)
        self.store = store if store is not None else EvidenceStore()
        self.timeout = timeout
        # Central policy: entrypoints set require_approval=True plus an
        # approval_store so intrusive tools need a consumed per-action
        # approval at the registry gate. Default False / no store keeps
        # library backward compatibility; scope gate is always on.
        self.approval_callback = approval_callback
        # Rate limiting : always installed, no off switch.
        # An explicit limiter is used as-is; otherwise a service is
        # built from the engagement's ``rate_limits`` config (scope
        # file) plus SENTINEL_RATE_LIMIT_* env overrides. It is
        # file-backed when SENTINEL_RATE_LIMIT_DB is set; entrypoint
        # constructors (CLI/MCP/dashboard) pass the shared persistent
        # service explicitly. Invalid rate config raises ValueError
        # here rather than silently running unlimited.
        if rate_limiter is not None:
            self.rate_limiter = rate_limiter
        else:
            from sentinel.core.ratelimit import (
                RateLimitService, config_from_dict, config_from_env)
            base = config_from_dict(
                getattr(self.scope, "rate_limits", None))
            config = config_from_env(base=base)
            self.rate_limiter = RateLimitService.from_env(
                base_config=config)
        self.require_approval = require_approval
        # DNS/outbound guard : mandatory for network tools.
        # ``dns_guard`` is retained for call-site compatibility only --
        # setting it False no longer disables validation in
        # registry.run_tool or the built-in HTTP client.
        # ``dns_resolver`` injects a resolver (tests); None means the
        # system resolver. ``dns_pins`` caches validated pins per host
        # so built-ins connect to the exact addresses that were
        # validated instead of re-resolving (rebinding TOCTOU).
        self.dns_guard = dns_guard
        self.dns_resolver = dns_resolver
        self.dns_pins: dict = {}
        # Per-action approvals.
        self.approval_store = approval_store
        self.approval_id = approval_id
        self.assessment_id = assessment_id or ""
        self.requesting_agent = requesting_agent or ""
        self.operator_identity = operator_identity
        self.interactive_approver = interactive_approver

    def require_scope(self, target: str) -> None:
        self.scope.require(target)

    def allows(self, target: str) -> bool:
        return self.scope.allows(target)

    def record(self, result, argv=None) -> int:
        """Store a ToolResult's findings and write its audit entry.

        Returns the number of findings newly added (duplicates excluded).
        """
        added = self.store.add_findings(getattr(result, "findings", []) or [])
        if argv is None and isinstance(getattr(result, "metadata", None), dict):
            argv = result.metadata.get("argv")
        self.store.audit(
            tool=getattr(result, "tool", ""),
            target=getattr(result, "target", ""),
            argv_hash=_argv_hash(argv),
            ok=bool(getattr(result, "ok", False)),
            detail=getattr(result, "error", None) or "",
        )
        return added
