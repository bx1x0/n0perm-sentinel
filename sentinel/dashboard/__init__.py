"""Local web dashboard for N0PERM SENTINEL.

``make_server(registry, scope, store=None, host="127.0.0.1", port=0,
token=None)`` builds a token-authenticated ``ThreadingHTTPServer``
(``server.token``, ``server.url``); ``serve(...)`` runs one in the
foreground. See :mod:`sentinel.dashboard.server` for routes/security.
"""
from sentinel.dashboard.server import DashboardServer, make_server, serve

__all__ = ["make_server", "serve", "DashboardServer"]

from sentinel.dashboard.enterprise import (  # noqa: E402
    InMemoryApprovalStore,
    agent_monitoring_view,
    approvals_view,
    assessments_view,
    intel_view,
    llm_status_view,
    mask_secrets,
    ratelimit_view,
    remediation_view,
    verification_view,
)

__all__ += [
    "InMemoryApprovalStore", "agent_monitoring_view", "approvals_view",
    "assessments_view", "intel_view", "llm_status_view", "mask_secrets",
    "ratelimit_view", "remediation_view", "verification_view",
]
