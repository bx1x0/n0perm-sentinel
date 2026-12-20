"""Workflows for N0PERM SENTINEL.

A workflow is an ordered list of tool steps. Each step is a dict::

    {"tool": <tool name>, "params_template": {<param>: <value>, ...},
     "optional": bool, "target_kind": "host" | "url" | "target"}

``params_template`` values may contain ``{target}``, ``{host}`` and
``{url}`` placeholders, substituted by :func:`run_workflow`:

* ``{target}`` -- the target exactly as supplied by the caller.
* ``{host}``   -- hostname/IP derived from the target (URL targets are
  reduced to their hostname; ``host:port`` to the host part). DNS and
  other host-oriented tools use this.
* ``{url}``    -- a web URL: the target itself if it already is an
  http(s) URL, otherwise ``https://<host>`` for a bare domain/IP.

Steps marked ``optional`` (typically external binaries) may fail -- most
commonly because the binary is not installed, in which case the registry
returns an error :class:`~sentinel.core.models.ToolResult` -- without
failing the workflow. In fact *no* step failure aborts a workflow: every
step is attempted, results are collected, and the summary reports
required vs optional failures separately so callers can decide.

When the registry knows a tool, ``run_workflow`` adapts the template to
the tool's declared spec: the target value is placed under
``spec.target_param`` (in host or URL form as that param name implies)
and template params the tool does not declare are dropped. This keeps
workflows working regardless of whether an adapter calls its target
param ``target``, ``host``, ``domain`` or ``url``.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

__all__ = ["WORKFLOWS", "run_workflow", "analyze_target", "derive_host_url"]


def _step(tool, kind="host", optional=False, **extra_params):
    placeholder = {"host": "{host}", "url": "{url}", "target": "{target}"}[kind]
    template = {"target": placeholder}
    template.update(extra_params)
    return {"tool": tool, "params_template": template,
            "optional": optional, "target_kind": kind}


WORKFLOWS: dict = {
    "recon": {
        "description": "Passive/active reconnaissance: DNS, subdomains, "
                       "HTTP presence, open ports and banners.",
        "steps": [
            _step("dns_records", "host"),
            _step("subdomain_enum", "host"),
            _step("http_probe", "url"),
            _step("robots_sitemap", "url"),
            _step("tcp_port_scan", "host"),
            _step("banner_grabber", "host", optional=True),
            _step("subfinder", "host", optional=True),
            _step("httpx", "url", optional=True),
            _step("nmap", "host", optional=True),
        ],
    },
    "web-assessment": {
        "description": "Web application assessment: headers, TLS, cookies, "
                       "CORS, methods, redirects and content discovery.",
        "steps": [
            _step("http_probe", "url"),
            _step("security_headers_audit", "url"),
            _step("tls_inspect", "host"),
            _step("cookie_audit", "url"),
            _step("cors_check", "url"),
            _step("http_methods_check", "url"),
            _step("open_redirect_check", "url"),
            _step("robots_sitemap", "url"),
            _step("directory_discovery", "url", optional=True),
            _step("httpx", "url", optional=True),
            _step("nuclei", "url", optional=True),
            _step("nikto", "url", optional=True),
            _step("gobuster", "url", optional=True),
            _step("testssl", "host", optional=True),
        ],
    },
    "email-impersonation-check": {
        "description": "Email impersonation resistance: SPF/DKIM/DMARC and "
                       "related DNS records for a domain.",
        "steps": [
            _step("dns_records", "host"),
            _step("email_auth_check", "host"),
            _step("subdomain_enum", "host", optional=True),
            _step("http_probe", "url", optional=True),
        ],
    },
    "cloud-posture": {
        "description": "Cloud / container posture: external scanners where "
                       "installed, plus DNS/TLS context for the target.",
        "steps": [
            _step("dns_records", "host"),
            _step("tls_inspect", "host"),
            _step("security_headers_audit", "url", optional=True),
            _step("prowler", "target", optional=True),
            _step("trivy", "target", optional=True),
            _step("kube-bench", "target", optional=True),
        ],
    },
    "full-assessment": {
        "description": "Recon + web + email assessment in one pass, with "
                       "external scanners where installed.",
        "steps": [
            _step("dns_records", "host"),
            _step("email_auth_check", "host"),
            _step("subdomain_enum", "host"),
            _step("http_probe", "url"),
            _step("security_headers_audit", "url"),
            _step("tls_inspect", "host"),
            _step("cookie_audit", "url"),
            _step("cors_check", "url"),
            _step("http_methods_check", "url"),
            _step("open_redirect_check", "url"),
            _step("robots_sitemap", "url"),
            _step("tcp_port_scan", "host"),
            _step("banner_grabber", "host", optional=True),
            _step("directory_discovery", "url", optional=True),
            _step("subfinder", "host", optional=True),
            _step("httpx", "url", optional=True),
            _step("nmap", "host", optional=True),
            _step("nuclei", "url", optional=True),
            _step("nikto", "url", optional=True),
            _step("gobuster", "url", optional=True),
            _step("testssl", "host", optional=True),
            _step("trivy", "target", optional=True),
            _step("prowler", "target", optional=True),
            _step("kube-bench", "target", optional=True),
        ],
    },
    "api-security": {
        "description": "API security: endpoint discovery, GraphQL "
                       "introspection, CORS/methods, external API scanners.",
        "steps": [
            _step("http_probe", "url"),
            _step("api_endpoint_discovery", "url"),
            _step("graphql_introspection_check", "url"),
            _step("cors_check", "url"),
            _step("http_methods_check", "url"),
            _step("security_headers_audit", "url"),
            _step("graphql-cop", "url", optional=True),
            _step("kiterunner", "url", optional=True),
            _step("zap", "url", optional=True),
        ],
    },
    "email-hardening": {
        "description": "Full email/domain hardening: SPF/DKIM/DMARC, "
                       "DNSSEC, CAA, MTA-STS, TLS-RPT, BIMI.",
        "steps": [
            _step("dns_records", "host"),
            _step("email_auth_check", "host"),
            _step("dnssec_check", "host"),
            _step("caa_check", "host"),
            _step("mta_sts_check", "host"),
            _step("tls_rpt_check", "host"),
            _step("bimi_check", "host", optional=True),
        ],
    },
    "web-hardening": {
        "description": "Browser-side hardening: CSP, HSTS, clickjacking, "
                       "mixed content, SRI, exposed files, cookies.",
        "steps": [
            _step("http_probe", "url"),
            _step("csp_evaluator", "url"),
            _step("hsts_check", "url"),
            _step("clickjacking_check", "url"),
            _step("mixed_content_check", "url"),
            _step("sri_check", "url"),
            _step("exposed_files_check", "url"),
            _step("directory_listing_check", "url"),
            _step("session_cookie_entropy", "url", optional=True),
            _step("subdomain_takeover_check", "url", optional=True),
        ],
    },
    "container-posture": {
        "description": "Container/Kubernetes posture via external scanners "
                       "where installed (read-only adapters).",
        "steps": [
            _step("trivy", "target", optional=True),
            _step("grype", "target", optional=True),
            _step("syft", "target", optional=True),
            _step("kubeaudit", "target", optional=True),
            _step("kubescape", "target", optional=True),
            _step("polaris", "target", optional=True),
            _step("hadolint", "target", optional=True),
            _step("tfsec", "target", optional=True),
            _step("checkov", "target", optional=True),
        ],
    },
}


def derive_host_url(target: str) -> tuple[str, str]:
    """Return ``(host, url)`` derived from a user-supplied target.

    URL target  -> (hostname, target as given)
    bare domain -> (domain, "https://domain")
    host:port   -> (host, "https://host:port")
    IP          -> (ip, "https://ip")  (IPv6 bracketed in the URL)
    email       -> (domain part, "https://domain part")
    anything else -> (target, "https://" + target) best effort; scope
    enforcement in the registry is what actually gates execution.
    """
    t = str(target).strip()
    if "://" in t:
        host = urlparse(t).hostname or t
        return host, t
    if "@" in t and "/" not in t:  # email address
        host = t.rsplit("@", 1)[-1].strip().rstrip(".")
        return host, f"https://{host}"
    host = t.split("/", 1)[0]
    # Strip a :port suffix (but leave bare IPv6 addresses alone).
    if host.count(":") == 1:
        name, _, port = host.partition(":")
        if port.isdigit():
            url_host = f"[{name}]" if ":" in name else name
            return name.rstrip("."), f"https://{url_host}:{port}"
    host = host.strip("[]").rstrip(".")
    url_host = f"[{host}]" if ":" in host else host
    return host, f"https://{url_host}"


def _substitute(value, mapping):
    if isinstance(value, str):
        for key, replacement in mapping.items():
            value = value.replace("{" + key + "}", replacement)
        return value
    return value


def _adapt_params(step, params, registry, host, url, target):
    """Adapt template params to the tool's declared spec, if known."""
    adapter = None
    get = getattr(registry, "get", None)
    if callable(get):
        try:
            adapter = get(step["tool"])
        except Exception:
            adapter = None
    if adapter is None:
        return params
    spec = getattr(adapter, "spec", adapter)
    declared = {p.name for p in getattr(spec, "params", []) or []}
    target_param = getattr(spec, "target_param", None)
    adapted = {}
    for key, value in params.items():
        if key == "target" and target_param and target_param != "target":
            continue  # re-added below under the declared name
        if declared and key not in declared and key != target_param:
            continue  # tool does not declare this param; don't pass it
        adapted[key] = value
    if target_param in ("target", "url", "host", "hostname", "domain"):
        if target_param == "url":
            value = url
        elif target_param in ("host", "hostname", "domain"):
            value = host
        else:
            value = {"host": host, "url": url}.get(step.get("target_kind"), target)
        adapted[target_param] = value
    elif target_param and target_param in params:
        # Explicitly templated non-target param (e.g. trivy's "path"):
        # keep the template value. Otherwise never inject the workflow
        # target into a param that means something else (path/image/...);
        # the registry will return a missing-param error result and the
        # (optional) step is counted as failed-optional, not faked.
        adapted[target_param] = params[target_param]
    elif "target" in adapted and declared and "target" not in declared:
        # Tool takes no target param at all (e.g. local cloud scanners).
        del adapted["target"]
    return adapted


def run_workflow(name, registry, ctx, target, extra_params=None) -> dict:
    """Run workflow ``name`` against ``target`` via ``registry``.

    Every step is attempted through ``registry.run_tool`` (which enforces
    scope and converts failures -- including missing external binaries --
    into error results). A failed step never aborts the workflow.

    ``extra_params`` are merged into every step's params; template values
    (including the target) win on conflict.

    Raises ``ValueError`` for an unknown workflow name.
    """
    if name not in WORKFLOWS:
        raise ValueError(
            f"unknown workflow: {name!r} "
            f"(available: {', '.join(sorted(WORKFLOWS))})")
    workflow = WORKFLOWS[name]
    target = str(target)
    host, url = derive_host_url(target)
    mapping = {"target": target, "host": host, "url": url}

    results = []
    findings = []
    by_severity: dict = {}
    succeeded = failed = skipped = 0
    failed_required = failed_optional = 0

    for step in workflow["steps"]:
        params = dict(extra_params or {})
        for key, value in step["params_template"].items():
            params[key] = _substitute(value, mapping)
        params = _adapt_params(step, params, registry, host, url, target)
        try:
            result = registry.run_tool(step["tool"], ctx, params)
        except Exception as exc:  # registry contract says never raise; be safe
            from sentinel.core.models import ToolResult
            result = ToolResult(tool=step["tool"], target=target, ok=False,
                                error=f"{type(exc).__name__}: {exc}")
        result_dict = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        result_dict["optional"] = bool(step.get("optional"))
        results.append(result_dict)

        step_findings = result_dict.get("findings") or []
        findings.extend(step_findings)
        for finding in step_findings:
            sev = str(finding.get("severity", "info")).lower()
            by_severity[sev] = by_severity.get(sev, 0) + 1

        if result_dict.get("ok"):
            succeeded += 1
        else:
            error = str(result_dict.get("error") or "")
            unavailable = ("not installed" in error or "unknown tool" in error
                           or "no such tool" in error.lower())
            if step.get("optional") and unavailable:
                skipped += 1
            else:
                failed += 1
            if step.get("optional"):
                failed_optional += 1
            else:
                failed_required += 1

    return {
        "workflow": name,
        "target": target,
        "results": results,
        "findings": findings,
        "summary": {
            "total_steps": len(workflow["steps"]),
            "succeeded": succeeded,
            "failed": failed,
            "skipped": skipped,
            "failed_required": failed_required,
            "failed_optional": failed_optional,
            "findings": len(findings),
            "by_severity": by_severity,
        },
    }


_EMAIL_RE = re.compile(r"^[^@\s/]+@[^@\s/]+\.[^@\s/]+$")
_HASH_RE = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256",
                 96: "SHA-384", 128: "SHA-512"}
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$")


def analyze_target(target) -> dict:
    """Classify ``target`` and recommend workflows. Pure/offline."""
    t = str(target).strip()

    if _EMAIL_RE.match(t):
        domain = t.rsplit("@", 1)[-1]
        return {
            "target_type": "email",
            "recommended_workflows": ["email-impersonation-check", "recon"],
            "rationale": f"Email address; check SPF/DKIM/DMARC and DNS "
                         f"posture of its domain ({domain}) for "
                         f"impersonation resistance.",
        }

    if "://" in t:
        parsed = urlparse(t)
        if parsed.scheme in ("http", "https") and parsed.hostname:
            return {
                "target_type": "url",
                "recommended_workflows": ["web-assessment", "recon",
                                          "full-assessment"],
                "rationale": "HTTP(S) URL; assess the web surface first, "
                             "with recon of the underlying host.",
            }
        return {
            "target_type": "unknown",
            "recommended_workflows": [],
            "rationale": "URL-like target with a non-HTTP(S) scheme or no "
                         "hostname; no workflow applies directly.",
        }

    host_part = t.split("/", 1)[0]
    if host_part.count(":") == 1:
        name, _, port = host_part.partition(":")
        if port.isdigit():
            host_part = name
    host_part = host_part.strip("[]").rstrip(".")

    try:
        ipaddress.ip_address(host_part)
        return {
            "target_type": "ip",
            "recommended_workflows": ["recon", "full-assessment"],
            "rationale": "IP address; port/banner recon and a full "
                         "assessment of any web services it hosts.",
        }
    except ValueError:
        pass

    if _HASH_RE.match(t) and len(t) in _HASH_LENGTHS:
        return {
            "target_type": "hash",
            "recommended_workflows": [],
            "rationale": f"{len(t)}-hex-character value, consistent with a "
                         f"{_HASH_LENGTHS[len(t)]} hash; no network workflow "
                         f"applies -- use offline hash identification/cracking "
                         f"tools within your engagement scope.",
        }

    if _DOMAIN_RE.match(host_part):
        return {
            "target_type": "domain",
            "recommended_workflows": ["recon", "web-assessment",
                                      "email-impersonation-check",
                                      "full-assessment"],
            "rationale": "Domain name; start with recon, then web and "
                         "email-impersonation checks, or run the full "
                         "assessment.",
        }

    return {
        "target_type": "unknown",
        "recommended_workflows": [],
        "rationale": "Target is not a recognisable domain, IP, URL, email "
                     "or hash; no workflow recommended.",
    }
