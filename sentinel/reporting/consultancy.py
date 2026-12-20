"""Consultancy-grade reporting for N0PERM SENTINEL (stdlib only).

Renderers accept findings as ``Finding`` objects or plain dicts (as from
``Finding.to_dict()``), plus optional enrichment / threat-intel mappings,
engagement metadata, and timeline/audit entries::

    render_consultancy_markdown(findings, engagement="Acme Q3",
                                metadata={...}, enriched={...},
                                timeline=[...], audit=[...], tools=[...])
    render_consultancy_html(...)          # same inputs, self-contained HTML
    assessment_comparison(old, new)       # -> dict
    render_comparison_markdown(old, new)  # or render_comparison_markdown(cmp)

``engagement`` may also be a metadata dict (then it doubles as
``metadata``). ``enriched``/``intel`` may be a mapping keyed by finding
``id``, ``fingerprint``, ``title`` or ``"tool|target|title"`` whose values
are dicts (e.g. ``{"cvss": 9.8, "epss": 0.42, "cve": "CVE-..."}``), a
mapping with a ``"findings"`` sub-mapping of that shape, or a list aligned
with ``findings``. Secret-looking metadata/enrichment keys (token,
password, secret, api_key, credential, ...) are never rendered.

Compliance mapping is a documented keyword/category *heuristic*: it is a
mapping aid for triage conversations, not a certification, audit opinion,
or attestation of compliance with OWASP / CIS / NIST CSF.

HTML output uses the N0PERM identity -- ivory ``#FAF6EE``, forest
``#12261D``, burnt orange ``#A63D0A`` -- is fully self-contained (inline
CSS, no external assets, no scripts) and escapes every piece of
finding/metadata text with :func:`html.escape`. Reference URLs are only
linked when they parse as http(s). Markdown table cells are pipe-escaped
and spreadsheet-formula prefixes (``= + - @`` ...) are neutralised, as in
:func:`csv_safe`, so tables pasted into a spreadsheet stay inert.
"""
from __future__ import annotations

import csv
import html
import io
import re
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

from sentinel.reporting import severity_summary, sort_findings
from sentinel.reporting.extra import executive_summary

__all__ = [
    "render_consultancy_markdown", "render_consultancy_html",
    "render_consultancy_csv", "assessment_comparison",
    "render_comparison_markdown", "render_comparison_html",
    "compliance_mapping", "remediation_for", "finding_category",
    "risk_score", "affected_assets", "csv_safe",
    "REMEDIATION_LIBRARY", "COMPLIANCE_RULES", "SEVERITY_WEIGHTS",
]

_SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_WEIGHTS = {"critical": 100, "high": 75, "medium": 50,
                    "low": 25, "info": 5}
_PRIORITY = {"critical": "P1 - immediate", "high": "P1 - immediate",
             "medium": "P2 - planned", "low": "P3 - backlog",
             "info": "P4 - informational"}
_SECRET_KEY = re.compile(
    r"(token|password|passwd|secret|api[_-]?key|credential|private[_-]?key"
    r"|authorization|cookie|session)", re.I)

# ---------------------------------------------------------------------------
# Category / remediation / compliance heuristic
# ---------------------------------------------------------------------------
# Ordered: first keyword hit wins, so specific classes precede generic ones.
# Each rule: (category, keywords, cwe, owasp_top10_2021, cis_controls_v8,
#            nist_csf_2_0)
COMPLIANCE_RULES = [
    ("sql-injection", ("sql injection", "sqli", "union select"),
     "CWE-89", "A03:2021 Injection", "CIS 16.5", "PR.DS-01 / PR.IP-01"),
    ("injection", ("command injection", "code injection", "injection",
                   "rce", "remote code execution", "template injection",
                   "ssti", "ldap injection", "xpath"),
     "CWE-78/CWE-94", "A03:2021 Injection", "CIS 16.5", "PR.DS-01 / PR.IP-01"),
    ("xss", ("cross-site scripting", "cross site scripting", "xss",
             "reflected script", "stored script"),
     "CWE-79", "A03:2021 Injection", "CIS 16.5", "PR.DS-01"),
    ("ssrf", ("ssrf", "server-side request forgery",
              "server side request forgery"),
     "CWE-918", "A10:2021 Server-Side Request Forgery", "CIS 13.4",
     "PR.AC-05 / DE.CM-01"),
    ("xxe-deserialization", ("xxe", "xml external entity", "deserialization",
                             "deserialisation", "untrusted data"),
     "CWE-611/CWE-502", "A08:2021 Software and Data Integrity Failures",
     "CIS 16.5", "PR.DS-01 / PR.IP-01"),
    ("csrf", ("csrf", "cross-site request forgery", "samesite"),
     "CWE-352", "A01:2021 Broken Access Control", "CIS 16.5", "PR.AC-01"),
    ("access-control", ("access control", "authorization", "authorisation",
                        "idor", "privilege escalation", "admin panel",
                        "admin exposed", "unauthenticated access",
                        "broken access", "directory listing",
                        "path traversal", "directory traversal"),
     "CWE-862/CWE-863", "A01:2021 Broken Access Control", "CIS 3.3 / 5.4",
     "PR.AC-01 / PR.AC-04"),
    ("authentication", ("authentication", "login", "password", "credential",
                        "brute force", "mfa", "multi-factor", "session",
                        "jwt", "token", "default credentials"),
     "CWE-287/CWE-798", "A07:2021 Identification and Authentication Failures",
     "CIS 5.2 / 6.3", "PR.AC-01 / PR.AC-07"),
    ("secrets-exposure", ("secret", "api key", "private key", "exposed key",
                          "leaked", ".env", "credentials exposed"),
     "CWE-798/CWE-200", "A02:2021 Cryptographic Failures", "CIS 3.11",
     "PR.DS-01 / PR.AC-01"),
    ("cryptography-tls", ("tls", "ssl", "certificate", "cipher", "encryption",
                          "cryptograph", "weak hash", "md5", "sha1",
                          "hsts", "https"),
     "CWE-327/CWE-295", "A02:2021 Cryptographic Failures", "CIS 3.10",
     "PR.DS-02"),
    ("security-headers", ("content-security-policy", "csp", "x-frame",
                          "security header", "header missing",
                          "missing header", "clickjacking", "nosniff",
                          "referrer-policy", "permissions-policy"),
     "CWE-693", "A05:2021 Security Misconfiguration", "CIS 4.1",
     "PR.IP-01"),
    ("email-authentication", ("spf", "dkim", "dmarc", "email spoof",
                              "mail spoof", "mx record"),
     "CWE-290", "A05:2021 Security Misconfiguration", "CIS 9.5",
     "PR.DS-02 / PR.AT-01"),
    ("dns", ("dns", "zone transfer", "subdomain takeover", "dangling",
             "dnssec", "caa record"),
     "CWE-350", "A05:2021 Security Misconfiguration", "CIS 13.4",
     "PR.AC-05 / DE.CM-01"),
    ("vulnerable-component", ("outdated", "vulnerable version", "cve-",
                              "end of life", "eol", "unpatched",
                              "known vulnerability", "component"),
     "CWE-1104", "A06:2021 Vulnerable and Outdated Components",
     "CIS 2.2 / 7.4", "ID.RA-01 / PR.IP-12"),
    ("file-upload", ("file upload", "unrestricted upload", "upload"),
     "CWE-434", "A04:2021 Insecure Design", "CIS 16.5", "PR.DS-01"),
    ("logging-monitoring", ("logging", "monitoring", "audit log",
                            "no logs", "alerting"),
     "CWE-778", "A09:2021 Security Logging and Monitoring Failures",
     "CIS 8.2 / 8.11", "DE.CM-01 / DE.AE-02"),
    ("network-exposure", ("open port", "exposed service", "port scan",
                          "telnet", "ftp", "smb", "rdp", "database exposed",
                          "publicly accessible", "firewall"),
     "CWE-668", "A05:2021 Security Misconfiguration", "CIS 4.4 / 13.4",
     "PR.AC-05 / PR.IP-01"),
    ("information-disclosure", ("information disclosure", "version disclosure",
                                "banner", "stack trace", "error message",
                                "sensitive data", "data exposure",
                                "exposed file", "backup file"),
     "CWE-200/CWE-201", "A01:2021 Broken Access Control", "CIS 3.3",
     "PR.DS-01"),
    ("misconfiguration", ("misconfigur", "default configuration",
                          "debug mode", "cors", "verbose error"),
     "CWE-16", "A05:2021 Security Misconfiguration", "CIS 4.1",
     "PR.IP-01"),
]

REMEDIATION_LIBRARY = {
    "sql-injection": "Use parameterised queries / prepared statements for "
        "every database call, apply least-privilege database accounts, and "
        "add regression tests with injection payloads. Never build SQL by "
        "string concatenation.",
    "injection": "Pass user input as data, never as code or shell text: use "
        "parameterised APIs / argv arrays (no shell), allow-list expected "
        "values, and validate type and length server-side.",
    "xss": "Contextually output-encode all untrusted data, prefer framework "
        "auto-escaping, sanitise any intentional HTML with an allow-list "
        "sanitiser, and deploy a restrictive Content-Security-Policy.",
    "ssrf": "Allow-list outbound destinations (scheme + host), block "
        "link-local/metadata and private ranges at egress, disable "
        "redirect-following to unvalidated hosts, and use a dedicated "
        "egress proxy where possible.",
    "xxe-deserialization": "Disable DTDs/external entities in XML parsers "
        "and never deserialise untrusted data with native object "
        "serialisation; use signed, schema-validated data formats instead.",
    "csrf": "Require unguessable anti-CSRF tokens on state-changing "
        "requests, set SameSite=Lax/Strict session cookies, and verify "
        "Origin/Referer as defence in depth.",
    "access-control": "Enforce authorisation server-side on every object "
        "and function (deny by default), remove or authenticate exposed "
        "administrative surfaces, and add tests that a lower-privileged "
        "account cannot reach them.",
    "authentication": "Enforce strong unique passwords with breached-password "
        "screening, rate-limit and lock out brute force, require MFA for "
        "privileged access, rotate/remove default credentials, and use "
        "short-lived, securely-flagged session tokens.",
    "secrets-exposure": "Revoke and rotate the exposed secret immediately, "
        "purge it from history/artifacts, move secrets to a managed vault, "
        "and add secret scanning to CI and pre-commit.",
    "cryptography-tls": "Serve TLS 1.2+ (prefer 1.3) with modern ciphers and "
        "a valid, monitored certificate, enable HSTS, redirect HTTP to "
        "HTTPS, and replace weak hashes/algorithms (MD5/SHA1) with current "
        "equivalents (SHA-256+, Argon2/bcrypt for passwords).",
    "security-headers": "Add the missing response headers (Content-Security-"
        "Policy, X-Content-Type-Options: nosniff, frame-ancestors/"
        "X-Frame-Options, Referrer-Policy, Permissions-Policy) at the "
        "application or edge, and verify them on every route including "
        "error pages.",
    "email-authentication": "Publish SPF (-all), DKIM signing and a DMARC "
        "policy progressing to p=reject with aggregate reporting, and "
        "monitor reports for unauthorised senders.",
    "dns": "Remove dangling records, restrict zone transfers, enable DNSSEC "
        "and CAA where supported, and keep an inventoried, reviewed DNS "
        "change process.",
    "vulnerable-component": "Upgrade to a supported, patched version, "
        "remove unused components, pin and inventory dependencies (SBOM), "
        "and subscribe to vendor advisories with a patch SLA.",
    "file-upload": "Allow-list file types by content inspection, store "
        "uploads outside the web root with generated names, scan them, "
        "and serve them with safe Content-Type/Content-Disposition.",
    "logging-monitoring": "Log authentication, authorisation and "
        "administrative events centrally with tamper-evident storage, "
        "alert on anomalies, and test detection with the finding scenario.",
    "network-exposure": "Close or firewall the exposed service to only the "
        "networks that need it, prefer private/VPN access for management "
        "planes, and replace clear-text protocols with encrypted ones.",
    "information-disclosure": "Remove the disclosed data/version detail from "
        "responses, return generic errors to clients (detail in server "
        "logs only), and check caches, backups and error paths too.",
    "misconfiguration": "Apply a hardened baseline configuration, disable "
        "debug/default features in production, restrict CORS to explicit "
        "trusted origins, and codify the configuration (IaC) with drift "
        "checks.",
    "general": "Confirm the finding against the evidence, fix the root "
        "cause in the owning component, add a regression test or check, "
        "and re-run this assessment to verify the finding is gone.",
}
# Keyword aliases so remediation_for("csp") / ("tls") etc. also resolve.
for _cat, _kws, *_rest in COMPLIANCE_RULES:
    for _kw in _kws:
        REMEDIATION_LIBRARY.setdefault(_kw, REMEDIATION_LIBRARY[_cat])

_DEFAULT_MAPPING = {
    "category": "general", "cwe": "CWE-693 (protection mechanism failure)",
    "owasp": "A05:2021 Security Misconfiguration (heuristic default)",
    "cis": "CIS 4.1", "nist_csf": "PR.IP-01",
    "basis": "no keyword/category rule matched; default mapping",
}


def _finding_text(finding) -> str:
    if isinstance(finding, str):
        return finding.lower()
    d = _normalise_one(finding)
    return " ".join([d["tool"], d["title"], d["description"],
                     d.get("category", "")]).lower()


def finding_category(finding) -> str:
    """Heuristic category for a finding (or bare keyword/title string)."""
    text = _finding_text(finding)
    for category, keywords, *_ in COMPLIANCE_RULES:
        if any(kw in text for kw in keywords):
            return category
    return "general"


def compliance_mapping(finding) -> dict:
    """OWASP/CIS/NIST-CSF/CWE mapping aid for one finding (heuristic)."""
    text = _finding_text(finding)
    for category, keywords, cwe, owasp, cis, nist in COMPLIANCE_RULES:
        hit = next((kw for kw in keywords if kw in text), None)
        if hit:
            return {"category": category, "cwe": cwe, "owasp": owasp,
                    "cis": cis, "nist_csf": nist,
                    "basis": f"matched keyword {hit!r}",
                    "heuristic": True}
    return dict(_DEFAULT_MAPPING, heuristic=True)


def remediation_for(finding) -> str:
    """Recommendation text for a finding, category, or keyword."""
    if isinstance(finding, str) and finding.lower() in REMEDIATION_LIBRARY:
        return REMEDIATION_LIBRARY[finding.lower()]
    return REMEDIATION_LIBRARY.get(finding_category(finding),
                                   REMEDIATION_LIBRARY["general"])


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _normalise_one(finding) -> dict:
    """Finding/dict -> flat dict incl. category/status/fingerprint extras."""
    from sentinel.reporting import _as_dict  # shared normalisation
    d = _as_dict(finding)
    raw = finding if isinstance(finding, dict) else {}
    d["category"] = str(raw.get("category", "") or "")
    d["status"] = str(raw.get("status", "") or "")
    d["fingerprint"] = str(raw.get("fingerprint", "") or "")
    if not d["fingerprint"] and hasattr(finding, "fingerprint"):
        try:
            d["fingerprint"] = str(finding.fingerprint)
        except Exception:
            pass
    return d


def _normalise(findings) -> list:
    ordered = sort_findings(findings)
    # sort_findings drops extras; re-attach by position-independent key.
    extras = {}
    for f in findings or []:
        d = _normalise_one(f)
        extras.setdefault(_identity(d), d)
    for d in ordered:
        extra = extras.get(_identity(d), {})
        for key in ("category", "status", "fingerprint"):
            d[key] = extra.get(key, "")
    return ordered


def _identity(d: dict) -> str:
    return "|".join(str(d.get(k, "")).strip().lower()
                    for k in ("tool", "target", "title"))


def csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in a text cell."""
    text = "" if value is None else str(value)
    if text and text[0] in "=+@\t\r":
        return "'" + text
    if text.startswith("-") and len(text) > 1 and not text[1].isdigit():
        return "'" + text
    return text


def _md_cell(value) -> str:
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    return csv_safe(text.strip())


def _md_text(value) -> str:
    return str(value if value is not None else "").strip()


def _clean_mapping(mapping) -> list:
    """(key, value) pairs with secret-looking keys dropped, values flattened."""
    pairs = []
    if not isinstance(mapping, dict):
        return pairs
    for key in sorted(mapping, key=lambda k: str(k).lower()):
        if _SECRET_KEY.search(str(key)):
            continue
        value = mapping[key]
        if value is None or value == "" or value == [] or value == {}:
            continue
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value)
        elif isinstance(value, dict):
            value = "; ".join(f"{k}: {v}" for k, v in sorted(
                value.items(), key=lambda kv: str(kv[0]).lower())
                if not _SECRET_KEY.search(str(k)))
        pairs.append((str(key), str(value)))
    return pairs


def _split_inputs(findings, engagement, metadata, enriched, intel):
    meta = {}
    label = ""
    if isinstance(engagement, dict):
        meta.update(engagement)
        label = str(engagement.get("engagement")
                    or engagement.get("name")
                    or engagement.get("client") or "")
    elif engagement:
        label = str(engagement)
    if isinstance(metadata, dict):
        meta.update(metadata)
        label = label or str(meta.get("engagement") or meta.get("name")
                             or meta.get("client") or "")
    if label and "engagement" not in meta:
        meta["engagement"] = label
    enrichment = {}
    for source in (enriched, intel):
        if isinstance(source, dict):
            inner = source.get("findings")
            enrichment.update(inner if isinstance(inner, dict) else source)
        elif isinstance(source, (list, tuple)):
            for finding, extra in zip(findings or [], source):
                if isinstance(extra, dict) and extra:
                    enrichment[_identity(_normalise_one(finding))] = extra
    return label, meta, enrichment


def _enrichment_for(finding: dict, enrichment: dict) -> dict:
    for key in (finding.get("id"), finding.get("fingerprint"),
                finding.get("title"), _identity(finding)):
        if key and isinstance(enrichment.get(key), dict):
            return enrichment[key]
    return {}


def risk_score(finding, enrichment=None) -> int:
    """0-100 prioritisation score: severity weight + CVSS/EPSS if enriched."""
    d = finding if isinstance(finding, dict) and "severity" in finding \
        else _normalise_one(finding)
    score = SEVERITY_WEIGHTS.get(str(d.get("severity", "info")).lower(), 5)
    extra = enrichment or {}
    try:
        if extra.get("cvss") is not None:
            score = max(score, round(float(extra["cvss"]) * 10))
    except (TypeError, ValueError):
        pass
    try:
        if extra.get("epss") is not None:
            score += round(min(max(float(extra["epss"]), 0.0), 1.0) * 10)
    except (TypeError, ValueError):
        pass
    return max(0, min(100, score))


def affected_assets(findings) -> list:
    """Assets (targets) with finding counts, worst severity, tools."""
    assets: dict[str, dict] = {}
    for d in _normalise(findings):
        target = d["target"] or "(unspecified)"
        asset = assets.setdefault(target, {
            "target": target, "findings": 0,
            "by_severity": {s: 0 for s in _SEVERITIES},
            "worst_severity": "info", "tools": set()})
        asset["findings"] += 1
        asset["by_severity"][d["severity"]] += 1
        if _SEVERITIES.index(d["severity"]) < \
                _SEVERITIES.index(asset["worst_severity"]):
            asset["worst_severity"] = d["severity"]
        if d["tool"]:
            asset["tools"].add(d["tool"])
    result = []
    for asset in assets.values():
        asset = dict(asset, tools=sorted(asset["tools"]))
        result.append(asset)
    result.sort(key=lambda a: (_SEVERITIES.index(a["worst_severity"]),
                               -a["findings"], a["target"].lower()))
    return result


def _timeline_entries(timeline, audit) -> list:
    entries = []
    for source, kind in ((timeline, "timeline"), (audit, "audit")):
        for item in source or []:
            if isinstance(item, dict):
                when = str(item.get("ts") or item.get("time")
                           or item.get("timestamp")
                           or item.get("created_at") or "")
                what = str(item.get("event") or item.get("action")
                           or item.get("tool") or item.get("title") or kind)
                detail = str(item.get("detail") or item.get("description")
                             or item.get("target") or "")
                if item.get("ok") is not None:
                    detail = (detail + " " if detail else "") + \
                        f"({'ok' if item['ok'] else 'failed'})"
                entries.append({"when": when, "event": what,
                                "detail": detail.strip()})
            elif item:
                entries.append({"when": "", "event": str(item), "detail": ""})
    entries.sort(key=lambda e: e["when"])
    return entries


def _tools_used(findings, tools) -> list:
    names = {}
    for d in findings:
        if d["tool"]:
            names.setdefault(d["tool"], "")
    for tool in tools or []:
        if isinstance(tool, dict):
            name = str(tool.get("name") or tool.get("tool") or "")
            detail = str(tool.get("description") or tool.get("kind")
                          or tool.get("binary") or "")
        else:
            name, detail = str(tool), ""
        if name:
            names[name] = detail or names.get(name, "")
    return [{"name": n, "detail": names[n]} for n in sorted(names)]


def _generated_at(value=None) -> str:
    return str(value) if value else datetime.now(timezone.utc).isoformat(
        timespec="seconds")


def _prepare(findings, engagement, metadata, enriched, intel):
    label, meta, enrichment = _split_inputs(
        findings, engagement, metadata, enriched, intel)
    ordered = _normalise(findings)
    for d in ordered:
        d["_enrichment"] = _enrichment_for(d, enrichment)
        d["_mapping"] = compliance_mapping(d)
        d["_remediation"] = remediation_for(d)
        d["_risk"] = risk_score(d, d["_enrichment"])
    return label, meta, ordered


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def render_consultancy_markdown(findings, engagement="", metadata=None,
                                enriched=None, intel=None, timeline=None,
                                audit=None, tools=None,
                                generated_at=None) -> str:
    """Consultancy-grade Markdown report (see module docstring)."""
    label, meta, ordered = _prepare(findings, engagement, metadata,
                                    enriched, intel)
    summary = severity_summary(ordered)
    by_sev, total = summary["by_severity"], summary["total"]
    assets = affected_assets(ordered)
    entries = _timeline_entries(timeline, audit)
    tool_list = _tools_used(ordered, tools)
    scope = meta.get("scope") if isinstance(meta.get("scope"), dict) else {}
    methodology = str(meta.get("methodology") or
                      "Automated checks run with N0PERM SENTINEL within "
                      "the authorised scope, followed by manual review of "
                      "the recorded evidence. Only targets in scope were "
                      "tested; findings state what the checks observed.")

    lines = ["# N0PERM SENTINEL — Consultancy Assessment Report", ""]
    for key, value in _clean_mapping(
            {k: v for k, v in meta.items() if k != "scope"}):
        lines.append(f"- {key.replace('_', ' ').title()}: {_md_cell(value)}")
    if not label:
        lines.append("- Engagement: (unspecified)")
    lines += [f"- Generated: {_generated_at(generated_at)}",
              f"- Total findings: {total}", ""]

    lines += ["## Executive summary", ""]
    # Reuse the factual summary, minus its own title block.
    body = executive_summary(ordered, label).splitlines()[3:]
    if label and body and body[0].startswith("Engagement:"):
        body = body[2:] if len(body) > 1 and body[1] == "" else body[1:]
    lines += body + [""]

    lines += ["## Scope and methodology", "", _md_text(methodology), ""]
    if scope:
        lines += ["| Scope item | Value |", "| --- | --- |"]
        lines += [f"| {_md_cell(k)} | {_md_cell(v)} |"
                  for k, v in _clean_mapping(scope)]
        lines.append("")
    elif meta.get("scope"):
        lines += [f"Scope: {_md_text(meta['scope'])}", ""]
    lines += ["Limitations: automated checks can miss issues that need "
              "authenticated, business-logic or manual testing, and a "
              "finding's absence is not proof a target is secure. "
              "Compliance mappings in this report are a heuristic mapping "
              "aid, not a certification or audit opinion.", ""]

    lines += ["## Severity distribution", "",
              "| Severity | Count | Share |", "| --- | ---: | ---: |"]
    for name in _SEVERITIES:
        share = f"{100 * by_sev[name] / total:.0f}%" if total else "0%"
        lines.append(f"| {name} | {by_sev[name]} | {share} |")
    lines.append("")

    lines += ["## Risk prioritisation", ""]
    if ordered:
        lines += ["| Priority | Risk score | Severity | Finding | Target | "
                  "Category |",
                  "| --- | ---: | --- | --- | --- | --- |"]
        for d in sorted(ordered, key=lambda f: -f["_risk"]):
            lines.append(
                f"| {_PRIORITY[d['severity']]} | {d['_risk']} | "
                f"{d['severity']} | {_md_cell(d['title'] or '(untitled)')} "
                f"| {_md_cell(d['target'])} | {d['_mapping']['category']} |")
    else:
        lines.append("No findings to prioritise.")
    lines.append("")

    lines += ["## Affected assets", ""]
    if assets:
        lines += ["| Asset | Findings | Worst severity | Tools |",
                  "| --- | ---: | --- | --- |"]
        for a in assets:
            lines.append(f"| {_md_cell(a['target'])} | {a['findings']} | "
                         f"{a['worst_severity']} | "
                         f"{_md_cell(', '.join(a['tools']))} |")
    else:
        lines.append("No affected assets recorded.")
    lines.append("")

    lines += ["## Technical findings", ""]
    if not ordered:
        lines += ["No findings recorded.", ""]
    for i, d in enumerate(ordered, 1):
        m = d["_mapping"]
        lines += [f"### {i}. [{d['severity']}] "
                  f"{_md_cell(d['title'] or '(untitled)')}", "",
                  f"- Tool: `{_md_cell(d['tool'])}`",
                  f"- Target: `{_md_cell(d['target'])}`",
                  f"- Category: {m['category']} ({m['cwe']})",
                  f"- Risk score: {d['_risk']}/100 "
                  f"({_PRIORITY[d['severity']]})"]
        if d.get("status"):
            lines.append(f"- Status: {_md_cell(d['status'])}")
        if d["created_at"]:
            lines.append(f"- Recorded: {_md_cell(d['created_at'])}")
        for key, value in _clean_mapping(d["_enrichment"]):
            lines.append(f"- {key}: {_md_cell(value)}")
        if d["description"]:
            lines += ["", _md_text(d["description"])]
        if d["evidence"]:
            lines += ["", "Evidence:", "", "```",
                      d["evidence"].replace("```", "` ` `"), "```"]
        lines += ["", f"**Remediation:** {d['_remediation']}"]
        if d["references"]:
            lines += ["", "References:"]
            lines += [f"- {_md_cell(r)}" for r in d["references"]]
        lines.append("")

    lines += ["## Compliance mapping (heuristic aid, not certification)", "",
              "Mappings are inferred from finding category/keywords "
              f"({'; '.join(sorted({d['_mapping']['basis'] for d in ordered})) or 'no findings'}). "
              "They help scope remediation conversations; they do not "
              "certify compliance with any framework.", ""]
    if ordered:
        lines += ["| Finding | Category | CWE | OWASP Top 10 | CIS Controls "
                  "v8 | NIST CSF 2.0 |", "| --- | --- | --- | --- | --- | --- |"]
        seen = set()
        for d in ordered:
            key = (d["title"], d["_mapping"]["category"])
            if key in seen:
                continue
            seen.add(key)
            m = d["_mapping"]
            lines.append(f"| {_md_cell(d['title'] or '(untitled)')} | "
                         f"{m['category']} | {_md_cell(m['cwe'])} | "
                         f"{_md_cell(m['owasp'])} | {_md_cell(m['cis'])} | "
                         f"{_md_cell(m['nist_csf'])} |")
        lines.append("")

    lines += ["## Assessment timeline", ""]
    if entries:
        lines += ["| When | Event | Detail |", "| --- | --- | --- |"]
        lines += [f"| {_md_cell(e['when'])} | {_md_cell(e['event'])} | "
                  f"{_md_cell(e['detail'])} |" for e in entries]
    else:
        lines.append("No timeline or audit entries were supplied.")
    lines += ["", "## Appendix: tools used", ""]
    if tool_list:
        lines += [f"- `{_md_cell(t['name'])}`"
                  + (f" — {_md_cell(t['detail'])}" if t["detail"] else "")
                  for t in tool_list]
    else:
        lines.append("No tools recorded.")
    lines += ["", "---",
              "Generated by N0PERM SENTINEL. Verify each finding against "
              "its evidence before acting; re-run the same checks after "
              "remediation to confirm closure.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_BADGE = {"critical": "#A63D0A", "high": "#C05621", "medium": "#975A16",
          "low": "#2F5D50", "info": "#5A6B62"}
_CSS = """
body{background:#FAF6EE;color:#12261D;font-family:Georgia,serif;margin:0;
 padding:2rem 1rem;line-height:1.55}
main{max-width:60rem;margin:0 auto}
header{background:#12261D;color:#FAF6EE;border-radius:8px;padding:1.5rem 2rem}
header h1{margin:0 0 .25rem;font-size:1.55rem;letter-spacing:.03em}
header .accent{color:#E08A4C} header p{margin:.15rem 0;color:#D8D2C4}
h2{border-bottom:2px solid #A63D0A;padding-bottom:.3rem;margin-top:2.2rem}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
th,td{border:1px solid #C9C2AE;padding:.35rem .7rem;text-align:left;
 vertical-align:top} th{background:#12261D;color:#FAF6EE}
.finding{background:#FFFFFF;border:1px solid #DDD6C2;border-left:5px solid #A63D0A;
 border-radius:6px;padding:1rem 1.25rem;margin:1rem 0}
.finding h3{margin:.2rem 0 .5rem}.meta{color:#43544B;font-size:.9rem;margin:.1rem 0}
.badge{display:inline-block;color:#FAF6EE;border-radius:999px;padding:.1rem .65rem;
 font-size:.78rem;font-weight:bold;text-transform:uppercase;letter-spacing:.06em}
.bar{background:#E7DFCB;border-radius:4px;height:.8rem;min-width:6rem}
.bar span{display:block;height:100%;border-radius:4px}
pre{background:#12261D;color:#FAF6EE;border-radius:6px;padding:.8rem 1rem;
 overflow-x:auto;white-space:pre-wrap;word-break:break-word;font-size:.85rem}
a{color:#A63D0A} footer{color:#5A6B62;font-size:.85rem;margin-top:2.5rem}
""".strip()


def _ref_html(ref: str) -> str:
    parsed = urlparse(ref)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return (f'<a href="{html.escape(ref, quote=True)}">'
                f'{html.escape(ref)}</a>')
    return html.escape(ref)


def render_consultancy_html(findings, engagement="", metadata=None,
                            enriched=None, intel=None, timeline=None,
                            audit=None, tools=None, generated_at=None) -> str:
    """Self-contained, fully-escaped consultancy HTML report."""
    esc = html.escape
    label, meta, ordered = _prepare(findings, engagement, metadata,
                                    enriched, intel)
    summary = severity_summary(ordered)
    by_sev, total = summary["by_severity"], summary["total"]
    assets = affected_assets(ordered)
    entries = _timeline_entries(timeline, audit)
    tool_list = _tools_used(ordered, tools)
    scope = meta.get("scope") if isinstance(meta.get("scope"), dict) else {}
    methodology = str(meta.get("methodology") or
                      "Automated checks run with N0PERM SENTINEL within "
                      "the authorised scope, followed by manual review of "
                      "the recorded evidence. Only targets in scope were "
                      "tested; findings state what the checks observed.")

    meta_rows = "".join(
        f"<tr><th>{esc(k.replace('_', ' ').title())}</th><td>{esc(v)}</td></tr>"
        for k, v in _clean_mapping(
            {k: v for k, v in meta.items() if k != "scope"}))
    exec_body = executive_summary(ordered, label).splitlines()[3:]
    if label and exec_body and exec_body[0].startswith("Engagement:"):
        exec_body = exec_body[2:] if len(exec_body) > 1 \
            and exec_body[1] == "" else exec_body[1:]
    exec_html = "".join(f"<p>{esc(line)}</p>" for line in exec_body if line)

    sev_rows = ""
    for name in _SEVERITIES:
        share = (100 * by_sev[name] / total) if total else 0
        sev_rows += (
            f'<tr><td><span class="badge" style="background:{_BADGE[name]}">'
            f'{esc(name)}</span></td><td>{by_sev[name]}</td>'
            f'<td>{share:.0f}%</td><td><div class="bar">'
            f'<span style="width:{share:.0f}%;background:{_BADGE[name]}">'
            f'</span></div></td></tr>')

    risk_rows = "".join(
        f"<tr><td>{esc(_PRIORITY[d['severity']])}</td><td>{d['_risk']}</td>"
        f"<td>{esc(d['severity'])}</td><td>{esc(d['title'] or '(untitled)')}"
        f"</td><td>{esc(d['target'])}</td>"
        f"<td>{esc(d['_mapping']['category'])}</td></tr>"
        for d in sorted(ordered, key=lambda f: -f["_risk"]))
    asset_rows = "".join(
        f"<tr><td>{esc(a['target'])}</td><td>{a['findings']}</td>"
        f"<td>{esc(a['worst_severity'])}</td>"
        f"<td>{esc(', '.join(a['tools']))}</td></tr>" for a in assets)

    cards = []
    for i, d in enumerate(ordered, 1):
        m = d["_mapping"]
        parts = [
            '<article class="finding">',
            f'<span class="badge" style="background:{_BADGE[d["severity"]]}">'
            f'{esc(d["severity"])}</span>',
            f"<h3>{i}. {esc(d['title'] or '(untitled)')}</h3>",
            f'<p class="meta">Tool: {esc(d["tool"])} &middot; Target: '
            f'{esc(d["target"])} &middot; Category: {esc(m["category"])} '
            f'({esc(m["cwe"])}) &middot; Risk: {d["_risk"]}/100</p>',
        ]
        if d.get("status"):
            parts.append(f'<p class="meta">Status: {esc(d["status"])}</p>')
        for key, value in _clean_mapping(d["_enrichment"]):
            parts.append(f'<p class="meta">{esc(key)}: {esc(value)}</p>')
        if d["description"]:
            parts.append(f"<p>{esc(d['description'])}</p>")
        if d["evidence"]:
            parts.append(f"<pre>{esc(d['evidence'])}</pre>")
        parts.append(f"<p><strong>Remediation:</strong> "
                     f"{esc(d['_remediation'])}</p>")
        if d["references"]:
            refs = "".join(f"<li>{_ref_html(r)}</li>"
                           for r in d["references"])
            parts.append(f"<p>References:</p><ul>{refs}</ul>")
        parts.append("</article>")
        cards.append("\n".join(parts))

    compliance_rows, seen = "", set()
    for d in ordered:
        key = (d["title"], d["_mapping"]["category"])
        if key in seen:
            continue
        seen.add(key)
        m = d["_mapping"]
        compliance_rows += (
            f"<tr><td>{esc(d['title'] or '(untitled)')}</td>"
            f"<td>{esc(m['category'])}</td><td>{esc(m['cwe'])}</td>"
            f"<td>{esc(m['owasp'])}</td><td>{esc(m['cis'])}</td>"
            f"<td>{esc(m['nist_csf'])}</td></tr>")

    timeline_rows = "".join(
        f"<tr><td>{esc(e['when'])}</td><td>{esc(e['event'])}</td>"
        f"<td>{esc(e['detail'])}</td></tr>" for e in entries)
    scope_html = ""
    if scope:
        rows = "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>"
                       for k, v in _clean_mapping(scope))
        scope_html = f"<table>{rows}</table>"
    elif meta.get("scope"):
        scope_html = f"<p>Scope: {esc(str(meta['scope']))}</p>"
    tools_html = "".join(
        f"<li><code>{esc(t['name'])}</code>"
        + (f" — {esc(t['detail'])}" if t["detail"] else "") + "</li>"
        for t in tool_list)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>N0PERM SENTINEL Consultancy Report</title>
<style>
{_CSS}
</style>
</head>
<body>
<main>
<header>
<h1>N0PERM <span class="accent">SENTINEL</span> Consultancy Assessment Report</h1>
{f"<p>Engagement: {esc(label)}</p>" if label else ""}
<p>Generated: {esc(_generated_at(generated_at))} &middot; Total findings: {total}</p>
</header>
{f"<table>{meta_rows}</table>" if meta_rows else ""}
<h2>Executive summary</h2>
{exec_html}
<h2>Scope and methodology</h2>
<p>{esc(methodology)}</p>
{scope_html}
<p>Limitations: automated checks can miss issues that need authenticated,
business-logic or manual testing, and a finding's absence is not proof a
target is secure. Compliance mappings are a heuristic mapping aid, not a
certification or audit opinion.</p>
<h2>Severity distribution</h2>
<table><tr><th>Severity</th><th>Count</th><th>Share</th><th></th></tr>
{sev_rows}</table>
<h2>Risk prioritisation</h2>
{f"<table><tr><th>Priority</th><th>Risk score</th><th>Severity</th><th>Finding</th><th>Target</th><th>Category</th></tr>{risk_rows}</table>" if risk_rows else "<p>No findings to prioritise.</p>"}
<h2>Affected assets</h2>
{f"<table><tr><th>Asset</th><th>Findings</th><th>Worst severity</th><th>Tools</th></tr>{asset_rows}</table>" if asset_rows else "<p>No affected assets recorded.</p>"}
<h2>Technical findings</h2>
{chr(10).join(cards) if cards else "<p>No findings recorded.</p>"}
<h2>Compliance mapping (heuristic aid, not certification)</h2>
<p>Mappings are inferred from finding category/keywords. They help scope
remediation conversations; they do not certify compliance with any
framework.</p>
{f"<table><tr><th>Finding</th><th>Category</th><th>CWE</th><th>OWASP Top 10</th><th>CIS Controls v8</th><th>NIST CSF 2.0</th></tr>{compliance_rows}</table>" if compliance_rows else "<p>No findings to map.</p>"}
<h2>Assessment timeline</h2>
{f"<table><tr><th>When</th><th>Event</th><th>Detail</th></tr>{timeline_rows}</table>" if timeline_rows else "<p>No timeline or audit entries were supplied.</p>"}
<h2>Appendix: tools used</h2>
{f"<ul>{tools_html}</ul>" if tools_html else "<p>No tools recorded.</p>"}
<footer>Generated by N0PERM SENTINEL. Verify each finding against its
evidence before acting; re-run the same checks after remediation to
confirm closure.</footer>
</main>
</body>
</html>
"""


def render_consultancy_csv(findings, enriched=None, intel=None) -> str:
    """Risk-register CSV; every text cell is formula-injection safe."""
    _label, _meta, ordered = _prepare(findings, "", None, enriched, intel)
    fields = ["priority", "risk_score", "severity", "title", "target",
              "tool", "category", "cwe", "owasp", "cis", "nist_csf",
              "status", "remediation"]
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for d in sorted(ordered, key=lambda f: -f["_risk"]):
        m = d["_mapping"]
        writer.writerow({k: csv_safe(v) for k, v in {
            "priority": _PRIORITY[d["severity"]], "risk_score": d["_risk"],
            "severity": d["severity"], "title": d["title"],
            "target": d["target"], "tool": d["tool"],
            "category": m["category"], "cwe": m["cwe"], "owasp": m["owasp"],
            "cis": m["cis"], "nist_csf": m["nist_csf"],
            "status": d.get("status", ""), "remediation": d["_remediation"],
        }.items()})
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Assessment comparison
# ---------------------------------------------------------------------------

def assessment_comparison(findings_a, findings_b) -> dict:
    """Compare baseline ``findings_a`` with later ``findings_b``.

    Identity is ``tool|target|title`` (case-insensitive), so re-observed
    findings with refreshed evidence count as persistent, not new+resolved.
    Returns ``{new, resolved, persistent, severity_delta, counts}`` where
    the lists hold normalised finding dicts (persistent = the ``b`` copy,
    annotated with ``previous_severity``) and ``severity_delta`` is
    ``b - a`` per severity plus ``total``.
    """
    a = {_identity(d): d for d in _normalise(findings_a)}
    b = {_identity(d): d for d in _normalise(findings_b)}
    new = [b[k] for k in b if k not in a]
    resolved = [a[k] for k in a if k not in b]
    persistent = []
    for key in b:
        if key in a:
            entry = dict(b[key])
            entry["previous_severity"] = a[key]["severity"]
            entry["severity_changed"] = a[key]["severity"] != b[key]["severity"]
            persistent.append(entry)
    order = lambda d: (_SEVERITIES.index(d["severity"]),
                       d["tool"].lower(), d["title"].lower())  # noqa: E731
    new.sort(key=order)
    resolved.sort(key=order)
    persistent.sort(key=order)
    counts_a = Counter(d["severity"] for d in a.values())
    counts_b = Counter(d["severity"] for d in b.values())
    delta = {s: counts_b[s] - counts_a[s] for s in _SEVERITIES}
    delta["total"] = len(b) - len(a)
    clean = lambda items: [{k: v for k, v in d.items()  # noqa: E731
                            if not k.startswith("_")} for d in items]
    return {
        "new": clean(new), "resolved": clean(resolved),
        "persistent": clean(persistent), "severity_delta": delta,
        "counts": {"baseline": len(a), "current": len(b),
                   "new": len(new), "resolved": len(resolved),
                   "persistent": len(persistent)},
    }


def _as_comparison(first, second):
    if second is None and isinstance(first, dict) and "severity_delta" in first:
        return first
    return assessment_comparison(first, second or [])


def render_comparison_markdown(findings_a, findings_b=None,
                               engagement="", label_a="Baseline",
                               label_b="Current") -> str:
    """Markdown comparison; accepts two finding sets or one comparison."""
    cmp_ = _as_comparison(findings_a, findings_b)
    lines = ["# N0PERM SENTINEL — Assessment Comparison", ""]
    if engagement:
        lines += [f"- Engagement: {_md_cell(engagement)}"]
    lines += [f"- {_md_cell(label_a)}: {cmp_['counts']['baseline']} findings",
              f"- {_md_cell(label_b)}: {cmp_['counts']['current']} findings",
              f"- New: {cmp_['counts']['new']} · Resolved: "
              f"{cmp_['counts']['resolved']} · Persistent: "
              f"{cmp_['counts']['persistent']}", "",
              "## Severity delta (current − baseline)", "",
              "| Severity | Delta |", "| --- | ---: |"]
    for name in _SEVERITIES + ["total"]:
        delta = cmp_["severity_delta"][name]
        lines.append(f"| {name} | {delta:+d} |")
    for title, key in (("New findings", "new"),
                       ("Resolved findings", "resolved"),
                       ("Persistent findings", "persistent")):
        lines += ["", f"## {title}", ""]
        items = cmp_[key]
        if not items:
            lines.append("None.")
            continue
        lines += ["| Severity | Finding | Target | Tool |",
                  "| --- | --- | --- | --- |"]
        for d in items:
            severity = d["severity"]
            if d.get("severity_changed"):
                severity += f" (was {d['previous_severity']})"
            lines.append(f"| {severity} | {_md_cell(d['title'])} | "
                         f"{_md_cell(d['target'])} | {_md_cell(d['tool'])} |")
    lines.append("")
    return "\n".join(lines)


def render_comparison_html(findings_a, findings_b=None, engagement="",
                           label_a="Baseline", label_b="Current") -> str:
    """Self-contained HTML comparison (same inputs as the Markdown one)."""
    esc = html.escape
    cmp_ = _as_comparison(findings_a, findings_b)
    delta_rows = "".join(
        f"<tr><td>{esc(name)}</td>"
        f"<td>{cmp_['severity_delta'][name]:+d}</td></tr>"
        for name in _SEVERITIES + ["total"])
    sections = ""
    for title, key in (("New findings", "new"),
                       ("Resolved findings", "resolved"),
                       ("Persistent findings", "persistent")):
        rows = "".join(
            f"<tr><td>{esc(d['severity'])}</td>"
            f"<td>{esc(d['title'])}</td><td>{esc(d['target'])}</td>"
            f"<td>{esc(d['tool'])}</td></tr>" for d in cmp_[key])
        sections += (f"<h2>{esc(title)}</h2>"
                     + (f"<table><tr><th>Severity</th><th>Finding</th>"
                        f"<th>Target</th><th>Tool</th></tr>{rows}</table>"
                        if rows else "<p>None.</p>"))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>N0PERM SENTINEL Assessment Comparison</title>
<style>{_CSS}</style></head><body><main>
<header><h1>N0PERM <span class="accent">SENTINEL</span> Assessment Comparison</h1>
{f"<p>Engagement: {esc(str(engagement))}</p>" if engagement else ""}
<p>{esc(str(label_a))}: {cmp_['counts']['baseline']} findings &middot;
{esc(str(label_b))}: {cmp_['counts']['current']} findings &middot;
New: {cmp_['counts']['new']} &middot; Resolved: {cmp_['counts']['resolved']}
&middot; Persistent: {cmp_['counts']['persistent']}</p></header>
<h2>Severity delta (current − baseline)</h2>
<table><tr><th>Severity</th><th>Delta</th></tr>{delta_rows}</table>
{sections}
<footer>Generated by N0PERM SENTINEL.</footer>
</main></body></html>
"""
