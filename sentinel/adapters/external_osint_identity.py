"""External OSINT adapters.

Username/email subject tools (maigret, socialscan, h8mail) are network
tools whose subject is not a host, so they carry ``target_param=None``
(same convention as sherlock/holehe). Host/domain tools (spiderfoot,
recon-ng, shodan, censys) are scope-gated via ``target_param="target"``.
Usernames/emails are strictly validated; every value is one argv element.
Parsers never raise on garbage.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 300
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _username(params, name="username"):
    v = get_str(params, name).strip()
    if not v or v.startswith("-"):
        raise ValueError(f"{name} is empty or must not start with '-'")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", v):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


def _email(params, name="email"):
    v = get_str(params, name).strip()
    if v.startswith("-") or not _EMAIL_RE.fullmatch(v):
        raise ValueError(f"{name} is not a valid email address: {v!r}")
    return v


def _host(params, name="target"):
    v = safe_target(get_str(params, name))
    if "/" in v or "://" in v or "@" in v:
        raise ValueError(f"{name} must be a domain, host or IP: {v!r}")
    return v


def _capped(params, name, default, lo, hi):
    try:
        v = get_int(params, name, default)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    return max(lo, min(hi, v))


def _json(output):
    try:
        return json.loads(output or "")
    except (ValueError, TypeError):
        return None


def _lines(output):
    return str(output or "").splitlines()


class MaigretAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="maigret", category="osint", kind="external", binary="maigret",
        description="Check whether a username exists across many sites "
                    "(maigret, found-only output).",
        network=True, target_param=None,
        params=[
            ParamSpec("username", required=True, description="Username to look up"),
            ParamSpec("timeout", type="integer", default=10,
                      description="Per-site timeout seconds (1-60)"),
        ])

    def build_argv(self, params):
        return ["maigret", _username(params),
                "--timeout", str(_capped(params, "timeout", 10, 1, 60)),
                "--no-color", "--no-recursion"]

    def parse(self, output, params):
        target = get_str(params, "username")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"\[(\+|✓)\]\s*([^:\[]+?)(?::\s*|\s+)(https?://\S+)", s)
                if not m:
                    m = re.match(r"(.+?):\s*(https?://\S+)\s*$", s)
                    if m and "not found" not in s.lower() and \
                            "checking" not in s.lower():
                        site, url = m.group(1).strip(), m.group(2)
                        if url not in seen and len(site) < 60:
                            seen.add(url)
                            findings.append(self.finding(
                                target, f"Account found on {site}",
                                Severity.INFO, evidence=url[:500],
                                references=[url]))
                    continue
                site, url = m.group(2).strip(), m.group(3)
                if url in seen:
                    continue
                seen.add(url)
                findings.append(self.finding(
                    target, f"Account found on {site}", Severity.INFO,
                    evidence=url[:500], references=[url]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SocialscanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="socialscan", category="osint", kind="external",
        binary="socialscan",
        description="Check username/email availability across social "
                    "platforms (taken accounts are reported).",
        network=True, target_param=None,
        params=[ParamSpec("target", required=True,
                          description="Username or email address to look up")])

    def build_argv(self, params):
        raw = get_str(params, "target").strip()
        if "@" in raw:
            value = _email(params, "target")
        else:
            value = _username(params, "target")
        return ["socialscan", value, "--show-urls"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                for platform, result in data.items():
                    if isinstance(result, dict) and result.get("available") is False:
                        findings.append(self.finding(
                            target, f"Account taken on {platform}",
                            Severity.INFO,
                            evidence=str(result.get("url") or result)[:500]))
                if findings:
                    return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"(.+?):\s*(Taken|Available|Invalid|Error)\b"
                             r"(?:\s*[-:]\s*(\S+))?", s, re.I)
                if m and m.group(2).lower() == "taken":
                    findings.append(self.finding(
                        target, f"Account taken on {m.group(1).strip()}",
                        Severity.INFO,
                        evidence=(m.group(3) or s)[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class H8mailAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="h8mail", category="osint", kind="external", binary="h8mail",
        description="Check an email address against breach data sources "
                    "configured for h8mail.",
        network=True, target_param=None,
        params=[ParamSpec("email", required=True,
                          description="Email address to look up")])

    def build_argv(self, params):
        return ["h8mail", "-t", _email(params)]

    def parse(self, output, params):
        target = get_str(params, "email")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if re.search(r"(?i)breach|pwned|compromised|leaked", s) and \
                        not re.search(r"(?i)no breach|not (found|pwned)|0 breach", s):
                    findings.append(self.finding(
                        target, f"Breach exposure: {s[:160]}", Severity.HIGH,
                        evidence=s[:500]))
                elif re.search(r"(?i)found in|password.*found|hash.*found", s) \
                        and len(s) > 8:
                    findings.append(self.finding(
                        target, f"h8mail: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
                elif re.search(r"(?i)no results|not found in any", s):
                    findings.append(self.finding(
                        target, "No breach exposure found", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_SPIDERFOOT_MODULES = {
    "sfp_dnsresolve", "sfp_dnscommonsrv", "sfp_whois", "sfp_sslcert",
    "sfp_spider", "sfp_email", "sfp_subdomain_takeover", "sfp_crt",
    "sfp_hackertarget", "sfp_robtex", "sfp_bingsearch", "sfp_duckduckgo",
}


class SpiderfootAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="spiderfoot", category="osint", kind="external", binary="sf.py",
        description="Run allowlisted SpiderFoot OSINT modules against an "
                    "in-scope domain/IP (JSON output).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True,
                      description="Domain or IP in scope"),
            ParamSpec("modules", default="sfp_dnsresolve,sfp_whois,sfp_crt",
                      description="Comma-separated SpiderFoot modules (allowlisted)"),
        ])

    def build_argv(self, params):
        raw = get_str(params, "modules", "sfp_dnsresolve,sfp_whois,sfp_crt") \
            or "sfp_dnsresolve,sfp_whois,sfp_crt"
        modules = [m.strip().lower() for m in raw.split(",") if m.strip()]
        bad = [m for m in modules if m not in _SPIDERFOOT_MODULES]
        if bad or not modules:
            raise ValueError(f"modules contains non-allowlisted module: "
                             f"{bad[0] if bad else raw!r}")
        return ["sf.py", "-s", _host(params), "-m", ",".join(modules),
                "-o", "json", "-q"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        data = _json(output)
        try:
            records = data if isinstance(data, list) else \
                (data.get("results") or []) if isinstance(data, dict) else []
            for rec in records if isinstance(records, list) else []:
                if not isinstance(rec, dict):
                    continue
                kind = str(rec.get("type") or rec.get("event_type") or "event")
                value = str(rec.get("data") or rec.get("value") or "")
                if not value or (kind, value) in seen:
                    continue
                seen.add((kind, value))
                sev = Severity.MEDIUM if re.search(
                    r"(?i)malicious|blacklist|vulnerab|breach|leak", kind) \
                    else Severity.INFO
                findings.append(self.finding(
                    target, f"SpiderFoot {kind}: {value[:140]}", sev,
                    evidence=str(rec)[:500]))
            if findings:
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"([A-Z_]{3,})\s{2,}(.+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"SpiderFoot {m.group(1)}: {m.group(2)[:140]}",
                        Severity.INFO, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_RECON_MODULES = {
    "recon/domains-hosts/hackertarget",
    "recon/domains-hosts/certificate_transparency",
    "recon/domains-hosts/brute_hosts",
    "recon/hosts-hosts/resolve",
    "recon/domains-contacts/whois_pocs",
}


class ReconNgAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="recon-ng", category="osint", kind="external", binary="recon-ng",
        description="Run an allowlisted recon-ng module against an in-scope "
                    "domain (non-interactive, single command string built "
                    "only from validated values).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Domain in scope"),
            ParamSpec("module", default="recon/domains-hosts/hackertarget",
                      enum=sorted(_RECON_MODULES),
                      description="Allowlisted recon-ng module"),
            ParamSpec("workspace", default="sentinel",
                      description="recon-ng workspace name"),
        ])

    def build_argv(self, params):
        module = get_str(params, "module",
                         "recon/domains-hosts/hackertarget").strip().lower() \
            or "recon/domains-hosts/hackertarget"
        if module not in _RECON_MODULES:
            raise ValueError(f"recon-ng module not in allowlist: {module!r}")
        workspace = get_str(params, "workspace", "sentinel").strip() or "sentinel"
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", workspace):
            raise ValueError(f"workspace contains illegal characters: {workspace!r}")
        target = _host(params)
        # One argv element; both interpolated values are allowlist/validated,
        # so no extra recon-ng command can be injected via ';'.
        command = (f"modules load {module}; options set SOURCE {target}; "
                   f"run; exit")
        return ["recon-ng", "-w", workspace, "-C", command]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"\[\*\]\s+(.+)", s)
                if m and len(m.group(1)) > 3:
                    text = m.group(1).strip()
                    if text not in seen and "loaded" not in text.lower():
                        seen.add(text)
                        findings.append(self.finding(
                            target, f"recon-ng: {text[:160]}", Severity.INFO,
                            evidence=s[:500]))
                    continue
                host = re.fullmatch(r"([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)"
                                    r"(?:\s+(\d{1,3}(?:\.\d{1,3}){3}))?", s, re.I)
                if host and s not in seen:
                    seen.add(s)
                    findings.append(self.finding(
                        target, f"Host found: {s[:140]}", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ShodanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="shodan", category="osint", kind="external", binary="shodan",
        description="Look up an in-scope IP/host in Shodan (host view only; "
                    "uses the operator's configured API key).",
        network=True, target_param="target",
        params=[ParamSpec("target", required=True,
                          description="IP or host in scope")])

    def build_argv(self, params):
        return ["shodan", "host", _host(params)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"(IP|Organization|ISP|Country|City|Hostnames|"
                             r"Operating System|Last Update):\s*(.+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Shodan {m.group(1)}: {m.group(2)[:140]}",
                        Severity.INFO, evidence=s[:400]))
                    continue
                m = re.match(r"(\d{1,5})/(tcp|udp)\s*(.*)", s)
                if m:
                    findings.append(self.finding(
                        target,
                        f"Open port {m.group(1)}/{m.group(2)}"
                        + (f" {m.group(3)[:100]}" if m.group(3) else ""),
                        Severity.LOW, evidence=s[:400]))
                    continue
                cve = re.search(r"CVE-\d{4}-\d{4,}", s)
                if cve:
                    findings.append(self.finding(
                        target, f"Shodan vulnerability: {cve.group(0)}",
                        Severity.HIGH, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class CensysAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="censys", category="osint", kind="external", binary="censys",
        description="Look up an in-scope IP/host in Censys (host view only; "
                    "uses the operator's configured API credentials).",
        network=True, target_param="target",
        params=[ParamSpec("target", required=True,
                          description="IP or host in scope")])

    def build_argv(self, params):
        return ["censys", "view", _host(params)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                result = data.get("result") or data
                if isinstance(result, dict):
                    for svc in result.get("services") or []:
                        if isinstance(svc, dict):
                            findings.append(self.finding(
                                target,
                                f"Censys service: {svc.get('port', '?')}/"
                                f"{svc.get('transport_protocol', 'tcp')} "
                                f"{svc.get('service_name', '')}".strip(),
                                Severity.LOW, evidence=str(svc)[:500]))
                    location = result.get("location") or {}
                    if isinstance(location, dict) and location:
                        findings.append(self.finding(
                            target,
                            f"Censys location: {location.get('country', '')} "
                            f"{location.get('city', '')}".strip(),
                            Severity.INFO, evidence=str(location)[:400]))
                    labels = result.get("labels") or []
                    for label in labels if isinstance(labels, list) else []:
                        findings.append(self.finding(
                            target, f"Censys label: {label}", Severity.MEDIUM,
                            evidence=str(label)[:300]))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"(\d{1,5})/(tcp|udp)\s*(.*)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Censys service: {s[:140]}", Severity.LOW,
                        evidence=s[:400]))
                elif re.match(r"(IP|Country|ASN|Organization):\s*.+", s):
                    findings.append(self.finding(
                        target, f"Censys {s[:140]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


OSINT_IDENTITY_ADAPTER_CLASSES = [
    MaigretAdapter, SocialscanAdapter, H8mailAdapter, SpiderfootAdapter,
    ReconNgAdapter, ShodanAdapter, CensysAdapter,
]
