"""External web/network adapters for N0PERM SENTINEL .

Adapters: netcat (nc, category network), wapiti (web), ssh-audit (network),
sslscan (web), burp (web, Burp Suite REST API client).

NOTE on dalfox: the brief said dalfox was missing from the registry, but it
is already registered (``DalfoxAdapter`` in ``external_web.py``, one of the
178 existing tools). To honour the no-duplicate-names rule it is NOT
redefined here; the coordinator does not need to register anything for it.

Safety: argv-only construction; targets validated with ``safe_target`` /
hostname checks so flag injection (leading ``-``) is rejected. netcat is a
connect/banner check only (``-z -v -w <timeout>``; no listen mode, no shell,
no data sent beyond the TCP handshake). wapiti is the one intrusive tool
here (it sends injection payloads) -- scope-gated by the registry like the
other web scanners.

Burp adapter design: Burp has no CLI scanner binary; the integration is its
REST API on a loopback base URL (default ``http://127.0.0.1:1337``). It is a
``BaseAdapter`` subclass with ``spec.kind="external"`` and
``spec.binary="burp-rest-api"`` (a capability label, not a real executable)
and a fully self-implemented ``execute()`` that does a read-only
``GET /{api_key}/v0.1/issues`` (api_key segment omitted when unset) via
``urllib`` and parses the issue list. It never starts scans or mutates Burp
state. The API base is restricted to loopback so the API key cannot be sent
to a remote host, and the key is redacted from metadata/raw output/findings.
INTEGRATION CAVEAT for the coordinator: the current registry capability
gate (``kind == "external"`` + binary not on PATH -> "tool not installed")
will block ``burp`` before ``execute()`` runs, because ``burp-rest-api`` is
not a real binary. Registering it as-is is fine for catalogue/capabilities,
but to make it runnable the coordinator must either exempt this adapter in
the registry capability check or reclassify it ``kind="builtin"`` (then
capabilities report it available and the scope gate still applies, since
``network=True`` with ``target_param="api_base"``). Direct
``adapter.execute(ctx, params)`` works today and is what the tests exercise
against a local mock server.

Adapter metadata (class attributes on every adapter):
``os_support``, ``risk_class`` ("passive"/"active"/"intrusive"),
``auth_requirement``, ``timeout_seconds``, ``version_args``.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from sentinel.adapters.base import (
    BaseAdapter, ExternalAdapter, get_int, get_str, safe_target,
)
from sentinel.core.models import ParamSpec, Severity, ToolResult, ToolSpec

_MAX_FINDINGS = 500
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)"
    r"(\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*\.?$"
)


def _clamp(value, lo, hi):
    return max(lo, min(hi, int(value)))


def _host(params, name="target"):
    v = safe_target(get_str(params, name))
    if "://" in v or "/" in v or ":" in v or not _HOST_RE.match(v):
        raise ValueError(f"target must be a hostname or IP: {v!r}")
    return v


def _hostport(params, default_port=443):
    raw = get_str(params, "target").strip()
    if "://" in raw:
        p = urlparse(safe_target(raw, url=True))
        return f"{p.hostname}:{p.port or (443 if p.scheme == 'https' else 80)}"
    v = safe_target(raw)
    if "/" in v:
        raise ValueError(f"target must be a host, host:port or URL: {v!r}")
    if ":" in v:
        host, _, port = v.rpartition(":")
        if not port.isdigit() or not (1 <= int(port) <= 65535) \
                or not _HOST_RE.match(host):
            raise ValueError(f"invalid host:port target: {v!r}")
        return v
    if not _HOST_RE.match(v):
        raise ValueError(f"invalid host: {v!r}")
    return f"{v}:{default_port}"


def _url(params):
    return safe_target(get_str(params, "target"), url=True)


def _lines(output):
    return str(output or "").splitlines()


class NetcatAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="netcat", category="network",
        description="TCP connect/banner check with netcat (-z, no data sent).",
        kind="external", binary="nc", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Hostname or IP"),
            ParamSpec("port", "integer", False, 80, "TCP port (1-65535)"),
            ParamSpec("timeout_seconds", "integer", False, 5,
                      "Connect timeout seconds (capped at 30)"),
        ],
    )
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "none"
    timeout_seconds = 60
    version_args = ["-h"]

    def build_argv(self, params):
        port = get_int(params, "port", 80)
        if not (1 <= port <= 65535):
            raise ValueError(f"invalid port: {port!r}")
        return ["-z", "-v", "-w",
                str(_clamp(get_int(params, "timeout_seconds", 5), 1, 30)),
                _host(params), str(port)]

    def parse(self, output, params):
        target = get_str(params, "target")
        port = get_int(params, "port", 80)
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                low = s.lower()
                if "succeeded" in low or re.search(r"\bopen\b", low):
                    findings.append(self.finding(
                        target, f"TCP port {port} open on {target}", Severity.INFO,
                        description="netcat connect check succeeded.", evidence=s))
                elif "refused" in low:
                    findings.append(self.finding(
                        target, f"TCP port {port} closed on {target} (refused)",
                        Severity.INFO, evidence=s))
                elif "timed out" in low or "timeout" in low:
                    findings.append(self.finding(
                        target, f"TCP port {port} on {target} timed out "
                                f"(filtered or unreachable)",
                        Severity.INFO, evidence=s))
                elif re.match(r"^(SSH-|HTTP/|220[ -]|\+OK|\* OK)", s):
                    findings.append(self.finding(
                        target, f"Service banner on {target}:{port}", Severity.INFO,
                        description=s, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class WapitiAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="wapiti", category="web",
        description="Web vulnerability scanner (injection/XSS/etc., JSON report).",
        kind="external", binary="wapiti", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("scope", "string", False, "folder", "Crawl scope",
                      enum=["page", "folder", "domain"]),
            ParamSpec("level", "integer", False, 1, "Attack level 1-2 (capped)"),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "none"
    timeout_seconds = 1800
    version_args = ["--version"]

    def build_argv(self, params):
        scope = (get_str(params, "scope", "folder") or "folder").lower()
        if scope not in ("page", "folder", "domain"):
            raise ValueError(f"invalid scope: {scope!r}")
        return ["-u", _url(params), "--scope", scope,
                "--level", str(_clamp(get_int(params, "level", 1), 1, 2)),
                "-f", "json", "-o", "/dev/stdout", "--flush-session", "-v", "0"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            text = str(output or "").strip()
            data = None
            if text.startswith("{"):
                try:
                    data = json.loads(text)
                except (ValueError, TypeError):
                    data = None
            if isinstance(data, dict):
                for section in ("vulnerabilities", "anomalies"):
                    groups = data.get(section)
                    if not isinstance(groups, dict):
                        continue
                    for category, items in groups.items():
                        for item in items or []:
                            if not isinstance(item, dict):
                                continue
                            low = str(category).lower()
                            if any(k in low for k in ("sql", "command", "xxe",
                                                      "file inclusion")):
                                sev = Severity.HIGH
                            elif any(k in low for k in ("xss", "csrf", "ssrf",
                                                        "redirect")):
                                sev = Severity.MEDIUM
                            else:
                                sev = Severity.LOW
                            cwe = item.get("cwe")
                            refs = [f"CWE-{cwe}"] if cwe else []
                            findings.append(self.finding(
                                target, f"Wapiti: {category}", sev,
                                description=(str(item.get("info") or "") + " "
                                             + str(item.get("path") or "")
                                             + (f" parameter={item['parameter']}"
                                                if item.get("parameter") else ""))[:2000],
                                evidence=json.dumps(item)[:1500], references=refs))
                            if len(findings) >= _MAX_FINDINGS:
                                return findings
                return findings
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"^\[\+\]\s*(.+)$", s)
                if m and re.search(r"(injection|xss|vulnerab|csrf|xxe|ssrf)",
                                   m.group(1), re.I):
                    findings.append(self.finding(
                        target, f"Wapiti: {m.group(1)[:120]}", Severity.MEDIUM,
                        evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SshAuditAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="ssh-audit", category="network",
        description="SSH server algorithm/configuration audit (JSON output).",
        kind="external", binary="ssh-audit", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Hostname or IP"),
            ParamSpec("port", "integer", False, 22, "SSH port (1-65535)"),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "active"
    auth_requirement = "none"
    timeout_seconds = 120
    version_args = ["--version"]

    def build_argv(self, params):
        port = get_int(params, "port", 22)
        if not (1 <= port <= 65535):
            raise ValueError(f"invalid port: {port!r}")
        return ["--json", "-p", str(port), _host(params)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            text = str(output or "").strip()
            data = None
            if text.startswith("{"):
                try:
                    data = json.loads(text)
                except (ValueError, TypeError):
                    data = None
            if isinstance(data, dict):
                banner = data.get("banner") if isinstance(data.get("banner"), dict) else {}
                if banner.get("software"):
                    findings.append(self.finding(
                        target, f"SSH software: {banner['software']}", Severity.INFO,
                        evidence=json.dumps(banner)[:1000]))
                for section in ("kex", "key", "encryption", "mac", "compression"):
                    for entry in data.get(section) or []:
                        if not isinstance(entry, dict):
                            continue
                        notes = entry.get("notes") if isinstance(
                            entry.get("notes"), dict) else {}
                        algo = str(entry.get("algorithm") or section)
                        for kind, sev in (("fail", Severity.HIGH),
                                          ("warn", Severity.MEDIUM)):
                            for note in notes.get(kind) or []:
                                findings.append(self.finding(
                                    target, f"SSH {section} {algo}: {note}", sev,
                                    description=f"ssh-audit {kind} note for "
                                                f"{section} algorithm {algo}.",
                                    evidence=json.dumps(entry)[:1200]))
                        if len(findings) >= _MAX_FINDINGS:
                            return findings
                return findings
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"^\((fail|warn)\)\s+(.+)$", s)
                if m:
                    findings.append(self.finding(
                        target, f"SSH audit {m.group(1)}: {m.group(2)[:120]}",
                        Severity.HIGH if m.group(1) == "fail" else Severity.MEDIUM,
                        description=m.group(2), evidence=s))
                elif s.startswith("(gen)") and "banner" in s.lower():
                    findings.append(self.finding(
                        target, "SSH banner disclosed", Severity.INFO,
                        description=s, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SslscanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="sslscan", category="web",
        description="TLS/SSL cipher and protocol scan with sslscan.",
        kind="external", binary="sslscan", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host, host:port or URL"),
        ],
    )
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "none"
    timeout_seconds = 300
    version_args = ["--version"]

    def build_argv(self, params):
        return ["--no-colour", _hostport(params)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                low = s.lower()
                m = re.match(r"^(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1\.2|TLSv1\.3)"
                             r"\s+(enabled|disabled)\b", s)
                if m and m.group(2) == "enabled" and m.group(1) in (
                        "SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"):
                    findings.append(self.finding(
                        target, f"Deprecated protocol enabled: {m.group(1)}",
                        Severity.MEDIUM, evidence=s))
                    continue
                if "heartbleed" in low and "vulnerable" in low \
                        and "not vulnerable" not in low:
                    findings.append(self.finding(
                        target, "Heartbleed vulnerability reported", Severity.CRITICAL,
                        description=s, evidence=s,
                        references=["CVE-2014-0160"]))
                    continue
                if "expired" in low and ("certificate" in low or "not valid after" in low):
                    findings.append(self.finding(
                        target, "TLS certificate expired", Severity.HIGH, evidence=s))
                    continue
                m = re.search(r"\bAccepted\s+\S+\s+(\d+)\s+bits\s+(\S+)", s)
                if m and re.search(r"(RC4|DES|3DES|EXPORT|NULL|MD5|anon|ADH|AECDH)",
                                   m.group(2), re.I):
                    findings.append(self.finding(
                        target, f"Weak cipher suite accepted: {m.group(2)}",
                        Severity.MEDIUM,
                        description=f"{m.group(1)}-bit cipher accepted.",
                        evidence=s))
                    continue
                if re.search(r"TLS compression\s+enabled|renegotiation.*supported"
                             r" without|no fallback|insecure renegotiation", low):
                    findings.append(self.finding(
                        target, "TLS hardening issue", Severity.LOW,
                        description=s, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class BurpAdapter(BaseAdapter):
    """Read-only Burp Suite REST API client (list issues only).

    See module docstring for the registry capability-gate caveat.
    """

    spec = ToolSpec(
        name="burp", category="web",
        description="List issues from a local Burp Suite REST API (read-only).",
        kind="builtin", binary=None, network=True,
        target_param="api_base",
        params=[
            ParamSpec("api_base", "string", False, "http://127.0.0.1:1337",
                      "Burp REST API base URL (loopback only)"),
            ParamSpec("api_key", "string", False, "",
                      "Burp REST API key (redacted from all output)"),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "Burp REST API key (if configured in Burp)"
    timeout_seconds = 60
    version_args = []  # no CLI binary; version comes from the API

    @staticmethod
    def _base(params):
        base = (get_str(params, "api_base", "http://127.0.0.1:1337")
                or "http://127.0.0.1:1337").strip().rstrip("/")
        parsed = urlparse(base)
        if parsed.scheme not in ("http", "https") or parsed.hostname not in (
                "127.0.0.1", "localhost", "::1"):
            raise ValueError(f"api_base must be a loopback URL: {base!r}")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("api_base must not contain credentials/query/fragment")
        return base

    @staticmethod
    def _key(params):
        key = get_str(params, "api_key").strip()
        if key and not re.fullmatch(r"[A-Za-z0-9._~-]+", key):
            raise ValueError("api_key contains illegal characters")
        return key

    def build_argv(self, params):
        """Pseudo-argv for audit/metadata uniformity; never executed.

        The API key is always redacted here.
        """
        base = self._base(params)
        key = self._key(params)
        path = "/***/v0.1/issues" if key else "/v0.1/issues"
        return ["burp-rest-api", "GET", base + path]

    def parse(self, output, params):
        target = get_str(params, "api_base", "http://127.0.0.1:1337")
        findings = []
        try:
            data = json.loads(str(output or "").strip())
            issues = data.get("issues") if isinstance(data, dict) else data
            if not isinstance(issues, list):
                return findings
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                name = str(issue.get("name") or issue.get("issue_type")
                           or "Burp issue")
                sev = Severity.coerce(str(issue.get("severity", "info")).lower())
                origin = str(issue.get("origin") or "")
                path = str(issue.get("path") or "")
                confidence = str(issue.get("confidence") or "")
                safe = {k: v for k, v in issue.items()
                        if "key" not in k.lower() and "token" not in k.lower()}
                findings.append(self.finding(
                    origin or target, f"Burp: {name}", sev,
                    description=(" ".join(x for x in (
                        str(issue.get("issue_detail") or ""),
                        f"At {origin}{path}." if origin or path else "",
                        f"Confidence: {confidence}." if confidence else "",
                        str(issue.get("remediation") or "")) if x))[:2000],
                    evidence=json.dumps(safe)[:1500]))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]

    def execute(self, ctx, params):
        target = get_str(params, "api_base", "http://127.0.0.1:1337") \
            or "http://127.0.0.1:1337"
        start = time.time()
        try:
            base = self._base(params)
            key = self._key(params)
        except ValueError as exc:
            return ToolResult(tool=self.spec.name, target=target, ok=False,
                              error=str(exc), duration=time.time() - start)
        url = f"{base}/{key}/v0.1/issues" if key else f"{base}/v0.1/issues"
        timeout = min(float(getattr(ctx, "timeout", 60) or 60),
                      float(self.timeout_seconds))
        request = urllib.request.Request(
            url, method="GET",
            headers={"Accept": "application/json",
                     "User-Agent": "n0perm-sentinel"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(2_000_000).decode("utf-8", "replace")
                status = response.status
        except urllib.error.HTTPError as exc:
            return ToolResult(
                tool=self.spec.name, target=base, ok=False,
                error=f"Burp REST API returned HTTP {exc.code}",
                duration=time.time() - start,
                metadata={"argv": self.build_argv(params), "status": exc.code})
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return ToolResult(
                tool=self.spec.name, target=base, ok=False,
                error=f"Burp REST API unreachable: {type(exc).__name__}",
                duration=time.time() - start,
                metadata={"argv": self.build_argv(params)})
        # Defensive redaction: the key must never reach stored output.
        if key:
            body = body.replace(key, "***")
        return ToolResult(
            tool=self.spec.name, target=base, ok=True,
            findings=self.parse(body, params),
            duration=time.time() - start, raw_output=body[:20000],
            metadata={"argv": self.build_argv(params), "status": status})


WEB_AUDIT_ADAPTER_CLASSES = [
    NetcatAdapter, WapitiAdapter, SshAuditAdapter, SslscanAdapter, BurpAdapter,
]
