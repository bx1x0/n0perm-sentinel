"""External API-security adapters.

URL tools are scope-gated (``network=True``, ``target_param="target"``) and
validate the target with ``safe_target(url=True)``. jwt_tool works on a
local token only (no network mode is exposed). Newman runs a local
collection but its requests go to the in-scope base URL, which is required
for scope gating and injected as the ``baseUrl`` environment variable.
Every user value is a single argv element; parsers never raise.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 300
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW,
        "info": Severity.INFO, "informational": Severity.INFO}


def _sev(value, default=Severity.INFO):
    return _SEV.get(str(value).strip().lower(), default)


def _url(params, name="target"):
    return safe_target(get_str(params, name), url=True)


def _safe_path(value, name="path"):
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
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


class KiterunnerAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="kiterunner", category="api", kind="external", binary="kr",
        description="Discover API routes on an in-scope URL with kiterunner "
                    "wordlists (concurrency capped).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Target URL in scope"),
            ParamSpec("wordlist", default="/usr/share/kiterunner/routes-large.kite",
                      description="Kiterunner wordlist (.kite) path"),
            ParamSpec("concurrency", type="integer", default=10,
                      description="Max concurrent connections (1-50)"),
        ])

    def build_argv(self, params):
        return ["kr", "scan", _url(params),
                "-w", _safe_path(get_str(params, "wordlist",
                                         "/usr/share/kiterunner/routes-large.kite")
                                 or "/usr/share/kiterunner/routes-large.kite",
                                 "wordlist"),
                "-x", str(_capped(params, "concurrency", 10, 1, 50)),
                "--fail-status-codes", "400,401,403,404,405,429,500,502,503"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
                              r"\s+(\d{3})\b.*?(https?://\S+)", s)
                if not m:
                    m2 = re.search(r"(https?://\S+)\s+\[(\d{3})\]", s)
                    if m2:
                        key = (m2.group(1), m2.group(2))
                        if key not in seen:
                            seen.add(key)
                            findings.append(self.finding(
                                target,
                                f"API route found: {m2.group(1)} [{m2.group(2)}]",
                                Severity.INFO, evidence=s[:500]))
                    continue
                key = (m.group(1), m.group(3))
                if key in seen:
                    continue
                seen.add(key)
                sev = Severity.LOW if m.group(2).startswith("2") else Severity.INFO
                findings.append(self.finding(
                    target,
                    f"API route found: {m.group(1)} {m.group(3)} [{m.group(2)}]",
                    sev, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class GraphqlCopAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="graphql-cop", category="api", kind="external",
        binary="graphql-cop",
        description="Audit an in-scope GraphQL endpoint for common "
                    "misconfigurations (introspection, batching, suggestions).",
        network=True, target_param="target",
        params=[ParamSpec("target", required=True,
                          description="GraphQL endpoint URL in scope")])

    def build_argv(self, params):
        return ["graphql-cop", "-t", _url(params)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        data = _json(output)
        try:
            records = data if isinstance(data, list) else \
                (data.get("results") or []) if isinstance(data, dict) else []
            for rec in records if isinstance(records, list) else []:
                if not isinstance(rec, dict):
                    continue
                title = str(rec.get("title") or rec.get("name") or "GraphQL check")
                result = rec.get("result")
                if result is False:
                    continue
                findings.append(self.finding(
                    target, f"GraphQL: {title}",
                    _sev(rec.get("severity"), Severity.MEDIUM),
                    description=str(rec.get("description") or
                                    rec.get("impact") or "")[:400],
                    evidence=str(rec)[:500]))
            if findings:
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\s*(.+)", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"GraphQL: {m.group(2)[:160]}",
                        _sev(m.group(1), Severity.MEDIUM), evidence=s[:500]))
                    continue
                m = re.search(r"(introspection|batching|field suggestion|"
                              r"graphiql|playground).{0,40}\b(enabled|detected|"
                              r"allowed)\b", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"GraphQL: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ClairvoyanceAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="clairvoyance", category="api", kind="external",
        binary="clairvoyance",
        description="Recover a GraphQL schema from field suggestions on an "
                    "in-scope endpoint (writes schema JSON to output path).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True,
                      description="GraphQL endpoint URL in scope"),
            ParamSpec("output", default="clairvoyance-schema.json",
                      description="Schema output file path"),
        ])

    def build_argv(self, params):
        return ["clairvoyance", _url(params), "-o",
                _safe_path(get_str(params, "output",
                                   "clairvoyance-schema.json")
                           or "clairvoyance-schema.json", "output")]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                schema = data.get("data") or data
                inner = schema.get("__schema") if isinstance(schema, dict) else None
                types = (inner or {}).get("types") if isinstance(inner, dict) else None
                if isinstance(types, list):
                    names = [str(t.get("name")) for t in types
                             if isinstance(t, dict) and t.get("name")
                             and not str(t.get("name")).startswith("__")]
                    findings.append(self.finding(
                        target,
                        f"GraphQL schema recovered: {len(names)} types",
                        Severity.MEDIUM,
                        description="Schema disclosure via field suggestions.",
                        evidence=", ".join(names[:30])[:500]))
                    return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"(?i)(found|recovered|discovered).{0,60}"
                              r"(\d+)\s+(types|fields|queries|mutations)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Clairvoyance: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
                elif re.search(r"(?i)schema (written|saved|recovered)", s):
                    findings.append(self.finding(
                        target, f"Clairvoyance: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class JwtToolAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="jwt_tool", category="api", kind="external", binary="jwt_tool",
        description="Decode and audit a JWT locally (weak-secret dictionary "
                    "check when a wordlist is given). No network mode.",
        network=False, target_param=None,
        params=[
            ParamSpec("token", required=True, description="JWT to analyze"),
            ParamSpec("wordlist",
                      description="Wordlist for HS256 weak-secret check (optional)"),
        ])

    def build_argv(self, params):
        token = get_str(params, "token").strip()
        if token.startswith("-") or not re.fullmatch(
                r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", token):
            raise ValueError(f"token is not a well-formed JWT: {token[:40]!r}...")
        argv = ["jwt_tool", token]
        wordlist = get_str(params, "wordlist").strip()
        if wordlist:
            argv += ["-C", "-d", _safe_path(wordlist, "wordlist")]
        return argv

    def parse(self, output, params):
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r'"alg"\s*:\s*"([^"]+)"', s)
                if m:
                    alg = m.group(1)
                    sev = Severity.CRITICAL if alg.lower() == "none" else \
                        Severity.LOW if alg.upper().startswith("HS") else Severity.INFO
                    findings.append(self.finding(
                        "jwt", f"JWT alg: {alg}", sev, evidence=s[:300]))
                    continue
                if re.search(r"(?i)correct key found|secret.*found|key is", s):
                    findings.append(self.finding(
                        "jwt", f"Weak JWT secret cracked: {s[:140]}",
                        Severity.CRITICAL, evidence=s[:500]))
                    continue
                claims = re.findall(
                    r'"(exp|iat|sub|iss|admin|role)"\s*:\s*"?([^",}]+)', s)
                if claims:
                    for claim_name, claim_value in claims:
                        findings.append(self.finding(
                            "jwt",
                            f"JWT claim {claim_name}: {claim_value.strip()}",
                            Severity.INFO, evidence=s[:300]))
                    continue
                if re.search(r"(?i)token (is )?expired|no expiry|missing exp", s):
                    findings.append(self.finding(
                        "jwt", f"JWT expiry issue: {s[:140]}", Severity.MEDIUM,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class NewmanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="newman", category="api", kind="external", binary="newman",
        description="Run a local Postman collection against an in-scope "
                    "base URL (injected as the baseUrl env variable).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True,
                      description="Base URL in scope (baseUrl env var)"),
            ParamSpec("collection", required=True,
                      description="Postman collection JSON file"),
            ParamSpec("environment",
                      description="Postman environment JSON file (optional)"),
        ])

    def build_argv(self, params):
        target = _url(params)
        argv = ["newman", "run",
                _safe_path(get_str(params, "collection"), "collection"),
                "--env-var", f"baseUrl={target}",
                "--reporters", "cli", "--color", "off"]
        environment = get_str(params, "environment").strip()
        if environment:
            argv += ["-e", _safe_path(environment, "environment")]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"(.+?)\s*\|\s*(GET|POST|PUT|PATCH|DELETE|HEAD)"
                              r"\s+(https?://\S+)\s*\[(\d{3})\b", s)
                if m:
                    status = int(m.group(4))
                    sev = Severity.MEDIUM if status >= 500 else \
                        Severity.LOW if status >= 400 else Severity.INFO
                    findings.append(self.finding(
                        target,
                        f"{m.group(2)} {m.group(3)} [{status}]",
                        sev, evidence=s[:500]))
                    continue
                m = re.search(r"(\d+)\s+assertions?.*?(\d+)\s+failed", s, re.I)
                if m:
                    failed = int(m.group(2))
                    findings.append(self.finding(
                        target,
                        f"Newman assertions: {m.group(1)} total, {failed} failed",
                        Severity.MEDIUM if failed else Severity.INFO,
                        evidence=s[:400]))
                    continue
                if re.search(r"AssertionError|test failed", s, re.I):
                    findings.append(self.finding(
                        target, f"Newman failure: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ZapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="zap", category="api", kind="external", binary="zaproxy",
        description="OWASP ZAP quick scan (spider + passive/active checks) "
                    "of an in-scope URL, headless command mode.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Target URL in scope"),
            ParamSpec("report", description="Report output file (optional)"),
        ])

    def build_argv(self, params):
        argv = ["zaproxy", "-cmd", "-quickurl", _url(params), "-quickprogress"]
        report = get_str(params, "report").strip()
        if report:
            argv += ["-quickout", _safe_path(report, "report")]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            current = None
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"(FAIL-NEW|WARN-NEW|INFO|PASS):\s*(.+?)\s*"
                             r"\[(\d+)\]", s)
                if m:
                    level, title, rule = m.group(1), m.group(2), m.group(3)
                    if level == "PASS":
                        current = None
                        continue
                    sev = {"FAIL-NEW": Severity.HIGH,
                           "WARN-NEW": Severity.MEDIUM}.get(level, Severity.INFO)
                    current = self.finding(
                        target, f"ZAP {title} [{rule}]", sev, evidence=s[:500])
                    findings.append(current)
                    continue
                m = re.match(r"(FAIL-NEW|WARN-NEW):\s*(.+)", s)
                if m:
                    sev = Severity.HIGH if m.group(1) == "FAIL-NEW" else Severity.MEDIUM
                    findings.append(self.finding(
                        target, f"ZAP {m.group(2)[:160]}", sev,
                        evidence=s[:500]))
                    continue
                if current is not None and s.startswith("http"):
                    current.evidence = (current.evidence + " " + s)[:800]
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


API_ADAPTER_CLASSES = [
    KiterunnerAdapter, GraphqlCopAdapter, ClairvoyanceAdapter,
    JwtToolAdapter, NewmanAdapter, ZapAdapter,
]
