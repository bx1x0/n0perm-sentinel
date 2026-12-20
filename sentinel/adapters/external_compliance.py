"""External compliance / host-integrity adapters for N0PERM SENTINEL .

Category ``compliance``: lynis, openscap (oscap), inspec, aide, tripwire,
hashdeep, dockle, clair (clairctl). Mostly local/system targets
(``network=False``); dockle/clair take a container image reference and may
pull it / query a local Clair server, so only run them against images and
servers you are authorised to use. clair's server host is restricted to
loopback.

Read-only modes only: lynis ``audit system --quick``, oscap ``xccdf eval``
(results to stdout, no remediation), inspec ``exec`` against ``local://``,
aide ``--check`` (never ``--init``/``--update``), tripwire ``--check``
(never ``--init``/``--update``), hashdeep audit/hash listing (never writes
a hash file). Nothing here initialises or updates a baseline database.

Safety: argv-only; path/image/profile values are single argv elements and
values starting with ``-`` or containing control characters are rejected.
Parsers accept each tool's common text/JSON output and never raise on
garbage. Severity is classified from the tool's own level where present,
otherwise from description keywords (credential/SSH/sudo files rank higher).

Adapter metadata (class attributes on every adapter):
``os_support``, ``risk_class`` ("passive"/"active"/"intrusive"),
``auth_requirement``, ``timeout_seconds``, ``version_args``.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from sentinel.adapters.base import ExternalAdapter, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 500
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$")
_PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_SENSITIVE = ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "sshd_config",
              "authorized_keys", "/etc/ssh", "private key", "password",
              "root login", "permitrootlogin")


def _path(params, name="path", default=""):
    v = (get_str(params, name, default) or default).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
    return v


def _optional_path(params, name):
    if not get_str(params, name).strip():
        return ""
    return _path(params, name)


def _image(params, name="image"):
    v = get_str(params, name).strip()
    if not v or not _IMAGE_RE.match(v) or ".." in v:
        raise ValueError(f"invalid image reference: {v!r}")
    return v


def _lines(output):
    return str(output or "").splitlines()


def _loads(output):
    try:
        return json.loads(str(output or "").strip())
    except (ValueError, TypeError):
        return None


def _keyword_severity(text, default=Severity.MEDIUM):
    low = str(text or "").lower()
    if any(k in low for k in _SENSITIVE):
        return Severity.HIGH
    if any(k in low for k in ("world-writable", "world writable", "no password",
                              "empty password", "telnet", "rsh", "cleartext")):
        return Severity.HIGH
    if any(k in low for k in ("outdated", "update available", "banner",
                              "hardening", "consider", "suggestion")):
        return Severity.LOW
    return default


class LynisAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="lynis", category="compliance",
        description="Host security audit with Lynis (quick, read-only).",
        kind="external", binary="lynis", network=False, target_param="target",
        params=[
            ParamSpec("target", "string", False, "system", "Audit type",
                      enum=["system"]),
            ParamSpec("profile", "string", False, "", "Optional Lynis profile path"),
        ],
    )
    os_support = ("linux", "darwin")
    risk_class = "passive"
    auth_requirement = "local root recommended for full coverage"
    timeout_seconds = 900
    version_args = ["show", "version"]

    def build_argv(self, params):
        target = (get_str(params, "target", "system") or "system").lower()
        if target != "system":
            raise ValueError(f"invalid target: {target!r}")
        argv = ["audit", "system", "--quick", "--no-colors"]
        profile = _optional_path(params, "profile")
        if profile:
            argv += ["--profile", profile]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target", "system") or "system"
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                # lynis-report.dat key=value form
                m = re.match(r"^(warning|suggestion)\[\]=(.+)$", s)
                if m:
                    body = m.group(2).strip()
                    kind = m.group(1)
                    findings.append(self.finding(
                        target, f"Lynis {kind}: {body[:120]}",
                        _keyword_severity(body, Severity.MEDIUM if kind == "warning"
                                          else Severity.LOW),
                        description=body, evidence=s))
                    continue
                m = re.match(r"^hardening_index=(\d+)$", s)
                if m:
                    idx = int(m.group(1))
                    findings.append(self.finding(
                        target, f"Lynis hardening index: {idx}",
                        Severity.MEDIUM if idx < 50 else Severity.INFO,
                        description="Lynis overall hardening index (0-100).",
                        evidence=s))
                    continue
                # Human-readable audit output
                m = re.search(r"\[\s*(WARNING|SUGGESTION)\s*\]\s*(.+)$", s)
                if m:
                    kind, body = m.group(1).lower(), m.group(2).strip()
                    findings.append(self.finding(
                        target, f"Lynis {kind}: {body[:120]}",
                        _keyword_severity(body, Severity.MEDIUM if kind == "warning"
                                          else Severity.LOW),
                        description=body, evidence=s))
                    continue
                m = re.search(r"Hardening index\s*:\s*(\d+)", s)
                if m:
                    idx = int(m.group(1))
                    findings.append(self.finding(
                        target, f"Lynis hardening index: {idx}",
                        Severity.MEDIUM if idx < 50 else Severity.INFO,
                        description="Lynis overall hardening index (0-100).",
                        evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class OpenscapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="openscap", category="compliance",
        description="SCAP/XCCDF compliance evaluation with oscap (no remediation).",
        kind="external", binary="oscap", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local SCAP datastream/XCCDF file"),
            ParamSpec("profile", "string", False, "", "XCCDF profile id"),
        ],
    )
    os_support = ("linux",)
    risk_class = "passive"
    auth_requirement = "local root recommended for full coverage"
    timeout_seconds = 1800
    version_args = ["--version"]

    def build_argv(self, params):
        argv = ["xccdf", "eval"]
        profile = get_str(params, "profile").strip()
        if profile:
            if not _PROFILE_RE.match(profile):
                raise ValueError(f"invalid profile: {profile!r}")
            argv += ["--profile", profile]
        argv += ["--results", "/dev/stdout", _path(params)]
        return argv

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            text = str(output or "")
            # XML results: <rule-result idref="..."><result>fail</result>
            for m in re.finditer(
                    r'<rule-result[^>]*idref="([^"]+)"[^>]*>\s*<result>([^<]+)</result>',
                    text):
                rule, result = m.group(1), m.group(2).strip().lower()
                if result in ("fail", "error"):
                    findings.append(self.finding(
                        target, f"OpenSCAP rule failed: {rule}",
                        _keyword_severity(rule),
                        description=f"XCCDF rule {rule} result: {result}.",
                        evidence=m.group(0)[:1000]))
                if len(findings) >= _MAX_FINDINGS:
                    return findings
            if findings:
                return findings
            # Text results: Title/Rule blocks ending in "Result  fail"
            title = rule = ""
            for line in _lines(text):
                s = line.strip()
                m = re.match(r"^Title\s+(.+)$", s)
                if m:
                    title = m.group(1).strip()
                    continue
                m = re.match(r"^Rule\s+(\S+)$", s)
                if m:
                    rule = m.group(1).strip()
                    continue
                m = re.match(r"^Result\s+(pass|fail|error|notapplicable|"
                             r"notchecked|notselected|informational|fixed)$", s, re.I)
                if m and m.group(1).lower() in ("fail", "error"):
                    label = title or rule or "XCCDF rule"
                    findings.append(self.finding(
                        target, f"OpenSCAP rule failed: {label}",
                        _keyword_severity(label + " " + rule),
                        description=f"Rule {rule} result: {m.group(1).lower()}.",
                        evidence=s))
                    title = rule = ""
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class InspecAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="inspec", category="compliance",
        description="Chef InSpec compliance profile run against the local host (JSON).",
        kind="external", binary="inspec", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local InSpec profile path"),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "local root recommended for full coverage"
    timeout_seconds = 900
    version_args = ["version"]

    def build_argv(self, params):
        return ["exec", _path(params), "-t", "local://", "--reporter", "json"]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            data = _loads(output)
            if not isinstance(data, dict):
                return findings
            for profile in data.get("profiles") or []:
                if not isinstance(profile, dict):
                    continue
                for control in profile.get("controls") or []:
                    if not isinstance(control, dict):
                        continue
                    try:
                        impact = float(control.get("impact") or 0)
                    except (TypeError, ValueError):
                        impact = 0.0
                    sev = (Severity.CRITICAL if impact >= 0.9 else
                           Severity.HIGH if impact >= 0.7 else
                           Severity.MEDIUM if impact >= 0.4 else
                           Severity.LOW if impact > 0 else Severity.INFO)
                    for result in control.get("results") or []:
                        if not isinstance(result, dict):
                            continue
                        if str(result.get("status", "")).lower() != "failed":
                            continue
                        label = str(control.get("title") or control.get("id")
                                    or "InSpec control")
                        findings.append(self.finding(
                            target, f"InSpec control failed: {label}",
                            _keyword_severity(label, sev) if sev.rank < 3 else sev,
                            description=(str(control.get("desc") or "") + " "
                                         + str(result.get("message")
                                               or result.get("code_desc") or ""))[:2000],
                            evidence=json.dumps(
                                {"id": control.get("id"), "impact": impact,
                                 "result": result})[:1500]))
                        if len(findings) >= _MAX_FINDINGS:
                            return findings
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class AideAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="aide", category="compliance",
        description="AIDE file-integrity check against the existing database (read-only).",
        kind="external", binary="aide", network=False, target_param="config",
        params=[
            ParamSpec("config", "string", False, "/etc/aide/aide.conf",
                      "AIDE config path"),
        ],
    )
    os_support = ("linux",)
    risk_class = "passive"
    auth_requirement = "local root recommended"
    timeout_seconds = 1800
    version_args = ["--version"]

    def build_argv(self, params):
        return ["--check", "--config",
                _path(params, "config", "/etc/aide/aide.conf")]

    def parse(self, output, params):
        target = get_str(params, "config", "/etc/aide/aide.conf")
        findings = []
        try:
            section = ""
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"^(Added|Removed|Changed) entries:", s)
                if m:
                    section = m.group(1).lower()
                    continue
                if re.search(r"AIDE found differences", s):
                    findings.append(self.finding(
                        target, "AIDE found file-integrity differences",
                        Severity.MEDIUM, description=s, evidence=s))
                    continue
                # Entry lines: "f >.... mc.. : /etc/passwd" / "d = ... : /path"
                m = re.match(r"^[fdlpbcs]\s+[^:]*:\s*(\S.*)$", s)
                if m and section:
                    path = m.group(1).strip()
                    findings.append(self.finding(
                        target, f"AIDE {section} entry: {path}",
                        _keyword_severity(path, Severity.MEDIUM),
                        description=f"File {section} since the AIDE baseline.",
                        evidence=s))
                    continue
                m = re.match(r"^(Total number of files|Added files|Removed files|"
                             r"Changed files)\s*:\s*(\d+)$", s)
                if m and int(m.group(2)) > 0 and "Total" not in m.group(1):
                    findings.append(self.finding(
                        target, f"AIDE summary: {m.group(1)} = {m.group(2)}",
                        Severity.MEDIUM, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TripwireAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="tripwire", category="compliance",
        description="Tripwire integrity check against the existing database (read-only).",
        kind="external", binary="tripwire", network=False, target_param="config",
        params=[
            ParamSpec("config", "string", False, "", "Optional tripwire config path"),
        ],
    )
    os_support = ("linux",)
    risk_class = "passive"
    auth_requirement = "local root recommended"
    timeout_seconds = 1800
    version_args = ["--version"]

    def build_argv(self, params):
        argv = ["--check"]
        config = _optional_path(params, "config")
        if config:
            argv += ["--cfgfile", config]
        return argv

    def parse(self, output, params):
        target = get_str(params, "config") or "tripwire"
        findings = []
        try:
            rule = section = ""
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"^Rule Name:\s*(.+)$", s)
                if m:
                    rule = m.group(1).strip()
                    continue
                m = re.match(r"^(Added|Removed|Modified):\s*$", s)
                if m:
                    section = m.group(1).lower()
                    continue
                m = re.match(r'^"([^"]+)"$', s)
                if m and section:
                    path = m.group(1)
                    findings.append(self.finding(
                        target, f"Tripwire {section} object: {path}",
                        _keyword_severity(path, Severity.MEDIUM),
                        description=f"Object {section} since the Tripwire "
                                    f"baseline (rule: {rule or 'unknown'}).",
                        evidence=s))
                    continue
                m = re.search(r"Total violations found:\s*(\d+)", s)
                if m and int(m.group(1)) > 0 and not findings:
                    findings.append(self.finding(
                        target, f"Tripwire violations found: {m.group(1)}",
                        Severity.MEDIUM, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HashdeepAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="hashdeep", category="compliance",
        description="Recursive hashing / hashdeep audit against a known-hash file.",
        kind="external", binary="hashdeep", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local file/directory"),
            ParamSpec("known_hashes", "string", False, "",
                      "Known-hash file; when set, runs in audit mode (-a -k)"),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "none"
    timeout_seconds = 1800
    version_args = ["-V"]

    def build_argv(self, params):
        known = _optional_path(params, "known_hashes")
        argv = ["-r"]
        if known:
            argv += ["-a", "-k", known]
        argv.append(_path(params))
        return argv

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            hashed = 0
            for line in _lines(output):
                s = line.strip()
                if not s or s.startswith("%%%%") or s.startswith("##"):
                    continue
                m = re.match(r"^(.+?):\s*(No match|Ok|Moved from .+)$", s)
                if m:
                    if m.group(2) == "No match":
                        findings.append(self.finding(
                            target, f"Hashdeep audit mismatch: {m.group(1)}",
                            _keyword_severity(m.group(1), Severity.MEDIUM),
                            description="File hash does not match the known-hash set.",
                            evidence=s))
                    continue
                if re.search(r"Audit (passed|failed)", s):
                    failed = "failed" in s.lower()
                    findings.append(self.finding(
                        target, f"Hashdeep audit {'failed' if failed else 'passed'}",
                        Severity.MEDIUM if failed else Severity.INFO, evidence=s))
                    continue
                m = re.match(r"^(\d+),([0-9a-fA-F]{32,}),(.+)$", s)
                if m:  # plain hash listing: size,hash,filename
                    hashed += 1
                if len(findings) >= _MAX_FINDINGS:
                    break
            if hashed and not findings:
                findings.append(self.finding(
                    target, f"Hashdeep hashed {hashed} file(s)", Severity.INFO,
                    description="Recursive hash listing completed; no audit "
                                "known-hash file was supplied."))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class DockleAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="dockle", category="compliance",
        description="Container image CIS-Docker-benchmark checks with Dockle (JSON).",
        kind="external", binary="dockle", network=False, target_param="image",
        params=[
            ParamSpec("image", "string", True, None, "Container image reference"),
        ],
    )
    os_support = ("linux", "darwin")
    risk_class = "passive"
    auth_requirement = "local container runtime access"
    timeout_seconds = 600
    version_args = ["--version"]

    def build_argv(self, params):
        return ["--format", "json", "--exit-code", "0", _image(params)]

    def parse(self, output, params):
        target = get_str(params, "image")
        findings = []
        try:
            data = _loads(output)
            details = data.get("details") if isinstance(data, dict) else None
            if isinstance(details, list):
                sev_map = {"FATAL": Severity.HIGH, "WARN": Severity.MEDIUM,
                           "INFO": Severity.LOW, "PASS": None, "SKIP": None}
                for d in details:
                    if not isinstance(d, dict):
                        continue
                    sev = sev_map.get(str(d.get("level", "")).upper(), Severity.LOW)
                    if sev is None:
                        continue
                    alerts = d.get("alerts") or []
                    findings.append(self.finding(
                        target,
                        f"Dockle {d.get('code', '')} {d.get('title', 'check')}".strip(),
                        _keyword_severity(str(d.get("title", "")), sev)
                        if sev.rank < 3 else sev,
                        description="; ".join(str(a) for a in alerts)[:2000],
                        evidence=json.dumps(d)[:1500]))
                    if len(findings) >= _MAX_FINDINGS:
                        break
                return findings
            for line in _lines(output):
                m = re.match(r"^(FATAL|WARN|INFO)\s+-\s+(\S+):\s*(.+)$", line.strip())
                if m:
                    findings.append(self.finding(
                        target, f"Dockle {m.group(2)}: {m.group(3)[:120]}",
                        {"FATAL": Severity.HIGH, "WARN": Severity.MEDIUM,
                         "INFO": Severity.LOW}[m.group(1)],
                        description=m.group(3), evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ClairAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="clair", category="compliance",
        description="Container image vulnerability report via a local Clair server.",
        kind="external", binary="clairctl", network=False, target_param="image",
        params=[
            ParamSpec("image", "string", True, None, "Container image reference"),
            ParamSpec("host", "string", False, "http://127.0.0.1:6060",
                      "Local Clair server base URL (loopback only)"),
        ],
    )
    os_support = ("linux", "darwin")
    risk_class = "passive"
    auth_requirement = "local Clair server"
    timeout_seconds = 900
    version_args = ["--version"]

    def build_argv(self, params):
        host = (get_str(params, "host", "http://127.0.0.1:6060")
                or "http://127.0.0.1:6060").strip().rstrip("/")
        parsed = urlparse(host)
        if parsed.scheme not in ("http", "https") or parsed.hostname not in (
                "127.0.0.1", "localhost", "::1"):
            raise ValueError(f"clair host must be a loopback URL: {host!r}")
        return ["report", "--host", host, _image(params)]

    def parse(self, output, params):
        target = get_str(params, "image")
        findings = []
        seen = set()

        def visit(node):
            if len(findings) >= _MAX_FINDINGS:
                return
            if isinstance(node, dict):
                name = node.get("name") or node.get("id")
                severity = node.get("severity")
                if name and severity and (
                        "description" in node or "links" in node
                        or "fixed_in_version" in node or "normalized_severity" in node):
                    key = (str(name), str(node.get("package", {}).get("name", ""))
                           if isinstance(node.get("package"), dict) else "")
                    if key not in seen:
                        seen.add(key)
                        links = node.get("links") or []
                        if isinstance(links, str):
                            links = [links]
                        fixed = node.get("fixed_in_version")
                        findings.append(self.finding(
                            target, f"Clair: {name}",
                            Severity.coerce(str(
                                node.get("normalized_severity") or severity).lower()),
                            description=(str(node.get("description") or "")[:1500]
                                         + (f" Fixed in {fixed}." if fixed else "")),
                            evidence=json.dumps(node)[:1500],
                            references=[str(x) for x in links][:5]))
                    return
                for value in node.values():
                    visit(value)
            elif isinstance(node, list):
                for value in node:
                    visit(value)

        try:
            data = _loads(output)
            if data is not None:
                visit(data)
                return findings
            for line in _lines(output):
                m = re.match(r"^(\S+)\s+\((Critical|High|Medium|Low|Unknown)\)\s*(.*)$",
                             line.strip(), re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Clair: {m.group(1)}",
                        Severity.coerce(m.group(2).lower()),
                        description=m.group(3), evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


COMPLIANCE_ADAPTER_CLASSES = [
    LynisAdapter, OpenscapAdapter, InspecAdapter, AideAdapter,
    TripwireAdapter, HashdeepAdapter, DockleAdapter, ClairAdapter,
]
