"""External SAST / secret / dependency adapters for N0PERM SENTINEL .

Category ``sast``: semgrep, bandit, gitleaks, osv-scanner. All take a local
filesystem ``path`` target (``network=False``, ``target_param="path"``), so the
registry scope gate does not apply; the operator is responsible for only
pointing them at code they are authorised to inspect. Note semgrep
``--config auto`` and osv-scanner may consult their vendors' online rule /
vulnerability databases depending on local configuration -- pass a local
rules path (semgrep ``config``) for a fully offline run.

Safety: argv-only construction (never a shell string). Paths are single argv
elements; values starting with ``-`` or containing control characters are
rejected to prevent flag injection. Path existence is deliberately *not*
enforced in ``build_argv`` (the tool itself reports a missing path, and argv
construction stays pure/testable). gitleaks runs with ``--redact`` and the
parser strips ``Secret``/``Match`` fields, so leaked values never land in
findings/evidence. gitleaks exit code 1 means "leaks found", not failure:
the base ``execute()`` only fails on timeout, so stdout JSON is still parsed.

Parsers consume the tools' JSON output and never raise on garbage input.

Adapter metadata (class attributes on every adapter, for the
coordinator to surface in health/catalogue):
``os_support`` tuple of OS names, ``risk_class`` one of
"passive"/"active"/"intrusive", ``auth_requirement`` free-text string,
``timeout_seconds`` suggested per-tool timeout, ``version_args`` argv suffix
that prints the tool version.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 500
_CWE_RE = re.compile(r"CWE-\d+", re.I)
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+:-]*$")


def _path(params, name="path"):
    v = get_str(params, name).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
    return v


def _token(value, name):
    v = str(value or "").strip()
    if not _TOKEN_RE.match(v):
        raise ValueError(f"invalid {name}: {v!r}")
    return v


def _loads(output):
    try:
        return json.loads(str(output or "").strip())
    except (ValueError, TypeError):
        return None


def _cwe_refs(*values):
    refs = []
    for value in values:
        items = value if isinstance(value, (list, tuple)) else [value]
        for item in items:
            for m in _CWE_RE.findall(str(item or "")):
                ref = m.upper()
                if ref not in refs:
                    refs.append(ref)
    return refs


class SemgrepAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="semgrep", category="sast",
        description="Static analysis with Semgrep rules (JSON output).",
        kind="external", binary="semgrep", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local file/directory to scan"),
            ParamSpec("config", "string", False, "auto",
                      "Rule config: 'auto', a registry pack (p/...) or local rules path"),
        ],
    )
    os_support = ("linux", "darwin")
    risk_class = "passive"
    auth_requirement = "none"
    timeout_seconds = 600
    version_args = ["--version"]

    def build_argv(self, params):
        config = _token(get_str(params, "config", "auto") or "auto", "config")
        return ["--json", "--quiet", "--config", config, _path(params)]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            data = _loads(output)
            if not isinstance(data, dict):
                return findings
            sev_map = {"ERROR": Severity.HIGH, "CRITICAL": Severity.CRITICAL,
                       "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
            for r in data.get("results") or []:
                if not isinstance(r, dict):
                    continue
                extra = r.get("extra") if isinstance(r.get("extra"), dict) else {}
                meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
                check = str(r.get("check_id") or "semgrep-rule")
                loc = str(r.get("path") or target)
                start = r.get("start") if isinstance(r.get("start"), dict) else {}
                if start.get("line"):
                    loc = f"{loc}:{start['line']}"
                refs = _cwe_refs(meta.get("cwe"), meta.get("owasp"))
                for ref in meta.get("references") or []:
                    if str(ref) not in refs:
                        refs.append(str(ref))
                findings.append(self.finding(
                    target, f"Semgrep: {check}",
                    sev_map.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM),
                    description=str(extra.get("message") or "")[:2000]
                    + (f" [{loc}]" if loc else ""),
                    evidence=json.dumps(r)[:1500], references=refs[:6]))
                if len(findings) >= _MAX_FINDINGS:
                    break
            errors = data.get("errors") or []
            if errors and len(findings) < _MAX_FINDINGS:
                findings.append(self.finding(
                    target, f"Semgrep reported {len(errors)} scan error(s)",
                    Severity.INFO,
                    description=str(errors[0])[:1000] if errors else "",
                    evidence=json.dumps(errors)[:1500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class BanditAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="bandit", category="sast",
        description="Python security linting with Bandit (JSON output).",
        kind="external", binary="bandit", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local Python file/directory"),
            ParamSpec("recursive", "boolean", False, True, "Recurse into directories"),
            ParamSpec("severity_level", "string", False, "low",
                      "Minimum severity to report", enum=["low", "medium", "high"]),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "none"
    timeout_seconds = 300
    version_args = ["--version"]

    def build_argv(self, params):
        level = (get_str(params, "severity_level", "low") or "low").lower()
        if level not in ("low", "medium", "high"):
            raise ValueError(f"invalid severity_level: {level!r}")
        argv = []
        if get_bool(params, "recursive", True):
            argv.append("-r")
        argv += ["-f", "json", "-q"]
        if level != "low":
            argv.append("-ll" if level == "medium" else "-lll")
        argv.append(_path(params))
        return argv

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            data = _loads(output)
            if not isinstance(data, dict):
                return findings
            for r in data.get("results") or []:
                if not isinstance(r, dict):
                    continue
                sev = Severity.coerce(str(r.get("issue_severity", "low")).lower())
                # Low-confidence high-severity hits are commonly false positives.
                if str(r.get("issue_confidence", "")).upper() == "LOW" \
                        and sev.rank > Severity.MEDIUM.rank:
                    sev = Severity.MEDIUM
                cwe = r.get("issue_cwe") if isinstance(r.get("issue_cwe"), dict) else {}
                refs = _cwe_refs(f"CWE-{cwe['id']}" if cwe.get("id") else "",
                                 cwe.get("link"))
                if r.get("more_info"):
                    refs.append(str(r["more_info"]))
                loc = str(r.get("filename") or target)
                if r.get("line_number"):
                    loc = f"{loc}:{r['line_number']}"
                findings.append(self.finding(
                    target,
                    f"Bandit {r.get('test_id', '')} {r.get('test_name', 'issue')}".strip(),
                    sev,
                    description=f"{r.get('issue_text', '')} [{loc}] "
                                f"(confidence {r.get('issue_confidence', '?')})"[:2000],
                    evidence=json.dumps(r)[:1500], references=refs[:6]))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class GitleaksAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="gitleaks", category="sast",
        description="Secret scanning of a git repo / directory (redacted JSON).",
        kind="external", binary="gitleaks", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local repo/directory to scan"),
            ParamSpec("scan_mode", "string", False, "git",
                      "git = scan history (detect), dir = scan files as-is",
                      enum=["git", "dir"]),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "none"
    timeout_seconds = 600
    version_args = ["version"]

    def build_argv(self, params):
        mode = (get_str(params, "scan_mode", "git") or "git").lower()
        if mode not in ("git", "dir"):
            raise ValueError(f"invalid scan_mode: {mode!r}")
        # Exit code 1 = leaks found (parsed, not a failure). --redact keeps
        # secret values out of the report entirely.
        return ["detect" if mode == "git" else "dir",
                "--source", _path(params),
                "--report-format", "json", "--report-path", "/dev/stdout",
                "--redact", "--no-banner"]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            data = _loads(output)
            if isinstance(data, dict):  # tolerate {"findings": [...]} wrappers
                data = data.get("findings") or data.get("results") or []
            if not isinstance(data, list):
                return findings
            for r in data:
                if not isinstance(r, dict):
                    continue
                rule = str(r.get("RuleID") or r.get("rule_id") or "secret")
                desc = str(r.get("Description") or r.get("description") or "Secret found")
                loc = str(r.get("File") or r.get("file") or target)
                line = r.get("StartLine") or r.get("start_line")
                if line:
                    loc = f"{loc}:{line}"
                critical = any(k in rule.lower() for k in
                               ("private-key", "aws-access", "gcp-service-account",
                                "azure", "github-pat"))
                safe = {k: v for k, v in r.items()
                        if k.lower() not in ("secret", "match")}
                findings.append(self.finding(
                    target, f"Secret detected: {rule} ({desc})",
                    Severity.CRITICAL if critical else Severity.HIGH,
                    description=f"{desc} at {loc}. Value redacted; rotate the "
                                f"credential and purge it from history.",
                    evidence=json.dumps(safe)[:1500],
                    references=["CWE-798"]))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class OsvScannerAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="osv-scanner", category="sast",
        description="Known-vulnerability scan of dependency manifests/lockfiles (OSV).",
        kind="external", binary="osv-scanner", network=False, target_param="path",
        params=[
            ParamSpec("path", "string", True, None, "Local directory/lockfile to scan"),
            ParamSpec("recursive", "boolean", False, True, "Recurse into directories"),
        ],
    )
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "none"
    timeout_seconds = 600
    version_args = ["--version"]

    def build_argv(self, params):
        argv = ["--format", "json"]
        if get_bool(params, "recursive", True):
            argv.append("-r")
        argv.append(_path(params))
        return argv

    @staticmethod
    def _severity(vuln, group):
        db = vuln.get("database_specific") if isinstance(
            vuln.get("database_specific"), dict) else {}
        label = str(db.get("severity") or "").lower()
        if label in ("critical", "high", "medium", "moderate", "low"):
            return Severity.MEDIUM if label == "moderate" else Severity.coerce(label)
        score = None
        if isinstance(group, dict) and group.get("max_severity"):
            try:
                score = float(group["max_severity"])
            except (TypeError, ValueError):
                score = None
        if score is None:
            for s in vuln.get("severity") or []:
                if isinstance(s, dict):
                    try:
                        score = float(s.get("score"))
                        break
                    except (TypeError, ValueError):
                        continue
        if score is None:
            return Severity.MEDIUM
        if score >= 9:
            return Severity.CRITICAL
        if score >= 7:
            return Severity.HIGH
        if score >= 4:
            return Severity.MEDIUM
        return Severity.LOW if score > 0 else Severity.INFO

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            data = _loads(output)
            if not isinstance(data, dict):
                return findings
            for result in data.get("results") or []:
                if not isinstance(result, dict):
                    continue
                source = result.get("source") if isinstance(result.get("source"), dict) else {}
                for pkg_entry in result.get("packages") or []:
                    if not isinstance(pkg_entry, dict):
                        continue
                    pkg = pkg_entry.get("package") if isinstance(
                        pkg_entry.get("package"), dict) else {}
                    groups = {}
                    for g in pkg_entry.get("groups") or []:
                        if isinstance(g, dict):
                            for vid in g.get("ids") or []:
                                groups[str(vid)] = g
                    for vuln in pkg_entry.get("vulnerabilities") or []:
                        if not isinstance(vuln, dict):
                            continue
                        vid = str(vuln.get("id") or "OSV")
                        aliases = [str(a) for a in vuln.get("aliases") or []]
                        refs = [str(r["url"]) for r in vuln.get("references") or []
                                if isinstance(r, dict) and r.get("url")]
                        refs += _cwe_refs(json.dumps(vuln.get("database_specific") or {}))
                        name = pkg.get("name", "?")
                        version = pkg.get("version", "?")
                        eco = pkg.get("ecosystem", "")
                        findings.append(self.finding(
                            target,
                            f"{vid} in {name}@{version}" + (f" ({eco})" if eco else ""),
                            self._severity(vuln, groups.get(vid)),
                            description=(str(vuln.get("summary")
                                             or vuln.get("details") or "")[:1500]
                                         + (f" Aliases: {', '.join(aliases)}." if aliases else "")
                                         + (f" Source: {source.get('path')}."
                                            if source.get("path") else "")),
                            evidence=json.dumps(
                                {"id": vid, "package": pkg,
                                 "summary": vuln.get("summary")})[:1500],
                            references=refs[:6]))
                        if len(findings) >= _MAX_FINDINGS:
                            return findings
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


SAST_ADAPTER_CLASSES = [
    SemgrepAdapter, BanditAdapter, GitleaksAdapter, OsvScannerAdapter,
]
