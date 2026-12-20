"""External web adapters for N0PERM SENTINEL.

Argv-only construction (never a shell string), targets validated with
``safe_target(url=True)`` where a URL is expected, rate/thread caps and no
destructive flags (no sqlmap dumping, no nikto DOS tuning, etc.).
Parsers accept the tools' machine-readable output where available and fall
back to their normal text lines; they never raise on garbage input.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 500
_DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)"
    r"(\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*\.?$"
)
_CSV_TOKEN_RE = re.compile(r"^[A-Za-z0-9._/-]+(,[A-Za-z0-9._/-]+)*$")


def _clamp(value, lo, hi):
    return max(lo, min(hi, int(value)))


def _url(params):
    return safe_target(get_str(params, "target"), url=True)


def _domain(params):
    v = safe_target(get_str(params, "target"))
    if "://" in v or "/" in v or ":" in v or not _HOST_RE.match(v) or "." not in v:
        raise ValueError(f"target must be a domain name: {v!r}")
    return v


def _hostport(params):
    """Accept host, host:port or URL; return host:port (default 443)."""
    raw = get_str(params, "target").strip()
    if "://" in raw:
        p = urlparse(safe_target(raw, url=True))
        return f"{p.hostname}:{p.port or (443 if p.scheme == 'https' else 80)}"
    v = safe_target(raw)
    if "/" in v:
        raise ValueError(f"target must be a host, host:port or URL: {v!r}")
    if ":" in v:
        host, _, port = v.rpartition(":")
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError(f"invalid port: {v!r}")
        if not _HOST_RE.match(host):
            raise ValueError(f"invalid host: {v!r}")
        return v
    if not _HOST_RE.match(v):
        raise ValueError(f"invalid host: {v!r}")
    return f"{v}:443"


def _wordlist(params):
    v = get_str(params, "wordlist", _DEFAULT_WORDLIST).strip() or _DEFAULT_WORDLIST
    return safe_target(v)  # rejects leading dash / shell metacharacters


def _csv(value, default, name, allowed=None):
    v = str(value or "").strip() or default
    if not _CSV_TOKEN_RE.match(v):
        raise ValueError(f"invalid {name}: {v!r}")
    if allowed is not None:
        bad = [t for t in v.split(",") if t not in allowed]
        if bad:
            raise ValueError(f"invalid {name} value(s): {bad!r}")
    return v


def _enum(value, allowed, name):
    v = str(value or "").strip()
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _lines(output):
    return str(output or "").splitlines()


def _path_severity(text):
    low = text.lower()
    if any(k in low for k in (".git", ".env", "backup", ".sql", "wp-config", "id_rsa")):
        return Severity.MEDIUM
    if any(k in low for k in ("admin", "login", "phpmyadmin", "config")):
        return Severity.LOW
    return Severity.INFO


class NucleiAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="nuclei", category="web",
        description="Template-based vulnerability scanning (severity/tag filtered, rate capped).",
        kind="external", binary="nuclei", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("severity", "string", False, "medium,high,critical",
                      "Comma-separated severities"),
            ParamSpec("tags", "string", False, "", "Comma-separated template tags"),
            ParamSpec("rate_limit", "integer", False, 50, "Requests/sec (capped at 150)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        severity = _csv(get_str(params, "severity"), "medium,high,critical", "severity",
                        allowed={"info", "low", "medium", "high", "critical", "unknown"})
        argv = ["-u", target, "-jsonl", "-silent", "-rate-limit",
                str(_clamp(get_int(params, "rate_limit", 50), 1, 150)),
                "-severity", severity]
        tags = get_str(params, "tags").strip()
        if tags:
            argv += ["-tags", _csv(tags, "", "tags")]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("{"):
                    try:
                        d = json.loads(s)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(d, dict):
                        continue
                    info = d.get("info") if isinstance(d.get("info"), dict) else {}
                    name = str(info.get("name") or d.get("template-id") or "nuclei finding")
                    sev = Severity.coerce(info.get("severity") or "info")
                    matched = str(d.get("matched-at") or d.get("host") or target)
                    refs = info.get("reference") or []
                    if isinstance(refs, str):
                        refs = [refs]
                    findings.append(self.finding(
                        target, f"{name} ({d.get('template-id', 'nuclei')})", sev,
                        description=str(info.get("description") or f"Matched at {matched}"),
                        evidence=s[:1500],
                        references=[str(r) for r in refs][:5]))
                    continue
                m = re.match(r"^\[([^\]]+)\]\s+\[[^\]]+\]\s+\[(info|low|medium|high|critical)\]\s+(\S+)",
                             s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Nuclei template matched: {m.group(1)}",
                        Severity.coerce(m.group(2)),
                        description=f"Matched at {m.group(3)}", evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class NiktoAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="nikto", category="web",
        description="Web server scanner (DOS tuning excluded, time capped).",
        kind="external", binary="nikto", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("max_time_seconds", "integer", False, 300, "Max scan time (capped)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        return ["-h", target, "-nointeractive", "-Tuning", "x6",
                "-maxtime", f"{_clamp(get_int(params, 'max_time_seconds', 300), 30, 1800)}s"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        skip = ("target ip", "target hostname", "target port", "start time",
                "end time", "host(s) tested", "requests:", "error(s)")
        try:
            for line in _lines(output):
                s = line.strip()
                if not s.startswith("+"):
                    continue
                body = s.lstrip("+ ").strip()
                if not body or body.lower().startswith(skip):
                    continue
                low = body.lower()
                if body.lower().startswith("server:"):
                    sev, title = Severity.INFO, "Server banner disclosed"
                elif any(k in low for k in ("vulnerab", "injection", "xss", "remote file",
                                             "command execution", "sql")):
                    sev, title = Severity.MEDIUM, "Nikto potential vulnerability"
                elif any(k in low for k in ("outdated", "out of date", "directory indexing",
                                             "trace", "x-frame", "header")):
                    sev, title = Severity.LOW, "Nikto hardening issue"
                else:
                    sev, title = Severity.LOW, "Nikto finding"
                findings.append(self.finding(target, title, sev,
                                             description=body, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class GobusterAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="gobuster", category="web",
        description="Directory/file brute forcing with a wordlist (threads capped).",
        kind="external", binary="gobuster", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("wordlist", "string", False, _DEFAULT_WORDLIST, "Wordlist path"),
            ParamSpec("extensions", "string", False, "php,html,txt", "File extensions"),
            ParamSpec("threads", "integer", False, 10, "Threads (capped at 20)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        argv = ["dir", "-u", target, "-w", _wordlist(params),
                "-t", str(_clamp(get_int(params, "threads", 10), 1, 20)),
                "-q", "--no-error"]
        ext = get_str(params, "extensions", "php,html,txt").strip()
        if ext:
            argv += ["-x", _csv(ext, "php,html,txt", "extensions")]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                m = re.match(r"^(\S+)\s+\(Status:\s*(\d{3})\)(?:\s+\[Size:\s*(\d+)\])?"
                             r"(?:\s+\[-->\s*(\S+)\])?", line.strip())
                if m:
                    path, status, size, redirect = m.groups()
                    desc = f"HTTP {status}" + (f", {size} bytes" if size else "") \
                        + (f", redirects to {redirect}" if redirect else "")
                    findings.append(self.finding(
                        target, f"Discovered path: {path}", _path_severity(path),
                        description=desc, evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class FfufAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="ffuf", category="web",
        description="Fast web fuzzer for content discovery (rate capped, JSON output).",
        kind="external", binary="ffuf", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL (FUZZ appended if absent)"),
            ParamSpec("wordlist", "string", False, _DEFAULT_WORDLIST, "Wordlist path"),
            ParamSpec("extensions", "string", False, "", "Extensions e.g. .php,.html"),
            ParamSpec("rate", "integer", False, 50, "Requests/sec (capped at 100)"),
            ParamSpec("match_codes", "string", False, "200,204,301,302,307,401,403",
                      "HTTP codes to match"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        if "FUZZ" not in target:
            target = target.rstrip("/") + "/FUZZ"
        codes = _csv(get_str(params, "match_codes"), "200,204,301,302,307,401,403",
                     "match_codes")
        if not re.fullmatch(r"\d{3}(,\d{3})*", codes):
            raise ValueError(f"invalid match_codes: {codes!r}")
        argv = ["-u", target, "-w", _wordlist(params),
                "-rate", str(_clamp(get_int(params, "rate", 50), 1, 100)),
                "-mc", codes, "-of", "json", "-o", "/dev/stdout", "-s"]
        ext = get_str(params, "extensions").strip()
        if ext:
            if not re.fullmatch(r"\.[A-Za-z0-9]+(,\.[A-Za-z0-9]+)*", ext):
                raise ValueError(f"invalid extensions: {ext!r}")
            argv += ["-e", ext]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            text = str(output or "").strip()
            results = []
            if text.startswith("{"):
                try:
                    d = json.loads(text)
                    if isinstance(d, dict) and isinstance(d.get("results"), list):
                        results = d["results"]
                except (ValueError, TypeError):
                    results = []
            for r in results:
                if not isinstance(r, dict):
                    continue
                url = str(r.get("url") or "")
                word = ""
                if isinstance(r.get("input"), dict):
                    word = str(r["input"].get("FUZZ") or "")
                label = url or word
                if not label:
                    continue
                findings.append(self.finding(
                    target, f"Discovered path: {label}", _path_severity(label),
                    description=f"HTTP {r.get('status', '')}, {r.get('length', '')} bytes",
                    evidence=json.dumps(r)[:1000]))
            if not findings:
                for line in _lines(output):
                    m = re.match(r"^(\S+)\s+\[Status:\s*(\d{3}),\s*Size:\s*(\d+)", line.strip())
                    if m:
                        findings.append(self.finding(
                            target, f"Discovered path: {m.group(1)}",
                            _path_severity(m.group(1)),
                            description=f"HTTP {m.group(2)}, {m.group(3)} bytes",
                            evidence=line.strip()))
                    if len(findings) >= _MAX_FINDINGS:
                        break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class FeroxbusterAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="feroxbuster", category="web",
        description="Recursive content discovery (depth/threads/rate capped, JSON lines).",
        kind="external", binary="feroxbuster", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("wordlist", "string", False, _DEFAULT_WORDLIST, "Wordlist path"),
            ParamSpec("depth", "integer", False, 2, "Recursion depth (capped at 4)"),
            ParamSpec("threads", "integer", False, 10, "Threads (capped at 20)"),
            ParamSpec("rate_limit", "integer", False, 50, "Requests/sec (capped at 100)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        return ["-u", target, "-w", _wordlist(params),
                "--depth", str(_clamp(get_int(params, "depth", 2), 0, 4)),
                "-t", str(_clamp(get_int(params, "threads", 10), 1, 20)),
                "--rate-limit", str(_clamp(get_int(params, "rate_limit", 50), 1, 100)),
                "--silent", "--json"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("{"):
                    try:
                        d = json.loads(s)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(d, dict) or d.get("type") not in (None, "response"):
                        continue
                    url = str(d.get("url") or "")
                    if not url:
                        continue
                    findings.append(self.finding(
                        target, f"Discovered path: {url}", _path_severity(url),
                        description=f"HTTP {d.get('status', '')}, "
                                    f"{d.get('content_length', '')} bytes",
                        evidence=s[:1000]))
                    continue
                m = re.match(r"^(\d{3})\s+\w+\s+.*?(\d+)c\s+(https?://\S+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Discovered path: {m.group(3)}", _path_severity(m.group(3)),
                        description=f"HTTP {m.group(1)}, {m.group(2)} bytes", evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class DirsearchAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="dirsearch", category="web",
        description="Web path scanner (extensions and threads capped).",
        kind="external", binary="dirsearch", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("extensions", "string", False, "php,html,js", "File extensions"),
            ParamSpec("threads", "integer", False, 10, "Threads (capped at 20)"),
            ParamSpec("wordlist", "string", False, "", "Optional wordlist path"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        ext = _csv(get_str(params, "extensions"), "php,html,js", "extensions")
        argv = ["-u", target, "-e", ext,
                "-t", str(_clamp(get_int(params, "threads", 10), 1, 20)), "-q"]
        if get_str(params, "wordlist").strip():
            argv += ["-w", _wordlist(params)]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"\b(\d{3})\s+-\s+([\d.]+\s*[KMG]?B)\s+-\s+(https?://\S+)", s)
                if not m:
                    m = re.match(r"^(\d{3})\s+([\d.]+\s*[KMG]?B)\s+(https?://\S+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Discovered path: {m.group(3)}", _path_severity(m.group(3)),
                        description=f"HTTP {m.group(1)}, {m.group(2)}", evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class SqlmapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="sqlmap", category="web",
        description="SQL injection detection only (level/risk capped, no dumping).",
        kind="external", binary="sqlmap", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL with parameters"),
            ParamSpec("level", "integer", False, 1, "Level 1-3 (capped)"),
            ParamSpec("risk", "integer", False, 1, "Risk 1-2 (capped)"),
            ParamSpec("technique", "string", False, "BEUST", "Techniques subset of BEUSTQ"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        technique = get_str(params, "technique", "BEUST").strip().upper() or "BEUST"
        if not re.fullmatch(r"[BEUSTQ]{1,6}", technique):
            raise ValueError(f"invalid technique: {technique!r}")
        return ["-u", target, "--batch",
                f"--level={_clamp(get_int(params, 'level', 1), 1, 3)}",
                f"--risk={_clamp(get_int(params, 'risk', 1), 1, 2)}",
                "--threads=1", f"--technique={technique}", "--disable-coloring"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            current = None
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"Parameter:\s*(\S+)\s*\(([^)]*)\)", s)
                if m:
                    current = m.group(1)
                    findings.append(self.finding(
                        target, f"SQL injection in parameter '{current}'", Severity.HIGH,
                        description=f"Injectable parameter ({m.group(2)}).", evidence=s))
                    continue
                m = re.search(r"parameter '([^']+)' is vulnerable", s, re.I)
                if m and not any(m.group(1) in f.title for f in findings):
                    findings.append(self.finding(
                        target, f"SQL injection in parameter '{m.group(1)}'", Severity.HIGH,
                        evidence=s))
                    continue
                if re.match(r"^(Type|Title|Payload):", s) and findings:
                    findings[-1].description = (
                        findings[-1].description + " " + s).strip()[:2000]
                    findings[-1].evidence = (findings[-1].evidence + "\n" + s)[:8000]
                    continue
                m = re.search(r"back-end DBMS:\s*(.+)$", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Back-end DBMS identified: {m.group(1).strip()}",
                        Severity.INFO, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class DalfoxAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="dalfox", category="web",
        description="XSS scanner (worker count capped, POC output).",
        kind="external", binary="dalfox", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL with parameters"),
            ParamSpec("worker", "integer", False, 10, "Workers (capped at 20)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        return ["url", target, "--silence", "--no-color",
                "--worker", str(_clamp(get_int(params, "worker", 10), 1, 20))]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if "[POC]" in s or re.search(r"\[V\].*(XSS|Reflected|Stored|DOM)", s, re.I):
                    url = re.search(r"https?://\S+", s)
                    findings.append(self.finding(
                        target, "Cross-site scripting (XSS) found", Severity.HIGH,
                        description=f"Proof of concept: {url.group(0)}" if url else s,
                        evidence=s))
                elif re.search(r"\[G\].*(XSS|injection)", s, re.I):
                    findings.append(self.finding(
                        target, "Possible XSS injection point", Severity.MEDIUM, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class WpscanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="wpscan", category="web",
        description="WordPress scanner: version, plugins/themes and known vulnerabilities.",
        kind="external", binary="wpscan", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "WordPress site URL"),
            ParamSpec("enumerate", "string", False, "vp,vt,u",
                      "Enumerate: vp,vt,tt,cb,dbe,u,m"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        enumerate_ = _csv(get_str(params, "enumerate"), "vp,vt,u", "enumerate",
                          allowed={"vp", "vt", "tt", "cb", "dbe", "u", "m", "ap", "at"})
        return ["--url", target, "--enumerate", enumerate_, "--format", "json",
                "--no-banner", "--throttle", "500", "--random-user-agent"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []

        def add_vulns(owner, vulns):
            for v in vulns or []:
                if not isinstance(v, dict):
                    continue
                title = str(v.get("title") or "WordPress vulnerability")
                fixed = v.get("fixed_in")
                refs = []
                if isinstance(v.get("references"), dict):
                    for vals in v["references"].values():
                        if isinstance(vals, list):
                            refs += [str(x) for x in vals]
                findings.append(self.finding(
                    target, f"{owner}: {title}", Severity.HIGH,
                    description=f"Fixed in {fixed}." if fixed else "No fix version listed.",
                    evidence=json.dumps(v)[:1500], references=refs[:5]))

        try:
            text = str(output or "").strip()
            d = None
            if text.startswith("{"):
                try:
                    d = json.loads(text)
                except (ValueError, TypeError):
                    d = None
            if isinstance(d, dict):
                version = d.get("version") if isinstance(d.get("version"), dict) else {}
                if version.get("number"):
                    outdated = str(version.get("status", "")).lower() == "insecure"
                    findings.append(self.finding(
                        target, f"WordPress version {version['number']}",
                        Severity.MEDIUM if outdated else Severity.INFO,
                        description=f"Status: {version.get('status', 'unknown')}",
                        evidence=json.dumps(version)[:1000]))
                    add_vulns("WordPress core", version.get("vulnerabilities"))
                theme = d.get("main_theme") if isinstance(d.get("main_theme"), dict) else {}
                if theme.get("slug"):
                    findings.append(self.finding(
                        target, f"WordPress theme: {theme['slug']}", Severity.INFO,
                        evidence=json.dumps(theme)[:1000]))
                    add_vulns(f"Theme {theme['slug']}", theme.get("vulnerabilities"))
                plugins = d.get("plugins") if isinstance(d.get("plugins"), dict) else {}
                for slug, plugin in plugins.items():
                    if isinstance(plugin, dict):
                        findings.append(self.finding(
                            target, f"WordPress plugin: {slug}", Severity.INFO,
                            evidence=json.dumps(plugin)[:1000]))
                        add_vulns(f"Plugin {slug}", plugin.get("vulnerabilities"))
                for item in d.get("interesting_findings") or []:
                    if isinstance(item, dict) and item.get("to_s"):
                        findings.append(self.finding(
                            target, "WordPress interesting finding", Severity.LOW,
                            description=str(item["to_s"]),
                            evidence=json.dumps(item)[:1000]))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"WordPress version ([\d.]+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"WordPress version {m.group(1)}", Severity.INFO, evidence=s))
                elif s.startswith("[!]") and len(s) > 4:
                    findings.append(self.finding(
                        target, "WPScan vulnerability / warning", Severity.HIGH,
                        description=s.lstrip("[!] ").strip(), evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ArjunAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="arjun", category="web",
        description="Hidden HTTP parameter discovery.",
        kind="external", binary="arjun", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("method", "string", False, "GET", "HTTP method",
                      enum=["GET", "POST", "JSON", "XML"]),
            ParamSpec("threads", "integer", False, 5, "Threads (capped at 10)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        method = _enum((get_str(params, "method", "GET") or "GET").upper(),
                       {"GET", "POST", "JSON", "XML"}, "method")
        return ["-u", target, "-m", method,
                "-t", str(_clamp(get_int(params, "threads", 5), 1, 10))]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                names = []
                m = re.search(r"Parameters found:\s*(.+)$", s, re.I)
                if m:
                    names = re.split(r"[,\s]+", m.group(1).strip(" []"))
                elif s.startswith("{"):
                    try:
                        d = json.loads(s)
                    except (ValueError, TypeError):
                        d = None
                    if isinstance(d, dict):
                        raw = d.get("params") or d.get("parameters") or []
                        if isinstance(raw, list):
                            names = [str(x) for x in raw]
                for name in names:
                    name = name.strip(" '\"")
                    if name and re.fullmatch(r"[A-Za-z0-9_.-]+", name) and name not in seen:
                        seen.add(name)
                        findings.append(self.finding(
                            target, f"Hidden parameter discovered: {name}", Severity.LOW,
                            description="Parameter accepted by the application but not "
                                        "present in the original request.",
                            evidence=s[:1000]))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class KatanaAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="katana", category="web",
        description="Web crawler for endpoint discovery (depth/rate capped, JSONL).",
        kind="external", binary="katana", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("depth", "integer", False, 2, "Crawl depth (capped at 3)"),
            ParamSpec("rate_limit", "integer", False, 50, "Requests/sec (capped at 100)"),
            ParamSpec("js_crawl", "boolean", False, False, "Parse JavaScript files"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        argv = ["-u", target, "-d", str(_clamp(get_int(params, "depth", 2), 1, 3)),
                "-rate-limit", str(_clamp(get_int(params, "rate_limit", 50), 1, 100)),
                "-silent", "-jsonl"]
        if get_bool(params, "js_crawl", False):
            argv.append("-jc")
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                url = ""
                if s.startswith("{"):
                    try:
                        d = json.loads(s)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(d, dict):
                        req = d.get("request") if isinstance(d.get("request"), dict) else {}
                        url = str(req.get("endpoint") or d.get("endpoint") or d.get("url") or "")
                elif re.match(r"^https?://\S+$", s):
                    url = s
                if url and url not in seen:
                    seen.add(url)
                    findings.append(self.finding(
                        target, f"Endpoint discovered: {url}", _path_severity(url),
                        evidence=s[:1000]))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class GauAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="gau", category="web",
        description="Fetch known URLs from web archives (getallurls).",
        kind="external", binary="gau", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Domain"),
            ParamSpec("providers", "string", False, "wayback",
                      "wayback,commoncrawl,otx,urlscan"),
            ParamSpec("threads", "integer", False, 5, "Threads (capped at 10)"),
        ],
    )

    def build_argv(self, params):
        target = _domain(params)
        providers = _csv(get_str(params, "providers"), "wayback", "providers",
                         allowed={"wayback", "commoncrawl", "otx", "urlscan"})
        return [target, "--providers", providers,
                "--threads", str(_clamp(get_int(params, "threads", 5), 1, 10)),
                "--blacklist", "png,jpg,jpeg,gif,css,woff,woff2,svg,ico"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                url = line.strip()
                if re.match(r"^https?://\S+$", url) and url not in seen:
                    seen.add(url)
                    findings.append(self.finding(
                        target, f"Archived URL: {url}", _path_severity(url), evidence=url))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class WaybackurlsAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="waybackurls", category="web",
        description="Fetch URLs known to the Wayback Machine for a domain.",
        kind="external", binary="waybackurls", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Domain"),
            ParamSpec("dates", "boolean", False, False, "Include capture dates"),
        ],
    )

    def build_argv(self, params):
        target = _domain(params)
        argv = []
        if get_bool(params, "dates", False):
            argv.append("-dates")
        argv.append(target)
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"^(?:(\d{14})\s+)?(https?://\S+)$", s)
                if m and m.group(2) not in seen:
                    seen.add(m.group(2))
                    findings.append(self.finding(
                        target, f"Archived URL: {m.group(2)}", _path_severity(m.group(2)),
                        description=f"Captured {m.group(1)}" if m.group(1) else "",
                        evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class Wafw00fAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="wafw00f", category="web",
        description="Detect and fingerprint a web application firewall.",
        kind="external", binary="wafw00f", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Target URL"),
            ParamSpec("find_all", "boolean", False, False, "Test for all WAFs (-a)"),
        ],
    )

    def build_argv(self, params):
        target = _url(params)
        argv = [target]
        if get_bool(params, "find_all", False):
            argv.append("-a")
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"is behind (.+?) WAF", s)
                if m:
                    findings.append(self.finding(
                        target, f"WAF detected: {m.group(1).strip()}", Severity.INFO,
                        description="A web application firewall is in front of the site.",
                        evidence=s))
                elif re.search(r"no waf detected|does not seem to be behind a waf", s, re.I):
                    findings.append(self.finding(
                        target, "No WAF detected", Severity.LOW,
                        description="wafw00f could not identify a WAF.", evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class TestsslAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="testssl", category="web",
        description="TLS/SSL configuration check with testssl.sh.",
        kind="external", binary="testssl.sh", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host, host:port or URL"),
            ParamSpec("severity", "string", False, "LOW", "Minimum severity to report",
                      enum=["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
        ],
    )

    def build_argv(self, params):
        target = _hostport(params)
        severity = _enum((get_str(params, "severity", "LOW") or "LOW").upper(),
                         {"LOW", "MEDIUM", "HIGH", "CRITICAL"}, "severity")
        return ["--color=0", "--quiet", f"--severity={severity}", target]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                low = s.lower()
                m = re.match(r"^(SSLv2|SSLv3|TLS 1(?:\.[0-3])?)\b.*\boffered\b", s)
                if m and m.group(1) in ("SSLv2", "SSLv3", "TLS 1", "TLS 1.0", "TLS 1.1"):
                    findings.append(self.finding(
                        target, f"Deprecated protocol offered: {m.group(1)}",
                        Severity.MEDIUM, evidence=s))
                    continue
                if "vulnerable" in low and "not vulnerable" not in low and \
                        "no vulnerability" not in low:
                    findings.append(self.finding(
                        target, "TLS vulnerability reported by testssl.sh",
                        Severity.HIGH, description=s, evidence=s))
                elif "expired" in low and ("cert" in low or "not after" in low):
                    findings.append(self.finding(
                        target, "TLS certificate expired", Severity.HIGH, evidence=s))
                elif re.search(r"\b(not ok|weak|insecure|missing)\b", low) and \
                        any(k in low for k in ("hsts", "cipher", "key exchange", "ocsp",
                                               "certificate", "forward secrecy", "ticket")):
                    findings.append(self.finding(
                        target, "TLS hardening issue", Severity.LOW,
                        description=s, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class SslyzeAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="sslyze", category="web",
        description="TLS/SSL configuration scan: protocols, ciphers, certificate, known flaws.",
        kind="external", binary="sslyze", network=True, target_param="target",
        params=[ParamSpec("target", "string", True, None, "Host, host:port or URL")],
    )

    def build_argv(self, params):
        return [_hostport(params)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        section = ""
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                m = re.match(r"^\*\s+(.+?):\s*(.*)$", s)
                if m:
                    section = m.group(1)
                    rest = m.group(2)
                    low = (section + " " + rest).lower()
                    if "vulnerable" in low and "not vulnerable" not in low:
                        findings.append(self.finding(
                            target, f"TLS vulnerability: {section}", Severity.HIGH,
                            description=rest, evidence=s))
                    elif "expired" in low:
                        findings.append(self.finding(
                            target, "TLS certificate expired", Severity.HIGH, evidence=s))
                    elif re.search(r"\b(SSL 2\.0|SSL 3\.0|TLS 1\.0|TLS 1\.1)\b", section) \
                            and "rejected all" not in rest.lower() and rest:
                        findings.append(self.finding(
                            target, f"Deprecated protocol accepted: {section}",
                            Severity.MEDIUM, description=rest, evidence=s))
                    continue
                if re.search(r"\b(SSL 2\.0|SSL 3\.0|TLS 1\.0|TLS 1\.1)\b", section) \
                        and "accepted the following" in s.lower():
                    findings.append(self.finding(
                        target, f"Deprecated protocol accepted: {section}",
                        Severity.MEDIUM, description=s, evidence=s))
                    continue
                m = re.match(r"^(TLS_[A-Z0-9_]+|SSL_[A-Z0-9_]+)\b", s)
                if m and re.search(r"(RC4|DES|3DES|EXPORT|NULL|MD5|anon)", m.group(1), re.I):
                    findings.append(self.finding(
                        target, f"Weak cipher suite accepted: {m.group(1)}",
                        Severity.MEDIUM, description=f"Section: {section}", evidence=s))
                elif "certificate" in s.lower() and "expired" in s.lower():
                    findings.append(self.finding(
                        target, "TLS certificate expired", Severity.HIGH, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


WEB_ADAPTER_CLASSES = [
    NucleiAdapter, NiktoAdapter, GobusterAdapter, FfufAdapter, FeroxbusterAdapter,
    DirsearchAdapter, SqlmapAdapter, DalfoxAdapter, WpscanAdapter, ArjunAdapter,
    KatanaAdapter, GauAdapter, WaybackurlsAdapter, Wafw00fAdapter,
    TestsslAdapter, SslyzeAdapter,
]
