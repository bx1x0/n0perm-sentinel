"""External password / auth adapters.

Network credential tools (ncrack, patator, crowbar) are scope-gated via
``target_param="target"`` and concurrency-capped. cupp and mentalist are
local wordlist-generation tools. Every value is a single argv element;
host/user/service values starting with "-" are rejected. Parsers never
raise. Only use against systems you are authorised to test.
"""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200


def _safe_path(value, name):
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
    return v


def _host(params, name="target"):
    v = safe_target(get_str(params, name))
    if "/" in v or "://" in v or ":" in v:
        raise ValueError(f"{name} must be a host or IP: {v!r}")
    return v


def _port(params, default=None):
    raw = params.get("port")
    if raw in (None, "", 0):
        return default
    try:
        v = get_int(params, "port", default or 0)
    except (TypeError, ValueError):
        raise ValueError("port must be an integer")
    if not (1 <= v <= 65535):
        raise ValueError(f"port out of range: {v}")
    return v


def _capped(params, name, default, lo, hi):
    try:
        v = get_int(params, name, default)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    return max(lo, min(hi, v))


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _lines(output):
    return str(output or "").splitlines()


_NCRACK_SERVICES = {"ssh": 22, "ftp": 21, "telnet": 23, "smtp": 25,
                    "pop3": 110, "imap": 143, "rdp": 3389, "mysql": 3306,
                    "vnc": 5900, "http": 80, "https": 443}


class NcrackAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="ncrack", category="password", kind="external", binary="ncrack",
        description="Test credentials against an in-scope network service "
                    "with Ncrack (timing capped).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host in scope"),
            ParamSpec("service", default="ssh", enum=sorted(_NCRACK_SERVICES),
                      description="Service to test"),
            ParamSpec("username", required=True, description="Username to test"),
            ParamSpec("passlist", required=True,
                      description="Path to password wordlist"),
            ParamSpec("port", type="integer", description="Port override (optional)"),
        ])

    def build_argv(self, params):
        service = _enum(params, "service", "ssh", set(_NCRACK_SERVICES))
        port = _port(params, _NCRACK_SERVICES[service])
        return ["ncrack", "-v", "-T", "3",
                "--user", safe_target(get_str(params, "username")),
                "-P", _safe_path(get_str(params, "passlist"), "passlist"),
                f"{service}://{_host(params)}:{port}"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"Discovered credentials on (\S+) (\S+)\s+"
                              r"'([^']*)'\s+'([^']*)'", s)
                if m:
                    findings.append(self.finding(
                        target,
                        f"Valid {m.group(2)} credential: {m.group(3)}",
                        Severity.CRITICAL,
                        description="Ncrack found a working credential.",
                        evidence=s[:500]))
                    continue
                if re.search(r"(?i)0 credentials|no credentials found", s):
                    findings.append(self.finding(
                        target, "No valid credential found", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_PATATOR_MODULES = {"ssh_login": 22, "ftp_login": 21, "smtp_login": 25,
                    "mysql_login": 3306, "pop_login": 110, "imap_login": 143,
                    "telnet_login": 23, "vnc_login": 5900}


class PatatorAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="patator", category="password", kind="external",
        binary="patator",
        description="Test credentials against an in-scope service with "
                    "Patator (fixed login modules, threads capped).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host in scope"),
            ParamSpec("module", default="ssh_login",
                      enum=sorted(_PATATOR_MODULES),
                      description="Patator login module"),
            ParamSpec("username", required=True, description="Username to test"),
            ParamSpec("passlist", required=True,
                      description="Path to password wordlist"),
            ParamSpec("port", type="integer", description="Port override (optional)"),
            ParamSpec("threads", type="integer", default=4,
                      description="Parallel threads (capped at 16)"),
        ])

    def build_argv(self, params):
        module = _enum(params, "module", "ssh_login", set(_PATATOR_MODULES))
        port = _port(params, _PATATOR_MODULES[module])
        username = safe_target(get_str(params, "username"))
        passlist = _safe_path(get_str(params, "passlist"), "passlist")
        if any(c in passlist for c in " \t"):
            raise ValueError("passlist path must not contain whitespace")
        # key=value argv elements; every interpolated value is validated,
        # so no extra patator option can be injected.
        return ["patator", module,
                f"host={_host(params)}", f"port={port}",
                f"user={username}", "password=FILE0", f"0={passlist}",
                "-t", str(_capped(params, "threads", 4, 1, 16)),
                "-x", "ignore:fgrep='Authentication failed'"]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"\b(\S+)\s+\|\s+(\S+)\s+\|\s+.*?"
                              r"password=(\S+)", s)
                if m and re.search(r"(?i)success|valid|welcome", s):
                    findings.append(self.finding(
                        target, "Valid credential found (patator)",
                        Severity.CRITICAL,
                        description="Patator found a working credential.",
                        evidence=s[:500]))
                    continue
                if re.search(r"(?i)hits.*:\s*[1-9]|success.*password", s):
                    findings.append(self.finding(
                        target, f"Patator hit: {s[:160]}", Severity.CRITICAL,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_CROWBAR_SERVICES = {"rdp": 3389, "vnc": 5900, "openvpn": 1194}


class CrowbarAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="crowbar", category="password", kind="external",
        binary="crowbar",
        description="Test credentials against an in-scope RDP/VNC/OpenVPN "
                    "service with Crowbar (threads capped).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host in scope"),
            ParamSpec("service", default="rdp", enum=sorted(_CROWBAR_SERVICES),
                      description="Service to test"),
            ParamSpec("username", required=True, description="Username to test"),
            ParamSpec("passlist", required=True,
                      description="Path to password wordlist"),
            ParamSpec("port", type="integer", description="Port override (optional)"),
            ParamSpec("threads", type="integer", default=4,
                      description="Parallel threads (capped at 16)"),
        ])

    def build_argv(self, params):
        service = _enum(params, "service", "rdp", set(_CROWBAR_SERVICES))
        argv = ["crowbar", "-b", service, "-s", _host(params),
                "-u", safe_target(get_str(params, "username")),
                "-C", _safe_path(get_str(params, "passlist"), "passlist"),
                "-n", str(_capped(params, "threads", 4, 1, 16))]
        port = _port(params)
        if port:
            argv += ["-p", str(port)]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if re.search(r"(?i)\bSUCCESS\b", s):
                    findings.append(self.finding(
                        target, "Valid credential found (crowbar)",
                        Severity.CRITICAL,
                        description="Crowbar found a working credential.",
                        evidence=s[:500]))
                    continue
                if re.search(r"(?i)login successful|valid password", s):
                    findings.append(self.finding(
                        target, f"Crowbar hit: {s[:160]}", Severity.CRITICAL,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class CuppAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="cupp", category="password", kind="external", binary="cupp",
        description="Improve a local wordlist with CUPP (leet/number "
                    "mutations); writes <wordlist>.cupp.txt locally.",
        network=False, target_param="wordlist",
        params=[ParamSpec("wordlist", required=True,
                          description="Wordlist file to improve")])

    def build_argv(self, params):
        return ["cupp", "-w", _safe_path(get_str(params, "wordlist"),
                                         "wordlist")]

    def parse(self, output, params):
        target = get_str(params, "wordlist")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"(?i)(\d+)\s+(words|passwords|lines).*"
                              r"(generated|saved|written|created)", s)
                if m:
                    findings.append(self.finding(
                        target, f"CUPP generated {m.group(1)} {m.group(2)}",
                        Severity.INFO, evidence=s[:400]))
                    continue
                if re.search(r"(?i)saving|saved to|output.*\.txt", s) and len(s) > 8:
                    findings.append(self.finding(
                        target, f"CUPP: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class MentalistAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="mentalist", category="password", kind="external",
        binary="mentalist",
        description="Open a saved Mentalist wordlist-generation config "
                    "(GUI tool; headless runs may exit immediately after "
                    "loading the config).",
        network=False, target_param="config",
        params=[ParamSpec("config", required=True,
                          description="Mentalist .mentalist config file")])

    def build_argv(self, params):
        config = _safe_path(get_str(params, "config"), "config")
        if not config.lower().endswith((".mentalist", ".json")):
            raise ValueError(f"config must be a .mentalist/.json file: {config!r}")
        return ["mentalist", config]

    def parse(self, output, params):
        target = get_str(params, "config")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if re.search(r"(?i)error|traceback|failed", s):
                    findings.append(self.finding(
                        target, f"Mentalist error: {s[:160]}", Severity.LOW,
                        evidence=s[:400]))
                elif re.search(r"(?i)loaded|generated|words|wordlist", s) \
                        and len(s) > 8:
                    findings.append(self.finding(
                        target, f"Mentalist: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


PASSWORD_AUTH_ADAPTER_CLASSES = [
    NcrackAdapter, PatatorAdapter, CrowbarAdapter, CuppAdapter,
    MentalistAdapter,
]
