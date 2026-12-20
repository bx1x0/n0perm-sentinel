"""External mobile (Android) adapters.

APK-file tools take a validated local path; device tools (frida,
objection, adb) talk to a locally attached device/emulator only, so
network=False and no scope target. Package names are strictly
validated, preset commands only (no arbitrary shell / hooking code),
parsers never raise and redact secret-looking values.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_PATH_BAD = set(" \t\n\r;|&$`\\\"'<>*?~#(){}[]!\\")
_PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*"
                         r"(?:\.[A-Za-z][A-Za-z0-9_]*)+")

_DANGEROUS_PERMISSIONS = {
    "READ_SMS": Severity.HIGH, "SEND_SMS": Severity.HIGH,
    "RECEIVE_SMS": Severity.HIGH, "READ_CALL_LOG": Severity.HIGH,
    "RECORD_AUDIO": Severity.MEDIUM, "CAMERA": Severity.MEDIUM,
    "ACCESS_FINE_LOCATION": Severity.MEDIUM,
    "ACCESS_BACKGROUND_LOCATION": Severity.HIGH,
    "READ_CONTACTS": Severity.MEDIUM, "WRITE_CONTACTS": Severity.MEDIUM,
    "READ_EXTERNAL_STORAGE": Severity.LOW,
    "WRITE_EXTERNAL_STORAGE": Severity.LOW,
    "READ_PHONE_STATE": Severity.MEDIUM,
    "SYSTEM_ALERT_WINDOW": Severity.HIGH,
    "REQUEST_INSTALL_PACKAGES": Severity.HIGH,
    "BIND_ACCESSIBILITY_SERVICE": Severity.HIGH,
    "QUERY_ALL_PACKAGES": Severity.LOW,
}


def _safe_path(value, name="file"):
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(c in _PATH_BAD or ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


def _safe_package(value, name="package"):
    v = str(value).strip()
    if not _PACKAGE_RE.fullmatch(v):
        raise ValueError(f"{name} is not a valid Android package name: {v!r}")
    return v


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
    r"auth[_-]?token|token|private[_-]?key)\b(\s*[:=]\s*)\S+")


def _redact(text):
    s = _SECRET_RE.sub(r"\1\2***", str(text))
    s = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "AKIA***", s)
    s = re.sub(r"(?i)\bbearer\s+\S+", "Bearer ***", s)
    # Long opaque blobs after a label are usually keys; keep a prefix only.
    s = re.sub(r"([:=]\s*)([A-Za-z0-9+/=_-]{24,})",
               lambda m: m.group(1) + m.group(2)[:6] + "***", s)
    return s


def _text(output):
    return output if isinstance(output, str) else ""


def _spec(name, binary, description, extra=(), target_param="file"):
    params = []
    if target_param == "file":
        params.append(ParamSpec("file", required=True,
                                description="Local APK/source path to analyse"))
    params += list(extra)
    return ToolSpec(name=name, category="mobile", kind="external",
                    binary=binary, description=description, network=False,
                    target_param=target_param, params=params)


def _target(params):
    return get_str(params, "file") or get_str(params, "package") or "device"


def _permission_findings(adapter, target, text):
    findings, seen = [], set()
    for perm, sev in _DANGEROUS_PERMISSIONS.items():
        if perm in text and perm not in seen:
            seen.add(perm)
            findings.append(adapter.finding(
                target, f"Dangerous permission: android.permission.{perm}",
                sev, evidence=f"android.permission.{perm}"))
    return findings


class ApktoolAdapter(ExternalAdapter):
    spec = _spec("apktool", "apktool",
                 "Decode an APK's resources and smali with apktool.",
                 [ParamSpec("output_dir", default="apktool-output",
                            description="Directory for decoded output")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_dir", "apktool-output")
                         or "apktool-output", "output_dir")
        return ["apktool", "d", "-f", "-o", out,
                _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                m = re.match(r"I:\s+(.+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"apktool: {m.group(1)[:140]}",
                        Severity.INFO, evidence=s[:500]))
                elif re.search(r"(?i)^(W|E|Exception|error)[:\s]", s):
                    findings.append(self.finding(
                        target, f"apktool warning/error: {s[:140]}",
                        Severity.LOW, evidence=s[:500]))
                findings += _permission_findings(self, target, s)
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class JadxAdapter(ExternalAdapter):
    spec = _spec("jadx", "jadx",
                 "Decompile an APK/DEX to Java sources with jadx.",
                 [ParamSpec("output_dir", default="jadx-output",
                            description="Directory for decompiled sources")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_dir", "jadx-output")
                         or "jadx-output", "output_dir")
        return ["jadx", "-d", out, _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            text = _text(output)
            m = re.search(r"(?i)done(?:,| with)?\s*(?:(\d+)\s+errors?)?", text)
            if m:
                errors = int(m.group(1) or 0)
                findings.append(self.finding(
                    target, f"jadx finished with {errors} decompilation "
                            f"errors",
                    Severity.LOW if errors else Severity.INFO,
                    evidence=m.group(0)[:500]))
            for line in text.splitlines():
                s = line.strip()
                if re.search(r"(?i)\bERROR\b|decompilation failed", s) \
                        and len(findings) < 50:
                    findings.append(self.finding(
                        target, f"jadx error: {s[:140]}", Severity.LOW,
                        evidence=s[:500]))
                elif re.search(r"(?i)loading|processing class|"
                               r"generating output", s) and len(findings) < 50:
                    findings.append(self.finding(
                        target, f"jadx: {s[:140]}", Severity.INFO,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ApkleaksAdapter(ExternalAdapter):
    spec = _spec("apkleaks", "apkleaks",
                 "Scan an APK for leaked URIs, endpoints and secrets "
                 "(values redacted).")

    def build_argv(self, params):
        return ["apkleaks", "-f", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        section = None
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                m = re.match(r"\[([^\]]+)\]", s)
                if m:
                    section = m.group(1).strip()
                    continue
                if section:
                    secretish = re.search(
                        r"(?i)key|secret|token|password|credential|aws|"
                        r"google|firebase|private", section)
                    findings.append(self.finding(
                        target,
                        f"APKLeaks [{section}]: "
                        f"{'(redacted)' if secretish else _redact(s)[:140]}",
                        Severity.HIGH if secretish else Severity.LOW,
                        evidence=("(redacted)" if secretish
                                  else _redact(s)[:500])))
                elif re.search(r"https?://", s):
                    findings.append(self.finding(
                        target, f"Endpoint in APK: {_redact(s)[:140]}",
                        Severity.LOW, evidence=_redact(s)[:500]))
                if len(findings) >= 150:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


def _mobsf_severity(value):
    return {"high": Severity.HIGH, "warning": Severity.MEDIUM,
            "medium": Severity.MEDIUM, "info": Severity.INFO,
            "good": Severity.INFO, "secure": Severity.INFO}.get(
                str(value).strip().lower(), Severity.MEDIUM)


class MobsfscanAdapter(ExternalAdapter):
    spec = _spec("mobsfscan", "mobsfscan",
                 "Static security scan of mobile source/APK with mobsfscan.")

    def build_argv(self, params):
        return ["mobsfscan", "--json", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        text = _text(output).strip()
        try:
            data = json.loads(text) if text[:1] in "[{" else None
        except Exception:
            data = None
        try:
            if isinstance(data, dict):
                results = data.get("results") or {}
                if isinstance(results, dict):
                    for rule, detail in list(results.items())[:100]:
                        if not isinstance(detail, dict):
                            continue
                        meta = detail.get("metadata") or {}
                        sev = _mobsf_severity(meta.get("severity", "warning"))
                        desc = meta.get("description") or rule
                        files = detail.get("files") or []
                        findings.append(self.finding(
                            target, f"mobsfscan {rule}: {str(desc)[:140]}",
                            sev,
                            evidence=_redact(
                                f"rule={rule} files={len(files)}")[:500]))
                errors = data.get("errors") or []
                if errors:
                    findings.append(self.finding(
                        target, f"mobsfscan reported {len(errors)} errors",
                        Severity.LOW, evidence=f"errors={len(errors)}"))
                if findings:
                    return findings[:_MAX_FINDINGS]
            for line in text.splitlines():
                s = line.strip()
                if re.search(r"(?i)\b(high|warning|insecure|hardcoded|"
                             r"weak|crypto|ssl|tls)\b", s) and len(s) > 8:
                    findings.append(self.finding(
                        target, f"mobsfscan: {_redact(s)[:140]}",
                        Severity.MEDIUM, evidence=_redact(s)[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class FridaAdapter(ExternalAdapter):
    spec = _spec("frida", "frida-ps",
                 "List processes/applications on a local or USB device "
                 "with frida-ps.",
                 [ParamSpec("device", default="local",
                            enum=["local", "usb"],
                            description="local host or USB device"),
                  ParamSpec("applications", type="boolean", default=False,
                             description="List applications (-a) instead of "
                                         "processes")],
                 target_param=None)

    def build_argv(self, params):
        device = _enum(params, "device", "local", {"local", "usb"})
        argv = ["frida-ps"]
        if device == "usb":
            argv.append("-U")
        if get_bool(params, "applications", False):
            argv.append("-a")
        return argv

    def parse(self, output, params):
        findings = []
        try:
            for line in _text(output).splitlines():
                m = re.match(r"\s*(\d+)\s+(\S.*?)\s*$", line)
                if not m or m.group(2).lower() in ("name", "identifier"):
                    continue
                findings.append(self.finding(
                    "device", f"Process/app {m.group(1)}: "
                              f"{m.group(2)[:140]}",
                    Severity.INFO, evidence=line.strip()[:500]))
                if len(findings) >= 150:
                    break
            if findings:
                findings.append(self.finding(
                    "device", f"frida-ps listed {len(findings)} entries",
                    Severity.INFO, evidence=f"entries={len(findings)}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_OBJECTION_COMMANDS = {
    "env": "env",
    "hooking-list-classes": "android hooking list classes",
    "keystore-list": "android keystore list",
    "ssl-pinning-disable": "android sslpinning disable",
}


class ObjectionAdapter(ExternalAdapter):
    spec = _spec("objection", "objection",
                 "Run a preset objection command against an app on a "
                 "locally attached device (no arbitrary commands).",
                 [ParamSpec("package", required=True,
                            description="Android package name, e.g. "
                                        "com.example.app"),
                  ParamSpec("command", default="env",
                            enum=sorted(_OBJECTION_COMMANDS),
                            description="Preset objection command")],
                 target_param=None)

    def build_argv(self, params):
        package = _safe_package(get_str(params, "package"))
        command = _enum(params, "command", "env", set(_OBJECTION_COMMANDS))
        return ["objection", "-g", package, "explore",
                "--startup-command", _OBJECTION_COMMANDS[command]]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                if re.search(r"(?i)ssl pinning|certificate pinning", s):
                    findings.append(self.finding(
                        target, f"objection: {_redact(s)[:140]}",
                        Severity.MEDIUM, evidence=_redact(s)[:500]))
                elif re.search(r"(?i)keystore|alias", s):
                    findings.append(self.finding(
                        target, f"Keystore: {_redact(s)[:140]}",
                        Severity.LOW, evidence=_redact(s)[:500]))
                elif re.match(r"(?i)(name|package|version|data directory|"
                              r"files directory|cache directory)\b.*[:=]", s) \
                        or re.fullmatch(r"[A-Za-z][\w]*(?:\.[\w$]+)+", s):
                    findings.append(self.finding(
                        target, f"objection: {_redact(s)[:140]}",
                        Severity.INFO, evidence=_redact(s)[:500]))
                if len(findings) >= 100:
                    break
            if _text(output).strip() and not findings:
                findings.append(self.finding(
                    target, "objection produced output", Severity.INFO,
                    evidence=_redact(_text(output).strip()
                                     .splitlines()[0])[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class AdbAdapter(ExternalAdapter):
    spec = _spec("adb", "adb",
                 "Inspect a locally attached Android device/emulator "
                 "with adb (preset read-only modes).",
                 [ParamSpec("mode", default="devices",
                            enum=["devices", "packages", "getprop",
                                  "permissions"],
                            description="Preset adb mode"),
                  ParamSpec("package",
                            description="Package name (required for "
                                        "permissions, filter for packages)")],
                 target_param=None)

    def build_argv(self, params):
        mode = _enum(params, "mode", "devices",
                     {"devices", "packages", "getprop", "permissions"})
        package = get_str(params, "package").strip()
        if mode == "permissions":
            return ["adb", "shell", "dumpsys", "package",
                    _safe_package(package)]
        if package:
            package = _safe_package(package)
        if mode == "devices":
            return ["adb", "devices", "-l"]
        if mode == "getprop":
            return ["adb", "shell", "getprop"]
        argv = ["adb", "shell", "pm", "list", "packages"]
        return argv + ([package] if package else [])

    def parse(self, output, params):
        mode = get_str(params, "mode", "devices")
        target = _target(params)
        findings = []
        try:
            text = _text(output)
            if mode == "permissions":
                findings += _permission_findings(self, target, text)
                for line in text.splitlines():
                    s = line.strip()
                    m = re.search(r"versionName=(\S+)", s)
                    if m:
                        findings.append(self.finding(
                            target, f"Package version: {m.group(1)}",
                            Severity.INFO, evidence=s[:500]))
                    elif re.search(r"(?i)debuggable=true|"
                                   r"allowBackup=true", s):
                        findings.append(self.finding(
                            target, f"Insecure package flag: {s[:140]}",
                            Severity.MEDIUM, evidence=s[:500]))
                return findings[:_MAX_FINDINGS]
            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith("List of devices"):
                    continue
                m = re.match(r"package:(\S+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Installed package: {m.group(1)}",
                        Severity.INFO, evidence=s[:500]))
                    continue
                m = re.match(r"\[([^\]]+)\]:\s*\[(.*)\]", s)
                if m:
                    interesting = re.search(
                        r"(?i)ro\.build\.(version|fingerprint|tags)|"
                        r"ro\.product\.(model|brand)|ro\.debuggable|"
                        r"ro\.secure", m.group(1))
                    if interesting:
                        weak = (m.group(1) == "ro.debuggable"
                                and m.group(2) == "1") or \
                               (m.group(1) == "ro.secure"
                                and m.group(2) == "0") or \
                               "test-keys" in m.group(2)
                        findings.append(self.finding(
                            target, f"{m.group(1)}={m.group(2)[:100]}",
                            Severity.MEDIUM if weak else Severity.INFO,
                            evidence=s[:500]))
                    continue
                m = re.match(r"(\S+)\s+(device|offline|unauthorized|"
                             r"recovery|sideload)\b(.*)", s)
                if m:
                    findings.append(self.finding(
                        target, f"adb device {m.group(1)}: {m.group(2)}",
                        Severity.LOW if m.group(2) == "unauthorized"
                        else Severity.INFO, evidence=s[:500]))
                if len(findings) >= 150:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


MOBILE_ADAPTER_CLASSES = [
    ApktoolAdapter, JadxAdapter, ApkleaksAdapter, MobsfscanAdapter,
    FridaAdapter, ObjectionAdapter, AdbAdapter,
]
