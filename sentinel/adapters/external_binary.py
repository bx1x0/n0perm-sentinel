"""External binary / forensics adapters. All local-file tools:
network=False, the file path is a single argv element, leading-dash paths
are rejected. Parsers never raise on malformed output."""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_int, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200


def _safe_path(value, name="file"):
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
    return v


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _capped(params, name, default, lo, hi):
    try:
        v = get_int(params, name, default)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    return max(lo, min(hi, v))


def _file_spec(name, binary, description, extra=()):
    return ToolSpec(name=name, category="binary", kind="external", binary=binary,
                    description=description, network=False, target_param="file",
                    params=[ParamSpec("file", required=True,
                                      description="Local file to analyse")] + list(extra))


def _target(params):
    return get_str(params, "file")


class BinwalkAdapter(ExternalAdapter):
    spec = _file_spec("binwalk", "binwalk",
                      "Identify embedded files and signatures inside a binary/firmware image.")

    def build_argv(self, params):
        return ["binwalk", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in (output or "").splitlines():
                m = re.match(r"\s*(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+)", line)
                if not m:
                    continue
                desc = m.group(3).strip()
                sev = Severity.LOW if re.search(
                    r"encrypt|private key|certificate|filesystem|compressed",
                    desc, re.I) else Severity.INFO
                findings.append(self.finding(
                    target, f"Signature at {m.group(2)}: {desc[:140]}", sev,
                    evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ExiftoolAdapter(ExternalAdapter):
    spec = _file_spec("exiftool", "exiftool",
                      "Read file metadata (EXIF and friends); flags GPS and author data.")

    def build_argv(self, params):
        return ["exiftool", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        text = (output or "").strip()
        meta = {}
        try:
            if text.startswith("[") or text.startswith("{"):
                data = json.loads(text)
                rec = data[0] if isinstance(data, list) and data else data
                if isinstance(rec, dict):
                    meta = {str(k): str(v) for k, v in rec.items()}
            else:
                for line in text.splitlines():
                    if ":" not in line:
                        continue
                    key, _, value = line.partition(":")
                    key, value = key.strip(), value.strip()
                    if key and value and len(key) <= 60:
                        meta[key] = value
        except Exception:
            return findings
        interesting = {
            "gps position": Severity.MEDIUM, "gps latitude": Severity.MEDIUM,
            "gps longitude": Severity.MEDIUM, "author": Severity.LOW,
            "creator": Severity.LOW, "artist": Severity.LOW,
            "software": Severity.INFO, "make": Severity.INFO,
            "camera model name": Severity.INFO, "model": Severity.INFO,
            "create date": Severity.INFO, "modify date": Severity.INFO,
            "file type": Severity.INFO, "mime type": Severity.INFO,
            "producer": Severity.INFO, "title": Severity.INFO,
        }
        for key, value in meta.items():
            sev = interesting.get(key.lower())
            if sev is not None:
                findings.append(self.finding(
                    target, f"Metadata {key}: {value[:120]}", sev,
                    evidence=f"{key}: {value}"[:500]))
        if meta and not findings:
            findings.append(self.finding(
                target, f"Exiftool read {len(meta)} metadata fields",
                Severity.INFO, evidence=", ".join(list(meta)[:12])[:500]))
        return findings[:_MAX_FINDINGS]


class StringsAdapter(ExternalAdapter):
    spec = _file_spec("strings", "strings",
                      "Extract printable strings; surfaces URLs, emails and paths.",
                      [ParamSpec("min_length", type="integer", default=4,
                                 description="Minimum string length (1-100)")])

    def build_argv(self, params):
        n = _capped(params, "min_length", 4, 1, 100)
        return ["strings", "-n", str(n), _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        lines = [ln.strip() for ln in (output or "").splitlines() if ln.strip()]
        try:
            for line in lines:
                if re.search(r"https?://", line):
                    kind = "URL"
                elif re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", line):
                    kind = "email"
                elif re.search(r"(?:/[\w.-]+){2,}|[A-Za-z]:\\", line):
                    kind = "path"
                elif re.search(r"(?i)(password|secret|api[_-]?key|token)\s*[:=]", line):
                    kind = "possible secret"
                else:
                    continue
                findings.append(self.finding(
                    target, f"String ({kind}): {line[:140]}",
                    Severity.MEDIUM if kind == "possible secret" else Severity.INFO,
                    evidence=line[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        if lines:
            findings.append(self.finding(
                target, f"strings extracted {len(lines)} printable strings",
                Severity.INFO, evidence=f"count={len(lines)}"))
        return findings[:_MAX_FINDINGS]


class ChecksecAdapter(ExternalAdapter):
    spec = _file_spec("checksec", "checksec",
                      "Report binary hardening: RELRO, canary, NX, PIE, FORTIFY.")

    def build_argv(self, params):
        return ["checksec", "--format=json",
                "--file=" + _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        text = (output or "").strip()
        props = {}
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                # {"path": {"relro": "full", ...}} or flat {"relro": ...}
                inner = next((v for v in data.values() if isinstance(v, dict)), data)
                props = {str(k).lower(): str(v).lower() for k, v in inner.items()}
        except Exception:
            props = {}
        if props:
            checks = [
                ("relro", lambda v: v in ("no", "none", "partial"),
                 "RELRO not full"),
                ("canary", lambda v: v in ("no", "none", "false"),
                 "Stack canary missing"),
                ("nx", lambda v: v in ("no", "none", "false", "disabled"),
                 "NX disabled (executable stack)"),
                ("pie", lambda v: v in ("no", "none", "false", "disabled"),
                 "PIE disabled (no ASLR for executable)"),
                ("fortify_source", lambda v: v in ("no", "none", "false"),
                 "FORTIFY_SOURCE not enabled"),
                ("fortified", lambda v: v in ("0", "no"),
                 "No fortified functions"),
            ]
            for key, bad, title in checks:
                if key in props and bad(props[key]):
                    findings.append(self.finding(
                        target, title, Severity.MEDIUM,
                        evidence=f"{key}={props[key]}"))
            if props and not findings:
                findings.append(self.finding(
                    target, "Binary hardening properties present", Severity.INFO,
                    evidence=str(props)[:500]))
            return findings[:_MAX_FINDINGS]
        # Text output fallback.
        try:
            low = text.lower()
            for pattern, title in [
                    (r"no relro|partial relro", "RELRO not full"),
                    (r"no canary found", "Stack canary missing"),
                    (r"nx disabled", "NX disabled (executable stack)"),
                    (r"no pie", "PIE disabled (no ASLR for executable)")]:
                if re.search(pattern, low):
                    findings.append(self.finding(target, title, Severity.MEDIUM,
                                                 evidence=text[:500]))
            if not findings and re.search(r"relro|canary|\bnx\b|\bpie\b", low):
                findings.append(self.finding(
                    target, "Checksec report", Severity.INFO,
                    evidence=text[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_R2_COMMANDS = {
    "info": "i", "functions": "afl", "strings": "iz", "imports": "ii",
    "sections": "iS", "all": "aaa;afl;iz;ii",
}


class Radare2Adapter(ExternalAdapter):
    spec = _file_spec("radare2", "r2",
                      "Analyse a binary with radare2 (preset read-only commands).",
                      [ParamSpec("command", default="info",
                                 enum=sorted(_R2_COMMANDS),
                                 description="Preset analysis command")])

    def build_argv(self, params):
        preset = _enum(params, "command", "info", set(_R2_COMMANDS))
        return ["r2", "-q", "-c", _R2_COMMANDS[preset],
                _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        lines = [ln.rstrip() for ln in (output or "").splitlines() if ln.strip()]
        try:
            for line in lines:
                m = re.match(r"\s*(file|format|arch|bits|os|machine|class|"
                             r"lang|canary|nx|pic|relro|stripped)\s+(.+)", line)
                if m:
                    weak = m.group(2).strip().lower() in ("false", "no")
                    findings.append(self.finding(
                        target, f"radare2 {m.group(1)}: {m.group(2).strip()[:100]}",
                        Severity.MEDIUM if weak and m.group(1) in
                        ("canary", "nx", "pic") else Severity.INFO,
                        evidence=line.strip()[:500]))
                elif re.match(r"\s*0x[0-9a-fA-F]+\s+\d+\s+\d+\s+\S+", line):
                    findings.append(self.finding(
                        target, f"Function/string: {line.strip()[:140]}",
                        Severity.INFO, evidence=line.strip()[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        if lines and not findings:
            findings.append(self.finding(
                target, f"radare2 produced {len(lines)} lines of output",
                Severity.INFO, evidence=lines[0][:500]))
        return findings[:_MAX_FINDINGS]


_VOL_PLUGINS = {"windows.pslist", "windows.netscan", "windows.malfind",
                "windows.cmdline", "linux.pslist", "linux.bash",
                "mac.pslist", "banners"}


class Volatility3Adapter(ExternalAdapter):
    spec = _file_spec("volatility3", "vol",
                      "Analyse a memory image with a Volatility 3 plugin.",
                      [ParamSpec("plugin", default="windows.pslist",
                                 enum=sorted(_VOL_PLUGINS),
                                 description="Volatility plugin to run")])

    def build_argv(self, params):
        plugin = _enum(params, "plugin", "windows.pslist", _VOL_PLUGINS)
        return ["vol", "-f", _safe_path(get_str(params, "file")), plugin]

    def parse(self, output, params):
        target, findings = _target(params), []
        plugin = get_str(params, "plugin", "windows.pslist")
        rows = []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                if not s or s.startswith(("Volatility", "Progress", "WARNING")):
                    continue
                if re.match(r"(?i)^(pid|offset|process|imagefilename|proto|"
                            r"localaddr|pid\s)", s) and " " in s:
                    continue  # table header
                if re.match(r"^\d+\s+\S+", s) or re.search(
                        r"\.(exe|dll|sys)\b", s, re.I):
                    rows.append(s)
            for row in rows[:100]:
                findings.append(self.finding(
                    target, f"{plugin}: {row[:140]}",
                    Severity.HIGH if plugin.endswith("malfind") else Severity.INFO,
                    evidence=row[:500]))
            if rows:
                findings.append(self.finding(
                    target, f"Volatility {plugin} returned {len(rows)} rows",
                    Severity.INFO, evidence=f"rows={len(rows)}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ForemostAdapter(ExternalAdapter):
    spec = _file_spec("foremost", "foremost",
                      "Carve embedded files from a disk/binary image by header.",
                      [ParamSpec("output_dir", default="foremost-output",
                                 description="Directory for carved files")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_dir", "foremost-output")
                         or "foremost-output", "output_dir")
        return ["foremost", "-i", _safe_path(get_str(params, "file")),
                "-o", out]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in (output or "").splitlines():
                m = re.match(r"\s*(\d+):\s+(\S+)\s+(\d+(?:\s*[KMG]B)?)\s+(\d+)\s*(.*)", line)
                if m:
                    findings.append(self.finding(
                        target, f"Carved file: {m.group(2)} ({m.group(3)})",
                        Severity.INFO, evidence=line.strip()[:500]))
                    continue
                m = re.search(r"(\d+)\s+files?\s+extracted", line, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Foremost extracted {m.group(1)} files",
                        Severity.INFO, evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SteghideAdapter(ExternalAdapter):
    spec = _file_spec("steghide", "steghide",
                      "Inspect a JPEG/WAV file for steghide-embedded data.",
                      [ParamSpec("passphrase",
                                 description="Passphrase to try (optional)")])

    def build_argv(self, params):
        argv = ["steghide", "info", _safe_path(get_str(params, "file"))]
        passphrase = get_str(params, "passphrase")
        if passphrase:
            if any(ord(c) < 32 for c in passphrase):
                raise ValueError("passphrase contains control characters")
            argv += ["-p", passphrase]
        return argv

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.search(r"embedded file\s+\"?([^\"]+)\"?\s*:", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Embedded file found: {m.group(1).strip()}",
                        Severity.HIGH, evidence=s[:500]))
                elif re.search(r"capacity\s*:", s, re.I):
                    findings.append(self.finding(
                        target, f"Steghide {s[:120]}", Severity.INFO,
                        evidence=s[:500]))
                elif re.search(r"could not extract|no embedded|"
                               r"passphrase.*(wrong|incorrect)", s, re.I):
                    findings.append(self.finding(
                        target, "No steghide data extracted", Severity.INFO,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_DANGEROUS_FUNCS = ("strcpy", "strcat", "sprintf", "vsprintf", "gets",
                    "scanf", "memcpy", "alloca", "system", "popen")


class ObjdumpAdapter(ExternalAdapter):
    spec = _file_spec("objdump", "objdump",
                      "Disassemble / inspect an object file; flags dangerous libc calls.",
                      [ParamSpec("mode", default="disassemble",
                                 enum=["disassemble", "headers", "symbols", "dynamic"],
                                 description="objdump mode")])

    def build_argv(self, params):
        mode = _enum(params, "mode", "disassemble",
                     {"disassemble", "headers", "symbols", "dynamic"})
        flag = {"disassemble": "-d", "headers": "-x",
                "symbols": "-t", "dynamic": "-T"}[mode]
        return ["objdump", flag, _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        text = output or ""
        try:
            seen = set()
            for func in _DANGEROUS_FUNCS:
                if re.search(rf"<{func}(?:@plt)?>|\b{func}@plt\b", text) \
                        and func not in seen:
                    seen.add(func)
                    findings.append(self.finding(
                        target, f"Dangerous function referenced: {func}",
                        Severity.MEDIUM, evidence=f"{func}@plt"))
            sections = re.findall(r"Disassembly of section (\S+):", text)
            for section in dict.fromkeys(sections):
                findings.append(self.finding(
                    target, f"Section: {section}", Severity.INFO,
                    evidence=f"section {section}"))
            m = re.search(r"file format (\S+)", text)
            if m:
                findings.append(self.finding(
                    target, f"File format: {m.group(1)}", Severity.INFO,
                    evidence=m.group(0)))
            if text.strip() and not findings:
                findings.append(self.finding(
                    target, "objdump output", Severity.INFO,
                    evidence=text.strip().splitlines()[0][:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_GDB_COMMANDS = {
    "info-functions": "info functions",
    "disassemble-main": "disas main",
    "info-file": "info file",
}


class GdbAdapter(ExternalAdapter):
    spec = _file_spec("gdb", "gdb",
                      "Inspect a binary in batch mode (preset read-only commands).",
                      [ParamSpec("command", default="info-functions",
                                 enum=sorted(_GDB_COMMANDS),
                                 description="Preset gdb command")])

    def build_argv(self, params):
        preset = _enum(params, "command", "info-functions", set(_GDB_COMMANDS))
        return ["gdb", "-batch", "-ex", _GDB_COMMANDS[preset],
                _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        lines = [ln.strip() for ln in (output or "").splitlines() if ln.strip()]
        try:
            for line in lines:
                m = re.match(r"(0x[0-9a-fA-F]+)\s+(\S+)$", line)
                if m:
                    findings.append(self.finding(
                        target, f"Function {m.group(2)} at {m.group(1)}",
                        Severity.INFO, evidence=line[:500]))
                elif re.search(r"(?i)entry point|file type|architecture", line):
                    findings.append(self.finding(
                        target, line[:160], Severity.INFO, evidence=line[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        if lines and not findings:
            findings.append(self.finding(
                target, f"gdb produced {len(lines)} lines of output",
                Severity.INFO, evidence=lines[0][:500]))
        return findings[:_MAX_FINDINGS]


class YaraAdapter(ExternalAdapter):
    spec = _file_spec("yara", "yara",
                      "Match a local file against a YARA rules file.",
                      [ParamSpec("rules", required=True,
                                 description="Path to YARA rules file")])

    def build_argv(self, params):
        return ["yara", _safe_path(get_str(params, "rules"), "rules"),
                _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in (output or "").splitlines():
                m = re.match(r"\s*([A-Za-z_][\w.]*)\s+(\S.*)$", line)
                if m and not line.strip().lower().startswith(("error", "warning")):
                    findings.append(self.finding(
                        m.group(2).strip(), f"YARA rule matched: {m.group(1)}",
                        Severity.HIGH, evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


BINARY_ADAPTER_CLASSES = [
    BinwalkAdapter, ExiftoolAdapter, StringsAdapter, ChecksecAdapter,
    Radare2Adapter, Volatility3Adapter, ForemostAdapter, SteghideAdapter,
    ObjdumpAdapter, GdbAdapter, YaraAdapter,
]
