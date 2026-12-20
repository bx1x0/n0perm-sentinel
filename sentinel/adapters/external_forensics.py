"""External forensics adapters.

All local-file / local-host tools: network=False, user values are single
argv elements, leading-dash values and shell metacharacters in paths are
rejected, offsets/inodes must be non-negative integers. Parsers never
raise on malformed output and redact secret-looking values.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
# Shell metacharacters / glob / quoting chars have no place in a path we
# hand to a forensic tool; argv-only execution already prevents a shell
# from seeing them, rejecting them also stops tool-level reinterpretation
# (e.g. testdisk's comma-separated command list, handled separately).
_PATH_BAD = set(" \t\n\r;|&$`\\\"'<>*?~#(){}[]!\\")


def _safe_path(value, name="file"):
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(c in _PATH_BAD or ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _nonneg_int(params, name, default=0, hi=2 ** 63 - 1):
    raw = params.get(name, default)
    if isinstance(raw, bool) or (isinstance(raw, float)
                                  and not raw.is_integer()):
        raise ValueError(f"{name} must be an integer")
    if isinstance(raw, str) and not re.fullmatch(r"-?\d+", raw.strip()):
        raise ValueError(f"{name} must be an integer: {raw!r}")
    try:
        v = get_int(params, name, default)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    if v < 0 or v > hi:
        raise ValueError(f"{name} out of range 0..{hi}: {v}")
    return v


_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
    r"auth[_-]?token|token|private[_-]?key)\b(\s*[:=]\s*)\S+")


def _redact(text):
    s = _SECRET_RE.sub(r"\1\2***", str(text))
    s = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "AKIA***", s)
    s = re.sub(r"(?i)\bbearer\s+\S+", "Bearer ***", s)
    return s


def _text(output):
    return output if isinstance(output, str) else ""


def _spec(name, binary, description, extra=(), target_param="file"):
    params = []
    if target_param == "file":
        params.append(ParamSpec("file", required=True,
                                description="Local image/file to analyse"))
    params += list(extra)
    return ToolSpec(name=name, category="forensics", kind="external",
                    binary=binary, description=description, network=False,
                    target_param=target_param, params=params)


def _target(params):
    return get_str(params, "file")


def _offset_argv(params):
    offset = _nonneg_int(params, "offset", 0)
    return ["-o", str(offset)] if offset else []


_OFFSET = ParamSpec("offset", type="integer", default=0,
                    description="Sector offset into the image (>= 0)")


class FlsAdapter(ExternalAdapter):
    spec = _spec("fls", "fls",
                 "List file and directory names in a disk image (Sleuth Kit).",
                 [_OFFSET,
                  ParamSpec("recursive", type="boolean", default=False,
                             description="Recurse into directories")])

    def build_argv(self, params):
        argv = ["fls"] + _offset_argv(params)
        if get_bool(params, "recursive", False):
            argv.append("-r")
        return argv + [_safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings, deleted = _target(params), [], 0
        try:
            for line in _text(output).splitlines():
                m = re.match(r"\s*([a-z?])/([a-z?])\s+(\*?)\s*(\d+)"
                             r"(?:-\d+)?:\s+(.+)", line)
                if not m:
                    continue
                kind = {"d": "Directory", "r": "File"}.get(m.group(2), "Entry")
                is_deleted = m.group(3) == "*"
                deleted += is_deleted
                findings.append(self.finding(
                    target,
                    f"{'Deleted ' if is_deleted else ''}{kind} "
                    f"(inode {m.group(4)}): {m.group(5).strip()[:140]}",
                    Severity.LOW if is_deleted else Severity.INFO,
                    evidence=line.strip()[:500]))
                if len(findings) >= 150:
                    break
            if findings:
                findings.append(self.finding(
                    target, f"fls listed entries ({deleted} deleted)",
                    Severity.INFO, evidence=f"deleted={deleted}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class IcatAdapter(ExternalAdapter):
    spec = _spec("icat", "icat",
                 "Extract one file by inode from a disk image (Sleuth Kit); "
                 "output is summarised, not dumped.",
                 [ParamSpec("inode", type="integer", required=True,
                            description="Inode number to extract (>= 0)"),
                  _OFFSET])

    def build_argv(self, params):
        inode = _nonneg_int(params, "inode", 0)
        return (["icat"] + _offset_argv(params)
                + [_safe_path(get_str(params, "file")), str(inode)])

    def parse(self, output, params):
        target, findings = _target(params), []
        text = _text(output)
        try:
            lines = [ln for ln in text.splitlines() if ln.strip()]
            if not lines:
                return findings
            indicators = 0
            for line in lines:
                if _SECRET_RE.search(line) or re.search(
                        r"\bAKIA[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY",
                        line):
                    indicators += 1
                    if indicators <= 20:
                        findings.append(self.finding(
                            target, "Secret indicator in extracted file "
                                    "(redacted)", Severity.HIGH,
                            evidence=_redact(line.strip())[:500]))
                elif re.search(r"https?://|[\w.+-]+@[\w-]+\.[\w.]+", line):
                    if len(findings) < 50:
                        findings.append(self.finding(
                            target, f"Indicator in extracted file: "
                                    f"{_redact(line.strip())[:140]}",
                            Severity.INFO,
                            evidence=_redact(line.strip())[:500]))
            findings.append(self.finding(
                target, f"icat extracted {len(text)} chars / "
                        f"{len(lines)} non-empty lines",
                Severity.INFO, evidence=f"chars={len(text)}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class MmlsAdapter(ExternalAdapter):
    spec = _spec("mmls", "mmls",
                 "Display the partition table of a disk image (Sleuth Kit).")

    def build_argv(self, params):
        return ["mmls", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                m = re.match(r"\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)",
                             line)
                if not m:
                    continue
                desc = m.group(6).strip()
                findings.append(self.finding(
                    target,
                    f"Partition {m.group(1)} ({m.group(2)}): {desc[:120]} "
                    f"start={m.group(3)} length={m.group(5)}",
                    Severity.INFO, evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class BulkExtractorAdapter(ExternalAdapter):
    spec = _spec("bulk-extractor", "bulk_extractor",
                 "Scan a disk image for emails, URLs, card numbers and "
                 "other features (values redacted where sensitive).",
                 [ParamSpec("output_dir", default="bulk-extractor-output",
                            description="Directory for feature files")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_dir",
                                 "bulk-extractor-output")
                         or "bulk-extractor-output", "output_dir")
        return ["bulk_extractor", "-o", out,
                _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        counts = {}
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                if re.search(r"(?i)\b(ccn|credit card|ssn|social security)\b",
                             s) or re.search(r"\b(?:\d[ -]?){13,16}\b", s) \
                        and "card" in s.lower():
                    kind, sev = "possible card/SSN feature", Severity.HIGH
                elif re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", s):
                    kind, sev = "email feature", Severity.LOW
                elif re.search(r"https?://", s):
                    kind, sev = "URL feature", Severity.INFO
                elif _SECRET_RE.search(s):
                    kind, sev = "secret indicator", Severity.HIGH
                else:
                    m = re.search(r"(?i)(\d+)\s+features?\b|features?\s*[:=]\s*(\d+)",
                                  s)
                    if m:
                        findings.append(self.finding(
                            target, f"bulk_extractor: {s[:140]}",
                            Severity.INFO, evidence=_redact(s)[:500]))
                    continue
                counts[kind] = counts.get(kind, 0) + 1
                if counts[kind] <= 25:
                    # Never echo a possible card number back.
                    evidence = ("(redacted)" if "card" in kind
                                else _redact(s)[:500])
                    findings.append(self.finding(
                        target, f"{kind}: "
                                f"{'(redacted)' if 'card' in kind else _redact(s)[:140]}",
                        sev, evidence=evidence))
            for kind, n in sorted(counts.items()):
                findings.append(self.finding(
                    target, f"bulk_extractor found {n} x {kind}",
                    Severity.INFO, evidence=f"{kind}={n}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class PhotorecAdapter(ExternalAdapter):
    spec = _spec("photorec", "photorec",
                 "Carve deleted files from a disk image by signature "
                 "(batch mode).",
                 [ParamSpec("output_dir", default="photorec-output",
                            description="Directory for recovered files")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_dir", "photorec-output")
                         or "photorec-output", "output_dir")
        return ["photorec", "/log", "/d", out, "/cmd",
                _safe_path(get_str(params, "file")), "partition_none,search"]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                m = re.search(r"(\d+)\s+files?\s+(?:saved|recovered)", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"PhotoRec recovered {m.group(1)} files",
                        Severity.INFO, evidence=s[:500]))
                    continue
                m = re.match(r"(?i)(?:recovering|recovered|saved)\b.*?"
                             r"([\w./-]+\.[A-Za-z0-9]{2,5})\b", s)
                if m and len(findings) < 100:
                    findings.append(self.finding(
                        target, f"Recovered file: {m.group(1)}",
                        Severity.INFO, evidence=s[:500]))
                    continue
                m = re.match(r"\s*([a-z0-9]{2,5}):\s*(\d+)\s+files?\b", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Recovered {m.group(2)} .{m.group(1).lower()} "
                                f"files", Severity.INFO, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TestdiskAdapter(ExternalAdapter):
    spec = _spec("testdisk", "testdisk",
                 "Analyse a disk image partition table (batch analyse, "
                 "no writes).")

    def build_argv(self, params):
        path = _safe_path(get_str(params, "file"))
        if "," in path:
            # testdisk takes "device,command,..." as one argument; a comma
            # in the path would smuggle extra commands.
            raise ValueError("file must not contain ',': " + repr(path))
        return ["testdisk", "/log", "/cmd", f"{path},analyse"]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if re.search(r"(?i)\b(NTFS|FAT32|FAT16|ext[234]|exFAT|HFS\+?|"
                             r"Linux swap|EFI System)\b", s) and re.search(
                        r"\d", s):
                    findings.append(self.finding(
                        target, f"Partition/filesystem: {s[:140]}",
                        Severity.INFO, evidence=s[:500]))
                elif re.search(r"(?i)partition.*(found|recovered)|"
                               r"structure:\s*ok|no partition found", s):
                    findings.append(self.finding(
                        target, s[:160],
                        Severity.LOW if "no partition" in s.lower()
                        else Severity.INFO, evidence=s[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class DdrescueAdapter(ExternalAdapter):
    spec = _spec("ddrescue", "ddrescue",
                 "Copy data from a damaged image/device with a mapfile.",
                 [ParamSpec("output_file", required=True,
                            description="Destination image path"),
                  ParamSpec("logfile", default="ddrescue.log",
                             description="Mapfile/logfile path")])

    def build_argv(self, params):
        log = _safe_path(get_str(params, "logfile", "ddrescue.log")
                         or "ddrescue.log", "logfile")
        return ["ddrescue", _safe_path(get_str(params, "file")),
                _safe_path(get_str(params, "output_file"), "output_file"),
                log]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            text = _text(output)
            m = re.search(r"pct rescued:\s*([\d.]+)%", text, re.I)
            if m:
                pct = float(m.group(1))
                findings.append(self.finding(
                    target, f"ddrescue rescued {pct}% of input",
                    Severity.MEDIUM if pct < 100 else Severity.INFO,
                    evidence=m.group(0)))
            for label, pattern in (
                    ("read errors", r"read errors:\s*(\d+)"),
                    ("rescued", r"rescued:\s*([\d.]+\s*\w+)"),
                    ("remaining time", r"remaining time:\s*(\S+(?:\s+\S+)?)")):
                m = re.search(pattern, text, re.I)
                if m:
                    sev = (Severity.MEDIUM if label == "read errors"
                           and m.group(1) != "0" else Severity.INFO)
                    findings.append(self.finding(
                        target, f"ddrescue {label}: {m.group(1)}", sev,
                        evidence=m.group(0)[:500]))
            if re.search(r"(?i)finished|copying non-tried blocks.*done", text) \
                    and not findings:
                findings.append(self.finding(
                    target, "ddrescue finished", Severity.INFO,
                    evidence=text.strip().splitlines()[-1][:500]
                    if text.strip() else ""))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ScalpelAdapter(ExternalAdapter):
    spec = _spec("scalpel", "scalpel",
                 "Carve files from a disk image using header/footer rules.",
                 [ParamSpec("output_dir", default="scalpel-output",
                            description="Directory for carved files"),
                  ParamSpec("config",
                            description="Optional scalpel.conf path")])

    def build_argv(self, params):
        argv = ["scalpel"]
        config = get_str(params, "config")
        if config:
            argv += ["-c", _safe_path(config, "config")]
        out = _safe_path(get_str(params, "output_dir", "scalpel-output")
                         or "scalpel-output", "output_dir")
        return argv + ["-o", out, _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                m = re.search(r"(\d+)\s+files?\s+(?:were\s+)?carved", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Scalpel carved {m.group(1)} files",
                        Severity.INFO, evidence=s[:500]))
                    continue
                m = re.match(r"(?i)(?:carving|carved|extracted)\b.*?"
                             r"([\w./-]+\.[A-Za-z0-9]{2,5})\b", s)
                if m and len(findings) < 100:
                    findings.append(self.finding(
                        target, f"Carved file: {m.group(1)}",
                        Severity.INFO, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class RegripperAdapter(ExternalAdapter):
    spec = _spec("regripper", "rip.pl",
                 "Parse a Windows registry hive with RegRipper plugins.",
                 [ParamSpec("plugin",
                            description="Single plugin name (default: all)")])

    def build_argv(self, params):
        argv = ["rip.pl", "-r", _safe_path(get_str(params, "file"))]
        plugin = get_str(params, "plugin").strip()
        if plugin:
            if not re.fullmatch(r"[A-Za-z0-9_]+", plugin):
                raise ValueError(f"plugin is not a valid name: {plugin!r}")
            return argv + ["-p", plugin]
        return argv + ["-a"]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                if _SECRET_RE.search(s):
                    findings.append(self.finding(
                        target, "Secret indicator in registry hive (redacted)",
                        Severity.HIGH, evidence=_redact(s)[:500]))
                elif re.search(r"(?i)\\run(once)?\b|userassist|"
                               r"\\services\\|imagepath\s*[:=]", s):
                    findings.append(self.finding(
                        target, f"Persistence-relevant registry entry: "
                                f"{_redact(s)[:140]}", Severity.MEDIUM,
                        evidence=_redact(s)[:500]))
                elif re.match(r"(?i)(computername|username|lastwrite|"
                              r"controlset|timezone)\b.*[:=]", s):
                    findings.append(self.finding(
                        target, f"Registry {s[:140]}", Severity.INFO,
                        evidence=_redact(s)[:500]))
                if len(findings) >= 100:
                    break
            if _text(output).strip() and not findings:
                findings.append(self.finding(
                    target, "RegRipper produced output", Severity.INFO,
                    evidence=_redact(_text(output).strip()
                                     .splitlines()[0])[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class Log2timelineAdapter(ExternalAdapter):
    spec = _spec("log2timeline", "log2timeline",
                 "Build a Plaso supertimeline from a disk image/file.",
                 [ParamSpec("storage_file", default="timeline.plaso",
                            description="Plaso storage file to write")])

    def build_argv(self, params):
        storage = _safe_path(get_str(params, "storage_file", "timeline.plaso")
                             or "timeline.plaso", "storage_file")
        return ["log2timeline", "--storage-file", storage,
                _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            text = _text(output)
            for pattern, title in (
                    (r"(?i)processing completed", "Plaso processing completed"),
                    (r"(?i)no events (?:were )?found|0 events",
                     "Plaso found no events")):
                m = re.search(pattern, text)
                if m:
                    findings.append(self.finding(
                        target, title,
                        Severity.LOW if "no events" in title.lower()
                        else Severity.INFO, evidence=m.group(0)[:500]))
            m = re.search(r"(?i)([\d,]+)\s+events?\s+(?:extracted|processed|"
                          r"in total)", text)
            if m:
                findings.append(self.finding(
                    target, f"Plaso extracted {m.group(1)} events",
                    Severity.INFO, evidence=m.group(0)[:500]))
            for line in text.splitlines():
                if re.match(r"\s*\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", line) \
                        and len(findings) < 50:
                    findings.append(self.finding(
                        target, f"Timeline event: "
                                f"{_redact(line.strip())[:140]}",
                        Severity.INFO, evidence=_redact(line.strip())[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


def _detection_severity(level):
    return {"critical": Severity.CRITICAL, "high": Severity.HIGH,
            "medium": Severity.MEDIUM, "low": Severity.LOW}.get(
                str(level).strip().lower(), Severity.MEDIUM)


class ChainsawAdapter(ExternalAdapter):
    spec = _spec("chainsaw", "chainsaw",
                 "Hunt through Windows EVTX logs with Sigma-style rules.",
                 [ParamSpec("rules",
                            description="Optional rules file/directory path")])

    def build_argv(self, params):
        argv = ["chainsaw", "hunt", _safe_path(get_str(params, "file"))]
        rules = get_str(params, "rules")
        if rules:
            argv += ["-r", _safe_path(rules, "rules")]
        return argv + ["--json"]

    def parse(self, output, params):
        target, findings = _target(params), []
        text = _text(output).strip()
        try:
            data = json.loads(text) if text[:1] in "[{" else None
        except Exception:
            data = None
        try:
            if data is not None:
                rows = data if isinstance(data, list) else \
                    data.get("detections") or data.get("results") or []
                if isinstance(rows, dict):
                    rows = [{"name": k, "count": len(v) if isinstance(v, list)
                             else v} for k, v in rows.items()]
                for row in rows[:100]:
                    if not isinstance(row, dict):
                        continue
                    name = row.get("name") or row.get("detection") \
                        or row.get("rule") or "detection"
                    level = row.get("level") or row.get("severity") or "medium"
                    findings.append(self.finding(
                        target, f"Chainsaw detection ({level}): {name}",
                        _detection_severity(level),
                        evidence=_redact(json.dumps(row, default=str))[:500]))
                if rows:
                    findings.append(self.finding(
                        target, f"Chainsaw reported {len(rows)} detections",
                        Severity.INFO, evidence=f"detections={len(rows)}"))
                return findings[:_MAX_FINDINGS]
            for line in text.splitlines():
                s = line.strip()
                m = re.search(r"(?i)(?:detection|rule|matched)[:\s]+(.+)", s)
                if m and ("[+]" in s or "detection" in s.lower()):
                    level = next((w for w in ("critical", "high", "medium",
                                               "low") if w in s.lower()),
                                 "medium")
                    findings.append(self.finding(
                        target, f"Chainsaw detection ({level}): "
                                f"{_redact(m.group(1).strip())[:140]}",
                        _detection_severity(level),
                        evidence=_redact(s)[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HayabusaAdapter(ExternalAdapter):
    spec = _spec("hayabusa", "hayabusa",
                 "Build a detection timeline from Windows EVTX logs.")

    def build_argv(self, params):
        return ["hayabusa", "json-timeline", "-d",
                _safe_path(get_str(params, "file")), "-o", "-"]

    def parse(self, output, params):
        target, findings, counts = _target(params), [], {}
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                row = None
                if s.startswith("{"):
                    try:
                        row = json.loads(s)
                    except Exception:
                        row = None
                if isinstance(row, dict):
                    level = str(row.get("Level") or row.get("level")
                                or "medium")
                    title = row.get("RuleTitle") or row.get("rule_title") \
                        or row.get("Details") or "detection"
                    counts[level.lower()] = counts.get(level.lower(), 0) + 1
                    if len(findings) < 100:
                        findings.append(self.finding(
                            target, f"Hayabusa detection ({level}): {title}",
                            _detection_severity(level),
                            evidence=_redact(s)[:500]))
                    continue
                m = re.match(r"(?i)(critical|high|medium|low|informational)"
                             r"\s*[:=]?\s*(\d+)\b", s)
                if m:
                    findings.append(self.finding(
                        target, f"Hayabusa {m.group(1).lower()} alerts: "
                                f"{m.group(2)}",
                        _detection_severity(m.group(1)),
                        evidence=s[:500]))
            for level, n in sorted(counts.items()):
                findings.append(self.finding(
                    target, f"Hayabusa {level} detections: {n}",
                    _detection_severity(level), evidence=f"{level}={n}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_VELO_PRESETS = {
    "artifacts-list": ["velociraptor", "artifacts", "list"],
    "version": ["velociraptor", "version"],
}


class VelociraptorAdapter(ExternalAdapter):
    spec = _spec("velociraptor", "velociraptor",
                 "List Velociraptor artifacts or show its version "
                 "(preset read-only commands, no arbitrary VQL).",
                 [ParamSpec("mode", default="artifacts-list",
                            enum=sorted(_VELO_PRESETS),
                            description="Preset command")],
                 target_param=None)

    def build_argv(self, params):
        mode = _enum(params, "mode", "artifacts-list", set(_VELO_PRESETS))
        return list(_VELO_PRESETS[mode])

    def parse(self, output, params):
        findings = []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                if re.search(r"(?i)velociraptor.*\bv?\d+\.\d+", s):
                    findings.append(self.finding(
                        "localhost", s[:160], Severity.INFO,
                        evidence=s[:500]))
                elif re.fullmatch(r"[A-Za-z][\w]*(?:\.[\w]+)+", s):
                    findings.append(self.finding(
                        "localhost", f"Artifact available: {s}",
                        Severity.INFO, evidence=s[:500]))
                if len(findings) >= 100:
                    break
            if _text(output).strip() and not findings:
                findings.append(self.finding(
                    "localhost", "Velociraptor produced output",
                    Severity.INFO,
                    evidence=_text(output).strip().splitlines()[0][:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class AutopsyAdapter(ExternalAdapter):
    spec = _spec("autopsy", "autopsy",
                 "Probe the local Autopsy installation (version/listing "
                 "only; does not start the web UI).",
                 [ParamSpec("mode", default="version",
                            enum=["version", "help"],
                            description="Probe mode")],
                 target_param=None)

    def build_argv(self, params):
        mode = _enum(params, "mode", "version", {"version", "help"})
        return ["autopsy", "--version" if mode == "version" else "--help"]

    def parse(self, output, params):
        findings = []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if re.search(r"(?i)autopsy", s) and re.search(r"\d+\.\d+", s):
                    findings.append(self.finding(
                        "localhost", f"Autopsy installed: {s[:140]}",
                        Severity.INFO, evidence=s[:500]))
                elif re.search(r"(?i)usage:\s*autopsy|autopsy\s+\[", s):
                    findings.append(self.finding(
                        "localhost", "Autopsy CLI available", Severity.INFO,
                        evidence=s[:500]))
                if len(findings) >= 20:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


FORENSICS_ADAPTER_CLASSES = [
    FlsAdapter, IcatAdapter, MmlsAdapter, BulkExtractorAdapter,
    PhotorecAdapter, TestdiskAdapter, DdrescueAdapter, ScalpelAdapter,
    RegripperAdapter, Log2timelineAdapter, ChainsawAdapter,
    HayabusaAdapter, VelociraptorAdapter, AutopsyAdapter,
]
