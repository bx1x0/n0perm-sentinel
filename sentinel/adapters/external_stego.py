"""External steganography / crypto-analysis adapters.

Local-file tools only: network=False, validated paths as single argv
elements, leading-dash and shell-metacharacter rejection. steghide
already lives in external_binary and is deliberately not duplicated.
Parsers never raise; recovered passphrases/secrets are redacted.
"""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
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


def _spec(name, binary, description, extra=()):
    return ToolSpec(
        name=name, category="stego", kind="external", binary=binary,
        description=description, network=False, target_param="file",
        params=[ParamSpec("file", required=True,
                          description="Local file to analyse")] + list(extra))


def _target(params):
    return get_str(params, "file")


def _embedded_findings(adapter, target, lines, label):
    """Flag lines that look like recovered/embedded payload text."""
    findings = []
    for s in lines:
        if _SECRET_RE.search(s) or re.search(
                r"-----BEGIN [A-Z ]*PRIVATE KEY|\bAKIA[0-9A-Z]{16}\b", s):
            findings.append(adapter.finding(
                target, f"{label}: secret indicator (redacted)",
                Severity.HIGH, evidence=_redact(s)[:500]))
        elif re.search(r"https?://|[\w.+-]+@[\w-]+\.[\w.]+|"
                       r"\b(flag|ctf)\{[^}]{1,80}\}", s, re.I):
            findings.append(adapter.finding(
                target, f"{label}: {_redact(s)[:140]}", Severity.MEDIUM,
                evidence=_redact(s)[:500]))
    return findings


class StegseekAdapter(ExternalAdapter):
    spec = _spec("stegseek", "stegseek",
                 "Crack a steghide passphrase with a wordlist "
                 "(recovered passphrase is redacted).",
                 [ParamSpec("wordlist", required=True,
                            description="Wordlist path"),
                  ParamSpec("output_file", default="stegseek-output.txt",
                             description="File for extracted data")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_file",
                                 "stegseek-output.txt")
                         or "stegseek-output.txt", "output_file")
        return ["stegseek", _safe_path(get_str(params, "file")),
                _safe_path(get_str(params, "wordlist"), "wordlist"), out]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            text = _text(output)
            if re.search(r"(?i)found passphrase", text):
                findings.append(self.finding(
                    target, "Stegseek recovered the steghide passphrase "
                            "(redacted)", Severity.HIGH,
                    evidence="passphrase recovered (redacted)"))
            if re.search(r"(?i)extracted|wrote.*to|original filename", text):
                m = re.search(r"(?i)original filename:\s*\"?([^\"]+?)\"?\s*$",
                              text, re.M)
                findings.append(self.finding(
                    target, "Stegseek extracted embedded data"
                            + (f": {m.group(1)}" if m else ""),
                    Severity.HIGH, evidence="embedded data extracted"))
            if re.search(r"(?i)could not find|no passphrase|"
                         r"exhausted|not found", text) and not findings:
                findings.append(self.finding(
                    target, "Stegseek found no passphrase in wordlist",
                    Severity.INFO, evidence="wordlist exhausted"))
            m = re.search(r"(\d+(?:\.\d+)?)%", text)
            if m and not findings:
                findings.append(self.finding(
                    target, f"Stegseek progress: {m.group(1)}%",
                    Severity.INFO, evidence=m.group(0)))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ZstegAdapter(ExternalAdapter):
    spec = _spec("zsteg", "zsteg",
                 "Detect LSB steganography in PNG/BMP files (all checks).")

    def build_argv(self, params):
        return ["zsteg", "-a", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                m = re.match(r"(\S+)\s+\.\.\s+(.+)", s)
                if not m:
                    continue
                channel, payload = m.group(1), m.group(2).strip()
                if re.search(r"(?i)text:|file:|extradata", payload):
                    sev = Severity.HIGH if re.search(
                        r"(?i)flag\{|password|secret|private key", payload) \
                        else Severity.MEDIUM
                    findings.append(self.finding(
                        target, f"Embedded data ({channel}): "
                                f"{_redact(payload)[:140]}", sev,
                        evidence=_redact(s)[:500]))
                elif re.search(r"(?i)imagedata|zlib|openpgp|zip|rar", payload):
                    findings.append(self.finding(
                        target, f"Possible embedded payload ({channel}): "
                                f"{_redact(payload)[:140]}", Severity.LOW,
                        evidence=_redact(s)[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class OutguessAdapter(ExternalAdapter):
    spec = _spec("outguess", "outguess",
                 "Extract data hidden in a JPEG with outguess.",
                 [ParamSpec("output_file", default="outguess-output.txt",
                            description="File for extracted data")])

    def build_argv(self, params):
        out = _safe_path(get_str(params, "output_file",
                                 "outguess-output.txt")
                         or "outguess-output.txt", "output_file")
        return ["outguess", "-r", _safe_path(get_str(params, "file")), out]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            text = _text(output)
            for line in text.splitlines():
                s = line.strip()
                if re.search(r"(?i)extracting usable bits|"
                             r"steg retrieve|reading .*\.jpe?g", s):
                    findings.append(self.finding(
                        target, f"outguess: {s[:140]}", Severity.INFO,
                        evidence=s[:500]))
                elif re.search(r"(?i)error|failed|not a jpeg|"
                               r"premature end", s):
                    findings.append(self.finding(
                        target, f"outguess error: {s[:140]}", Severity.LOW,
                        evidence=s[:500]))
            findings += _embedded_findings(
                self, target,
                [ln.strip() for ln in text.splitlines() if ln.strip()],
                "outguess output")
            if text.strip() and not findings:
                findings.append(self.finding(
                    target, "outguess produced output", Severity.INFO,
                    evidence=_redact(text.strip().splitlines()[0])[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SnowAdapter(ExternalAdapter):
    spec = _spec("snow", "snow",
                 "Extract a SNOW whitespace-steganography message "
                 "from a text file.",
                 [ParamSpec("password",
                            description="Optional SNOW password")])

    def build_argv(self, params):
        argv = ["snow", "-C"]
        password = get_str(params, "password")
        if password:
            if any(ord(c) < 32 for c in password):
                raise ValueError("password contains control characters")
            argv += ["-p", password]
        return argv + [_safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            lines = [ln.strip() for ln in _text(output).splitlines()
                     if ln.strip()]
            if not lines:
                return findings
            if any(re.search(r"(?i)error|usage:|cannot open", ln)
                   for ln in lines):
                findings.append(self.finding(
                    target, f"snow: {_redact(lines[0])[:140]}", Severity.LOW,
                    evidence=_redact(lines[0])[:500]))
                return findings
            findings += _embedded_findings(self, target, lines,
                                           "SNOW message")
            findings.append(self.finding(
                target, f"SNOW extracted a hidden message "
                        f"({sum(len(ln) for ln in lines)} chars)",
                Severity.HIGH if findings else Severity.MEDIUM,
                evidence=_redact(" ".join(lines))[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class CipheyAdapter(ExternalAdapter):
    spec = _spec("ciphey", "ciphey",
                 "Automatically decode/decrypt an encoded file with Ciphey.")

    def build_argv(self, params):
        return ["ciphey", "-f", _safe_path(get_str(params, "file")), "-q"]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            text = _text(output)
            for line in text.splitlines():
                s = line.strip()
                m = re.search(r"(?i)(?:possible plaintext|plaintext|"
                              r"decoded(?: text)?|result)\s*[:=]\s*(.+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Ciphey plaintext candidate: "
                                f"{_redact(m.group(1).strip())[:140]}",
                        Severity.MEDIUM,
                        evidence=_redact(s)[:500]))
                    continue
                m = re.search(r"(?i)(?:format|encoding|encryption|"
                              r"identified as)\s*[:=]\s*(.+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Ciphey identified encoding: "
                                f"{m.group(1).strip()[:120]}",
                        Severity.INFO, evidence=_redact(s)[:500]))
            findings += _embedded_findings(
                self, target,
                [ln.strip() for ln in text.splitlines() if ln.strip()],
                "Ciphey output")
            if re.search(r"(?i)could not|couldn't|failed to decode|"
                         r"no plaintext", text) and not findings:
                findings.append(self.finding(
                    target, "Ciphey could not decode the input",
                    Severity.INFO, evidence="no plaintext found"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class FeatherdusterAdapter(ExternalAdapter):
    spec = _spec("featherduster", "featherduster",
                 "Analyse ciphertext for ECB/block-cipher weaknesses "
                 "with featherduster.")

    def build_argv(self, params):
        return ["featherduster", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                if re.search(r"(?i)\bECB\b.*(detect|likely|mode|repeated)|"
                             r"repeated blocks?", s):
                    findings.append(self.finding(
                        target, f"Possible ECB mode: {_redact(s)[:140]}",
                        Severity.MEDIUM, evidence=_redact(s)[:500]))
                elif re.search(r"(?i)block (?:size|length)|entropy|"
                               r"ciphertext length|padding oracle", s):
                    findings.append(self.finding(
                        target, f"featherduster: {_redact(s)[:140]}",
                        Severity.INFO, evidence=_redact(s)[:500]))
                if len(findings) >= 50:
                    break
            if _text(output).strip() and not findings:
                findings.append(self.finding(
                    target, "featherduster produced output", Severity.INFO,
                    evidence=_redact(_text(output).strip()
                                     .splitlines()[0])[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class PngcheckAdapter(ExternalAdapter):
    spec = _spec("pngcheck", "pngcheck",
                 "Verify PNG structure and list chunks; flags text "
                 "chunks and CRC errors.")

    def build_argv(self, params):
        return ["pngcheck", "-v", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if re.search(r"(?i)CRC error|checksum error|corrupt|"
                             r"invalid|truncated", s):
                    findings.append(self.finding(
                        target, f"PNG structural problem: {s[:140]}",
                        Severity.MEDIUM, evidence=s[:500]))
                    continue
                m = re.search(r"\b(tEXt|iTXt|zTXt)\b\s*(?:chunk)?\s*[:=]?\s*(.*)",
                              s)
                if m:
                    findings.append(self.finding(
                        target, f"PNG text chunk ({m.group(1)}): "
                                f"{_redact(m.group(2).strip())[:140]}",
                        Severity.MEDIUM, evidence=_redact(s)[:500]))
                    continue
                m = re.match(r"(?:chunk\s+)?(IHDR|PLTE|IDAT|IEND|gAMA|cHRM|"
                             r"sRGB|pHYs|tIME|eXIf)\b\s*(.*)", s)
                if m:
                    findings.append(self.finding(
                        target, f"PNG chunk {m.group(1)}"
                                + (f": {m.group(2).strip()[:100]}"
                                   if m.group(2).strip() else ""),
                        Severity.INFO, evidence=s[:500]))
                    continue
                if re.search(r"(?i)\bOK\b.*\d+\s*x\s*\d+|no errors detected",
                             s):
                    findings.append(self.finding(
                        target, f"PNG valid: {s[:140]}", Severity.INFO,
                        evidence=s[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class JpeginfoAdapter(ExternalAdapter):
    spec = _spec("jpeginfo", "jpeginfo",
                 "Check JPEG integrity and dimensions; flags warnings, "
                 "comments and appended data.")

    def build_argv(self, params):
        return ["jpeginfo", "-c", _safe_path(get_str(params, "file"))]

    def parse(self, output, params):
        target, findings = _target(params), []
        try:
            for line in _text(output).splitlines():
                s = line.strip()
                if not s:
                    continue
                m = re.match(r"(\S+)\s+(\d+)\s*x\s*(\d+)\b(.*)", s)
                if m:
                    rest = m.group(4)
                    bad = re.search(r"(?i)\[ERROR\]|\[WARNING\]|corrupt|"
                                    r"truncated", rest)
                    findings.append(self.finding(
                        target, f"JPEG {m.group(2)}x{m.group(3)}: "
                                f"{s[:140]}",
                        Severity.MEDIUM if bad else Severity.INFO,
                        evidence=s[:500]))
                    if re.search(r"(?i)comment|exif|thumbnail", rest):
                        findings.append(self.finding(
                            target, "JPEG carries comment/EXIF/thumbnail "
                                    "data", Severity.LOW,
                            evidence=_redact(s)[:500]))
                    continue
                if re.search(r"(?i)trailing data|appended|extra bytes|"
                             r"comment\s*[:=]", s):
                    findings.append(self.finding(
                        target, f"JPEG embedded/appended data: "
                                f"{_redact(s)[:140]}", Severity.MEDIUM,
                        evidence=_redact(s)[:500]))
                elif re.search(r"(?i)\[ERROR\]|\[WARNING\]|not a jpeg|"
                               r"premature end", s):
                    findings.append(self.finding(
                        target, f"jpeginfo: {s[:140]}", Severity.MEDIUM,
                        evidence=s[:500]))
                if len(findings) >= 100:
                    break
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


STEGO_ADAPTER_CLASSES = [
    StegseekAdapter, ZstegAdapter, OutguessAdapter, SnowAdapter,
    CipheyAdapter, FeatherdusterAdapter, PngcheckAdapter, JpeginfoAdapter,
]
