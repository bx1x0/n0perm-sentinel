"""Tool verification framework: honest per-tool verification status.

Every registered tool carries exactly one verification status:

* ``implemented`` -- an adapter is registered, but the fixture checks
  in this harness (input validation, argv construction, parser
  fixtures) did not all pass, or have not been run.
* ``fixture-tested`` -- input validation, argv construction (external)
  and parser behaviour against synthetic fixtures pass. This is the
  ceiling for a tool whose real binary is absent, and for any result
  produced through an injected runner / binary override (a fake binary
  or mock can never mint a real-binary claim).
* ``real-binary-verified`` -- the real binary was resolved on this
  machine (path + SHA-256 recorded), its version/usage probe answered,
  supported-args probing did not fail, input validation and parser
  fixtures pass, exit-code/timeout/error handling is structured, and a
  safe local-lab execution probe (localhost fixture server / local
  fixture files only, never an intrusive or external target) completed
  and parsed. Built-ins have no binary; for them this tier means the
  real built-in code executed against the localhost/fixture lab, which
  the record states explicitly.

There is deliberately no "production-verified" status: a local-lab
probe does not prove production behaviour against real targets.

Records are persisted as JSON (:class:`VerificationStore`, append-only
history, atomic writes) and :func:`render_verification_matrix` renders
``docs/VERIFICATION-MATRIX.md`` from the registry plus the latest
record per tool. Loading a record re-derives its status from its
checks, so a hand-edited or mock-produced record claiming
``real-binary-verified`` without the required passing checks is
downgraded on read rather than trusted.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import socket
import struct
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

__all__ = [
    "VerificationStatus",
    "CheckResult",
    "VerificationRecord",
    "VerificationStore",
    "verify_tool",
    "verify_tools",
    "render_verification_matrix",
    "summarise_records",
    "SAFE_LOCAL_LAB_TOOLS",
]

# Checks that must pass before the fixture-tested tier is granted.
_FIXTURE_CHECKS_EXTERNAL = ("input_validation", "argv_construction",
                            "parser_fixture")
_FIXTURE_CHECKS_BUILTIN = ("input_validation",)
# Additional checks that must pass for real-binary-verified. Version /
# supported-args may be "warn" (binary runs, version unparseable) but
# never "fail"/"skip" for the top tier.
_REAL_CHECKS = ("availability", "safe_local_lab_execution",
                "error_handling")
_REAL_NOT_FAIL = ("version_probe", "supported_args")

# External tools with a curated harmless local-lab probe. Everything
# else external is skipped for safe execution (with the reason recorded)
# rather than pointed at anything: cloud/AD/OSINT/wireless/intrusive
# tools have no harmless localhost probe, and several local scanners
# (trivy, osv-scanner, grype) would reach out to vendor databases.
SAFE_LOCAL_LAB_TOOLS = frozenset({
    # local fixture file/dir scanners and analysers
    "strings", "objdump", "binwalk", "exiftool", "checksec", "hadolint",
    "bandit", "gitleaks", "checkov", "tfsec", "terrascan",
    "hashdeep", "pngcheck", "jpeginfo", "hash-identifier", "syft",
    "mobsfscan", "kubeaudit",
    # localhost-only network probes (fixture server / loopback)
    "nmap", "ping", "netcat", "dig", "httpx", "katana", "ffuf",
})

_SKIP_REASONS = {
    "nuclei": "template set unknown; templates may be intrusive even "
              "against localhost",
    "zap": "active spider/scan is intrusive; no harmless probe defined",
    "sqlmap": "injection probing is intrusive; no harmless probe defined",
    "subfinder": "queries external OSINT sources",
    "amass": "queries external OSINT sources / active enumeration",
    "trivy": "may download/update its vulnerability database",
    "osv-scanner": "queries the OSV API for lockfile packages",
    "semgrep": "default/registry rule configs may fetch rules online; "
               "the adapter rejects absolute local rule paths, so no "
               "fully-offline harmless probe is defined",
    "grype": "may download/update its vulnerability database",
    "prowler": "requires cloud account credentials and API access",
    "scoutsuite": "requires cloud account credentials and API access",
    "impacket-secretsdump": "credential dumping against a domain; "
                            "intrusive, no harmless probe",
}

_MAX_EVIDENCE = 600
_MAX_HASH_BYTES = 256 * 1024 * 1024


class VerificationStatus(str, Enum):
    IMPLEMENTED = "implemented"
    FIXTURE_TESTED = "fixture-tested"
    REAL_BINARY_VERIFIED = "real-binary-verified"

    @property
    def label(self) -> str:
        return {
            "implemented": "Implemented",
            "fixture-tested": "Fixture-tested",
            "real-binary-verified": "Real-binary-verified",
        }[self.value]

    @property
    def rank(self) -> int:
        return {"implemented": 0, "fixture-tested": 1,
                "real-binary-verified": 2}[self.value]

    @classmethod
    def coerce(cls, value) -> "VerificationStatus":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            return cls.IMPLEMENTED


@dataclass
class CheckResult:
    name: str
    status: str  # pass | fail | warn | skip
    detail: str = ""
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"name": self.name, "status": self.status,
                "detail": self.detail, "evidence": dict(self.evidence)}

    @classmethod
    def from_dict(cls, d) -> "CheckResult":
        d = d if isinstance(d, dict) else {}
        status = str(d.get("status") or "skip").lower()
        if status not in ("pass", "fail", "warn", "skip"):
            status = "skip"
        return cls(name=str(d.get("name") or ""), status=status,
                   detail=str(d.get("detail") or ""),
                   evidence=dict(d.get("evidence") or {}))


def _derive_status(kind: str, checks: list, evidence_source: str,
                   binary_path) -> VerificationStatus:
    """Status earned by ``checks`` -- the only way a status is granted."""
    by_name = {c.name: c.status for c in checks}
    fixture_checks = (_FIXTURE_CHECKS_BUILTIN if kind == "builtin"
                      else _FIXTURE_CHECKS_EXTERNAL)
    if not all(by_name.get(name) == "pass" for name in fixture_checks):
        return VerificationStatus.IMPLEMENTED
    if evidence_source != "real":
        # Injected runner / fake binary / fixture-only run: ceiling.
        return VerificationStatus.FIXTURE_TESTED
    if kind == "external" and not binary_path:
        return VerificationStatus.FIXTURE_TESTED
    if not all(by_name.get(name) == "pass" for name in _REAL_CHECKS):
        return VerificationStatus.FIXTURE_TESTED
    if any(by_name.get(name) in ("fail", "skip", None)
           for name in _REAL_NOT_FAIL):
        return VerificationStatus.FIXTURE_TESTED
    return VerificationStatus.REAL_BINARY_VERIFIED


@dataclass
class VerificationRecord:
    tool: str
    kind: str  # builtin | external
    category: str = ""
    binary: str | None = None
    binary_path: str | None = None
    binary_sha256: str | None = None
    version: str | None = None
    status: VerificationStatus = VerificationStatus.IMPLEMENTED
    checks: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    evidence_source: str = "real"  # real | injected-runner | binary-override | fixture-only
    checked_at: str = ""
    environment: dict = field(default_factory=dict)
    duration: float = 0.0

    def __post_init__(self):
        self.status = VerificationStatus.coerce(self.status)
        self.checks = [c if isinstance(c, CheckResult)
                       else CheckResult.from_dict(c) for c in self.checks]
        if not self.checked_at:
            self.checked_at = datetime.now(timezone.utc).isoformat()
        # Never trust a claimed status above what the checks earn.
        earned = _derive_status(self.kind, self.checks,
                                self.evidence_source, self.binary_path)
        if self.status.rank > earned.rank:
            self.limitations = list(self.limitations) + [
                f"claimed status {self.status.value!r} downgraded to "
                f"{earned.value!r}: required checks do not support it"]
            self.status = earned

    def check(self, name: str):
        for item in self.checks:
            if item.name == name:
                return item
        return None

    def to_dict(self) -> dict:
        return {
            "tool": self.tool, "kind": self.kind,
            "category": self.category, "binary": self.binary,
            "binary_path": self.binary_path,
            "binary_sha256": self.binary_sha256,
            "version": self.version,
            "status": self.status.value,
            "status_label": self.status.label,
            "checks": [c.to_dict() for c in self.checks],
            "limitations": list(self.limitations),
            "evidence_source": self.evidence_source,
            "checked_at": self.checked_at,
            "environment": dict(self.environment),
            "duration": round(float(self.duration), 3),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "VerificationRecord":
        if not isinstance(d, dict):
            raise ValueError("verification record must be a dict")
        return cls(
            tool=str(d.get("tool") or ""), kind=str(d.get("kind") or ""),
            category=str(d.get("category") or ""),
            binary=d.get("binary"), binary_path=d.get("binary_path"),
            binary_sha256=d.get("binary_sha256"),
            version=d.get("version"),
            status=d.get("status") or "implemented",
            checks=[CheckResult.from_dict(c)
                    for c in d.get("checks") or []],
            limitations=[str(x) for x in d.get("limitations") or []],
            evidence_source=str(d.get("evidence_source") or "real"),
            checked_at=str(d.get("checked_at") or ""),
            environment=dict(d.get("environment") or {}),
            duration=float(d.get("duration") or 0.0),
        )


class VerificationStore:
    """Append-only JSON history of verification records (atomic writes)."""

    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.Lock()
        self.load_warning = ""

    def load(self) -> list:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            self.load_warning = f"unreadable records file: {exc}"
            return []
        rows = data.get("records") if isinstance(data, dict) else data
        records = []
        for row in rows or []:
            try:
                records.append(VerificationRecord.from_dict(row))
            except (ValueError, TypeError):
                continue
        return records

    def latest(self) -> dict:
        """``{tool: newest VerificationRecord}``."""
        out = {}
        for record in self.load():
            current = out.get(record.tool)
            if current is None or record.checked_at >= current.checked_at:
                out[record.tool] = record
        return out

    def save(self, records) -> str:
        """Append ``records`` to the history and persist atomically."""
        with self._lock:
            history = self.load()
            history.extend(records)
            payload = {"schema": 1,
                       "records": [r.to_dict() for r in history]}
            parent = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(parent, exist_ok=True)
            tmp = f"{self.path}.{os.getpid()}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=1)
            os.replace(tmp, self.path)
        return self.path


def summarise_records(records) -> dict:
    summary = {"total": 0, "implemented": 0, "fixture-tested": 0,
               "real-binary-verified": 0, "builtin": 0, "external": 0,
               "binary_present": 0, "binary_absent": 0}
    for record in records or []:
        summary["total"] += 1
        summary[record.status.value] += 1
        if record.kind in ("builtin", "external"):
            summary[record.kind] += 1
        if record.kind == "external":
            key = "binary_present" if record.binary_path else "binary_absent"
            summary[key] += 1
    return summary


# ---------------------------------------------------------------------------
# Local-lab fixtures: temp files + localhost HTTP + localhost DNS responder
# ---------------------------------------------------------------------------

class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test/CLI output clean
        pass

    def _reply(self, include_body=True):
        body = (b"<html><head><title>sentinel fixture</title></head>"
                b"<body>sentinel verification fixture</body></html>")
        if self.path.startswith("/robots.txt"):
            body = b"User-agent: *\nDisallow: /admin\n"
        elif self.path.startswith("/sitemap.xml"):
            body = b'<?xml version="1.0"?><urlset></urlset>'
        elif self.path not in ("/", "/index.html"):
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "9")
            self.end_headers()
            if include_body:
                self.wfile.write(b"not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "sentinel-fixture/1.0")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "session=fixture; Path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    do_GET = _reply
    do_POST = _reply
    do_PUT = _reply
    do_DELETE = _reply
    do_PATCH = _reply
    do_OPTIONS = _reply

    def do_HEAD(self):
        self._reply(include_body=False)


class _DnsFixture:
    """Minimal UDP DNS responder: A -> 127.0.0.1, everything else empty.

    Lets DNS built-ins and ``dig`` run against loopback only, fast,
    instead of a real resolver.
    """

    def __init__(self, prefer_standard_port=False):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.on_standard_port = False
        if prefer_standard_port:
            # dig's adapter cannot specify a resolver port, so its
            # local-lab probe needs the fixture on 53. Only attempted
            # when dig is being verified; failure (privilege/conflict)
            # falls back to an ephemeral port and dig is skipped.
            try:
                self.sock.bind(("127.0.0.1", 53))
                self.on_standard_port = True
            except OSError:
                self.sock.bind(("127.0.0.1", 0))
        else:
            self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            try:
                self.sock.sendto(self._response(data), addr)
            except OSError:
                continue

    @staticmethod
    def _response(data: bytes) -> bytes:
        if len(data) < 12:
            return data
        txid, _flags, qdcount = struct.unpack(">HHH", data[:6])
        # Walk the question section.
        offset = 12
        for _ in range(max(qdcount, 1)):
            while offset < len(data) and data[offset] != 0:
                offset += data[offset] + 1
            offset += 1 + 4  # root label + qtype + qclass
        question = data[12:offset]
        qtype = struct.unpack(">H", data[offset - 4:offset - 2])[0] \
            if offset >= 16 else 1
        answers = b""
        ancount = 0
        if qtype == 1:  # A
            answers = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
                       + socket.inet_aton("127.0.0.1"))
            ancount = 1
        header = struct.pack(">HHHHHH", txid, 0x8180, qdcount, ancount,
                             0, 0)
        return header + question + answers


class _Lab:
    """Shared fixture environment for one verification run."""

    def __init__(self, fixture_dir=None, standard_dns=False):
        self._tmp = None
        if fixture_dir:
            self.dir = str(fixture_dir)
            os.makedirs(self.dir, exist_ok=True)
        else:
            self._tmp = tempfile.TemporaryDirectory(
                prefix="sentinel-verify-")
            self.dir = self._tmp.name
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        self.http_port = self.http.server_address[1]
        self._http_thread = threading.Thread(
            target=self.http.serve_forever, daemon=True)
        self.dns = _DnsFixture(prefer_standard_port=standard_dns)
        self.files = {}
        self._write_fixtures()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.http_port}"

    def start(self):
        self._http_thread.start()
        self.dns.start()
        return self

    def close(self):
        self.http.shutdown()
        self.http.server_close()
        self.dns.stop()
        if self._tmp is not None:
            self._tmp.cleanup()

    def _write(self, name, content):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(content)
        self.files[name] = path
        return path

    def _write_fixtures(self):
        self._write("sample.txt",
                    "sentinel verification fixture\n"
                    "hello from the local lab\n")
        self._write("sample.py",
                    "import os\n\n\ndef run(cmd):\n    return eval(cmd)\n")
        self._write("sample.json", '{"fixture": true}\n')
        self._write("wordlist.txt", "admin\nlogin\nrobots.txt\n")
        self._write("requirements.txt", "requests==2.19.0\n")
        self._write("package.json",
                    '{"name": "fixture", "version": "0.1.0", '
                    '"dependencies": {"lodash": "4.17.20"}}\n')
        self._write("Dockerfile", "FROM python:3.12-slim\nUSER nobody\n")
        self._write("main.tf",
                    'resource "aws_s3_bucket" "fixture" {\n'
                    '  bucket = "sentinel-fixture"\n}\n')
        self._write("semgrep-rule.yaml",
                    "rules:\n  - id: sentinel-fixture-eval\n"
                    "    pattern: eval(...)\n"
                    "    message: fixture rule\n"
                    "    languages: [python]\n"
                    "    severity: WARNING\n")
        self._write("hashes.txt",
                    "5f4dcc3b5aa765d61d8327deb882cf99\n")
        # 1x1 transparent PNG.
        self._write("sample.png", bytes.fromhex(
            "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
            "1f15c4890000000a49444154789c63000100000500010d0a2db4000000"
            "0049454e44ae426082"))


# ---------------------------------------------------------------------------
# Safe parameter synthesis
# ---------------------------------------------------------------------------

_FIXTURE_JWT = ("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0."
                "eyJzdWIiOiJmaXh0dXJlIiwiZXhwIjo5OTk5OTk5OTk5fQ.")

_URL_TOOLS = (
    "http", "header", "cookie", "cors", "clickjack", "mixed", "sri",
    "csp", "hsts", "exposed", "directory", "graphql", "websocket",
    "cache_poison", "rate_limit", "session", "open_redirect", "robots",
    "url_analyzer", "api_endpoint",
)


def _safe_params(spec, lab: _Lab) -> dict:
    """Harmless parameters for argv/parser/lab probes.

    Targets are loopback or fixture files only. Credential-shaped
    params get obvious fixture values and are only ever used for argv
    construction unless the tool is on the safe-execution allowlist
    (none of which takes credentials).
    """
    params = {}
    for param in spec.params or []:
        name = param.name
        # Optional params with no default are omitted (mirrors real
        # usage and avoids mutually-exclusive alternatives such as
        # password/passlist or key/certificate being filled at once),
        # unless a harmless fixture value exercises the argv safely.
        fill_optional = {
            "server", "dns_server", "nameserver", "port", "bssid",
            "channel", "wordlist", "password", "key", "users_file"}
        # Username only where it pairs with a password (or the one
        # adapter that requires username/users_file): some adapters
        # reject a bare username without an auth file.
        if any(p.name == "password" for p in spec.params or []) or \
                spec.name == "impacket-getnpusers":
            fill_optional.add("username")
        if not param.required and param.default is None and \
                name not in fill_optional:
            continue
        if param.enum:
            value = param.default if param.default in param.enum \
                else param.enum[0]
            if name == "scan_mode":
                value = "dir"
            params[name] = value
            continue
        if name in ("timeout", "timeout_seconds"):
            value = 2
        elif name == "port":
            value = lab.http_port
        elif name in ("dns_port",):
            value = lab.dns.port
        elif name in ("dns_server", "nameserver", "server"):
            value = "127.0.0.1"
        elif name == "target":
            value = _safe_target(spec, lab)
        elif name in ("url", "api_base"):
            value = lab.base_url + "/"
        elif name == "path":
            value = lab.dir
        elif spec.name == "semgrep" and name == "config":
            value = "auto"  # argv fixture only; execution is skipped
        elif name in ("file", "capture_file", "target_file", "source",
                      "config", "output_dir", "output_file", "report",
                      "key", "users_file"):
            value = _fixture_file(spec, lab, name)
        elif name == "wordlist":
            value = lab.files["wordlist.txt"]
        elif name == "token":
            value = _FIXTURE_JWT
        elif name == "hash":
            value = "5f4dcc3b5aa765d61d8327deb882cf99"
        elif name in ("password", "passlist"):
            value = "sentinel-fixture-password"
        elif name == "ip":
            value = "127.0.0.1"
        elif name == "headers":
            value = ("From: fixture@example.invalid\n"
                     "Subject: sentinel fixture\n")
        elif name in ("domain", "hostname"):
            # Argv-construction fixture only; tools taking a domain
            # are never safe-executed against it.
            value = "sentinel-fixture.local"
        elif name == "host":
            value = param.default or "127.0.0.1"
        elif name == "bssid":
            value = "00:11:22:33:44:55"
        elif name == "channel":
            value = 1
        elif name == "package":
            value = "com.example.fixture"
        elif name == "base_dn":
            value = "DC=sentinel-fixture,DC=local"
        elif name == "plugin":
            value = "fixture"
        elif name == "interface":
            value = "lo"
        elif name in ("username", "user"):
            value = "sentinel-fixture"
        elif name == "email":
            value = "fixture@example.invalid"
        elif name == "ports":
            value = str(lab.http_port)
        elif name in ("threads", "concurrency", "rate_limit", "rate"):
            value = 2
        elif name == "count":
            value = 1
        elif name == "timing":
            value = 1
        elif name == "depth":
            value = 1
        elif name == "requests":
            value = 2
        elif name == "top_ports":
            value = 10
        elif name == "service_version":
            value = False
        elif name == "scripts":
            value = "none"
        elif name == "use_crtsh":
            value = False
        elif name == "recursive":
            value = True
        elif name == "scan_mode":
            value = "dir"
        elif spec.name == "mentalist" and name == "config":
            value = lab.files["sample.json"]
        elif param.enum:
            value = param.enum[0]
        elif param.default is not None:
            value = param.default
        elif param.type == "integer":
            value = 1
        elif param.type == "boolean":
            value = False
        else:
            value = "sentinel-fixture"
        params[name] = value
    if spec.target_param and spec.target_param not in params:
        params[spec.target_param] = _safe_target(spec, lab)
    # Tool-specific harmless overrides.
    if spec.name == "objdump":
        params["file"] = sys.executable
    if spec.name == "ffuf":
        params["target"] = lab.base_url + "/FUZZ"
        params["wordlist"] = lab.files["wordlist.txt"]
    if spec.name == "burp":
        params["api_base"] = "http://127.0.0.1:9"
    return params


_DOMAIN_TARGET_TOOLS = frozenset({
    "subfinder", "amass", "fierce", "dnsenum", "gau", "waybackurls",
    "theharvester", "sherlock", "maigret",
})


def _safe_target(spec, lab: _Lab) -> str:
    if spec.name in _DOMAIN_TARGET_TOOLS:
        # Argv fixture only; these query external sources and are
        # never safe-executed.
        return "sentinel-fixture.local"
    if spec.category in ("web", "api") or \
            any(token in spec.name for token in _URL_TOOLS):
        return lab.base_url + "/"
    if spec.category in ("dns", "email", "osint"):
        return "localhost"
    if spec.target_param in ("file", "path", "source", "config"):
        return lab.dir
    return "127.0.0.1"


def _fixture_file(spec, lab: _Lab, param_name: str) -> str:
    if spec.name in ("pngcheck", "zsteg", "steghide", "outguess"):
        return lab.files["sample.png"]
    if param_name in ("output_dir",):
        return lab.dir
    if param_name in ("output_file", "report"):
        return os.path.join(lab.dir, "fixture-output.txt")
    if param_name == "source":
        return lab.dir
    if param_name == "config" and spec.name == "mentalist":
        return lab.files["sample.json"]
    return lab.files["sample.txt"]


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------

def _unpack(result):
    if isinstance(result, dict):
        return (str(result.get("stdout") or ""),
                str(result.get("stderr") or ""),
                result.get("returncode"),
                bool(result.get("timed_out")))
    if isinstance(result, (tuple, list)):
        values = list(result) + ["", "", 0, False]
        return (str(values[0] or ""), str(values[1] or ""), values[2],
                bool(values[3]) if len(values) > 3 else False)
    return (str(getattr(result, "stdout", "") or ""),
            str(getattr(result, "stderr", "") or ""),
            getattr(result, "returncode", None),
            bool(getattr(result, "timed_out", False)))


class _Prober:
    """Runs argv probes through a real Executor or an injected runner."""

    def __init__(self, executor=None, runner=None, timeout=5.0):
        self.executor = executor
        self.runner = runner
        self.timeout = float(timeout)
        self.results = []  # (argv, returncode, timed_out) for error check

    def which(self, binary):
        if self.runner is not None:
            # Injected runners decide availability by answering probes;
            # a CapabilityError/FileNotFoundError means missing.
            return binary
        from sentinel.core.executor import Executor
        executor = self.executor or Executor()
        return executor.which(binary)

    def run(self, argv, timeout=None):
        """Return (stdout, stderr, returncode, timed_out, error)."""
        timeout = self.timeout if timeout is None else float(timeout)
        try:
            if self.runner is not None:
                result = self.runner(list(argv), timeout)
            else:
                from sentinel.core.executor import Executor
                executor = self.executor or Executor(
                    default_timeout=timeout)
                result = executor.run(list(argv), timeout=timeout)
        except Exception as exc:
            self.results.append((list(argv), None, False))
            return "", "", None, False, exc
        stdout, stderr, returncode, timed_out = _unpack(result)
        self.results.append((list(argv), returncode, timed_out))
        return stdout, stderr, returncode, timed_out, None


def _is_missing_error(exc) -> bool:
    return type(exc).__name__ == "CapabilityError" or isinstance(
        exc, (FileNotFoundError, NotADirectoryError))


def _sha256_file(path):
    try:
        if os.path.getsize(path) > _MAX_HASH_BYTES:
            return None
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _check_input_validation(adapter, spec, safe_params) -> CheckResult:
    from sentinel.core.registry import Registry
    problems = []
    validated, error = Registry._validate_params(spec, dict(safe_params))
    if error is not None:
        problems.append(f"safe params rejected: {error}")
    required = [p for p in spec.params or [] if p.required]
    if required:
        _v, error = Registry._validate_params(spec, {})
        if error is None:
            problems.append("missing required params accepted")
    for param in spec.params or []:
        bad = None
        if param.enum:
            bad = "__sentinel_invalid_enum__"
        elif param.type == "integer":
            bad = "not-an-integer"
        elif param.type == "boolean":
            bad = "not-a-boolean"
        if bad is None:
            continue
        trial = dict(safe_params)
        trial[param.name] = bad
        _v, error = Registry._validate_params(spec, trial)
        if error is None:
            problems.append(f"invalid {param.name}={bad!r} accepted")
        break  # one typed-param rejection is representative
    if problems:
        return CheckResult("input_validation", "fail", "; ".join(problems))
    return CheckResult(
        "input_validation", "pass",
        "safe params accepted; missing-required and invalid typed/enum "
        "values rejected" if required else
        "safe params accepted; invalid typed/enum values rejected")


def _build_argv(adapter, spec, params):
    argv = adapter.build_argv(dict(params))
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("build_argv returned no argv")
    argv = [str(a) for a in argv]
    if argv[0] != spec.binary:
        argv = [spec.binary] + argv
    return argv


def _check_argv(adapter, spec, safe_params):
    """Returns (CheckResult, argv_or_None)."""
    try:
        argv = _build_argv(adapter, spec, safe_params)
    except Exception as exc:
        return CheckResult("argv_construction", "fail",
                           f"build_argv(safe params) raised "
                           f"{type(exc).__name__}: {exc}"), None
    problems = []
    if any("\x00" in a for a in argv):
        problems.append("argv contains NUL")
    # Flag-injection probe on the target parameter.
    if spec.target_param:
        trial = dict(safe_params)
        trial[spec.target_param] = "--sentinel-injection-probe"
        try:
            injected = _build_argv(adapter, spec, trial)
        except Exception:
            injected = None  # rejected outright: safe
        if injected is not None and \
                "--sentinel-injection-probe" in injected:
            idx = injected.index("--sentinel-injection-probe")
            previous = injected[idx - 1] if idx > 0 else ""
            # Safe when consumed as a flag value (-u <value>) or after
            # the -- separator; a bare positional flag is injectable.
            if previous != "--" and not (
                    previous.startswith("-") and previous != "-"
                    and "=" not in previous):
                problems.append(
                    "target flag-injection reaches argv as a bare flag")
    if problems:
        return CheckResult("argv_construction", "fail",
                           "; ".join(problems),
                           {"argv": argv[:20]}), argv
    return CheckResult("argv_construction", "pass",
                       "argv built from safe params; target "
                       "flag-injection rejected or consumed as a value",
                       {"argv": argv[:20]}), argv


def _check_parser(adapter, spec, safe_params) -> CheckResult:
    fixtures = ["", "not json {{{ sentinel fixture", "{}", "[]"]
    for fixture in fixtures:
        try:
            findings = adapter.parse(fixture, dict(safe_params))
        except Exception as exc:
            return CheckResult(
                "parser_fixture", "fail",
                f"parse({fixture[:20]!r}) raised "
                f"{type(exc).__name__}: {exc}")
        if not isinstance(findings, list):
            return CheckResult(
                "parser_fixture", "fail",
                f"parse({fixture[:20]!r}) returned "
                f"{type(findings).__name__}, not a list")
        for finding in findings:
            if not hasattr(finding, "title") or \
                    not hasattr(finding, "severity"):
                return CheckResult(
                    "parser_fixture", "fail",
                    "parser returned non-Finding items")
    return CheckResult(
        "parser_fixture", "pass",
        "parser survives empty/garbage/empty-JSON fixtures and "
        "returns Finding lists")


def _version_candidates(adapter):
    candidates = []
    declared = getattr(adapter, "version_args", None)
    if declared:
        candidates.append([str(a) for a in declared])
    for arg in ("--version", "-version", "version", "-v"):
        if [arg] not in candidates:
            candidates.append([arg])
    return candidates


def _probe_version(adapter, spec, prober, binary_path):
    """Returns (CheckResult, version_str_or_None, help_text)."""
    from sentinel.core.health import parse_version
    binary = binary_path or spec.binary
    help_text = ""
    saw_run = False
    for args in _version_candidates(adapter):
        stdout, stderr, returncode, timed_out, error = prober.run(
            [binary] + args)
        if error is not None:
            if _is_missing_error(error):
                return (CheckResult("version_probe", "fail",
                                    f"binary not found: {spec.binary}"),
                        None, "")
            continue
        if timed_out:
            return (CheckResult("version_probe", "fail",
                                f"version probe timed out ({args})"),
                    None, help_text)
        text = f"{stdout}\n{stderr}".strip()
        if text:
            help_text = help_text or text
        version = parse_version(text)
        if version is not None:
            version_str = ".".join(str(p) for p in version)
            return (CheckResult(
                "version_probe", "pass",
                f"version {version_str} from `{spec.binary} "
                f"{' '.join(args)}`",
                {"argv": [spec.binary] + args,
                 "returncode": returncode,
                 "output": text[:_MAX_EVIDENCE]}),
                version_str, help_text)
        if returncode == 0 or "usage" in text.lower():
            saw_run = True
    if saw_run:
        return (CheckResult(
            "version_probe", "warn",
            "binary runs (exit 0 / usage output) but no parseable "
            "version; version recorded as unknown"),
            None, help_text)
    return (CheckResult(
        "version_probe", "fail",
        "no version probe produced a version, usage output, or a "
        "clean exit"), None, help_text)


def _flag_in_text(flag, text) -> bool:
    return re.search(r"(?<![\w-])" + re.escape(flag) + r"(?![\w-])",
                     text or "") is not None


def _probe_supported_args(adapter, spec, prober, binary_path, argv,
                          help_text):
    flags = []
    for token in (argv or [])[1:]:
        if token.startswith("-") and token not in ("-", "--"):
            flag = token.split("=", 1)[0]
            if flag not in flags:
                flags.append(flag)
    if not flags:
        return CheckResult("supported_args", "pass",
                           "adapter argv uses no flags to verify")
    text = help_text
    if not all(_flag_in_text(flag, text) for flag in flags):
        binary = binary_path or spec.binary
        for args in (["--help"], ["-h"], ["help"]):
            stdout, stderr, _rc, timed_out, error = prober.run(
                [binary] + args)
            if error is not None or timed_out:
                continue
            candidate = f"{stdout}\n{stderr}".strip()
            if candidate:
                text = f"{text}\n{candidate}".strip()
                if "usage" in candidate.lower():
                    break
    if not text:
        return CheckResult(
            "supported_args", "warn",
            "no help/usage output captured; flag support unverified "
            f"for {', '.join(flags)}",
            {"flags": flags})
    present = [f for f in flags if _flag_in_text(f, text)]
    missing = [f for f in flags if not _flag_in_text(f, text)]
    if not missing:
        return CheckResult(
            "supported_args", "pass",
            f"all adapter flags appear in help/usage output: "
            f"{', '.join(flags)}", {"flags": flags})
    if present:
        return CheckResult(
            "supported_args", "warn",
            f"some adapter flags not found in help text (may be "
            f"subcommand-scoped): {', '.join(missing)}",
            {"flags": flags, "missing_from_help": missing})
    return CheckResult(
        "supported_args", "warn",
        f"no adapter flags found in help text: {', '.join(flags)}; "
        "safe-execution probe is the deciding evidence",
        {"flags": flags, "missing_from_help": missing})


def _check_error_handling(prober, spec) -> CheckResult:
    timed_out = [argv for argv, _rc, to in prober.results if to]
    # A timed-out probe that was killed and reported structurally is
    # error handling working, not failing; the affected probe's own
    # check carries the failure.
    # Missing-binary path must be structured, never a raise/crash.
    _o, _e, _rc, _to, error = prober.run(
        ["__sentinel_missing_binary__", "--version"], timeout=2)
    if error is None:
        return CheckResult(
            "error_handling", "warn",
            "missing-binary probe unexpectedly succeeded (injected "
            "runner?); exit codes from real probes were captured")
    if not _is_missing_error(error):
        return CheckResult(
            "error_handling", "warn",
            f"missing-binary probe raised {type(error).__name__} "
            "instead of CapabilityError/FileNotFoundError")
    codes = [rc for _argv, rc, _to in prober.results if rc is not None]
    return CheckResult(
        "error_handling", "pass",
        "exit codes captured for every probe "
        f"({codes}); timeouts enforced by executor"
        + (f" ({len(timed_out)} probe(s) timed out, killed and "
           "reported structurally)" if timed_out else "")
        + "; missing binary returns a structured CapabilityError")


def _safe_execution_external(adapter, spec, prober, binary_path,
                             safe_params, timeout, lab=None):
    if spec.name not in SAFE_LOCAL_LAB_TOOLS:
        reason = _SKIP_REASONS.get(
            spec.name,
            "no curated harmless localhost/fixture probe for this tool; "
            "intrusive or external execution is never attempted by the "
            "verification harness")
        return CheckResult("safe_local_lab_execution", "skip", reason)
    if spec.name == "dig" and not (lab is not None
                                   and lab.dns.on_standard_port):
        return CheckResult(
            "safe_local_lab_execution", "skip",
            "dig adapter cannot specify a resolver port and the DNS "
            "fixture could not bind 127.0.0.1:53 (privilege/conflict); "
            "no external resolver is ever queried")
    try:
        argv = _build_argv(adapter, spec, safe_params)
    except Exception as exc:
        return CheckResult("safe_local_lab_execution", "fail",
                           f"build_argv raised {type(exc).__name__}: {exc}")
    argv = [binary_path or spec.binary] + argv[1:]
    stdout, stderr, returncode, timed_out, error = prober.run(
        argv, timeout=max(timeout, 10.0))
    if error is not None:
        return CheckResult(
            "safe_local_lab_execution", "fail",
            f"local-lab execution raised {type(error).__name__}: {error}",
            {"argv": argv[:20]})
    if timed_out:
        return CheckResult(
            "safe_local_lab_execution", "fail",
            "local-lab execution timed out and was killed",
            {"argv": argv[:20]})
    try:
        findings = adapter.parse(stdout or "", dict(safe_params))
    except Exception as exc:
        return CheckResult(
            "safe_local_lab_execution", "fail",
            f"parser raised on real output: {type(exc).__name__}: {exc}",
            {"argv": argv[:20], "returncode": returncode})
    if not isinstance(findings, list):
        return CheckResult("safe_local_lab_execution", "fail",
                           "parser did not return a list on real output")
    # Many scanners exit 1 when they find something; that is a completed
    # run, not a failure. Exit >=2 / signals mean the run itself broke.
    if returncode is not None and returncode not in (0, 1):
        return CheckResult(
            "safe_local_lab_execution", "fail",
            f"local-lab execution exited {returncode}",
            {"argv": argv[:20], "returncode": returncode,
             "stderr": (stderr or "")[:_MAX_EVIDENCE]})
    return CheckResult(
        "safe_local_lab_execution", "pass",
        f"executed against localhost/fixture lab only; exit "
        f"{returncode}; parser returned {len(findings)} finding(s)",
        {"argv": argv[:20], "returncode": returncode,
         "findings": len(findings),
         "output": (stdout or "")[:_MAX_EVIDENCE]})


def _safe_execution_builtin(adapter, spec, safe_params, timeout):
    from sentinel.core.context import ExecutionContext
    from sentinel.core.scope import Scope
    ctx = ExecutionContext(Scope(allow_localhost=True), timeout=timeout)
    outcome = {}

    def _run():
        try:
            outcome["result"] = adapter.execute(ctx, dict(safe_params))
        except Exception as exc:  # recorded, not raised
            outcome["error"] = exc

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(timeout=max(timeout * 3, 6.0))
    if thread.is_alive():
        return CheckResult(
            "safe_local_lab_execution", "fail",
            "built-in did not finish against the localhost lab within "
            f"{max(timeout * 3, 6.0):.0f}s")
    if "error" in outcome:
        exc = outcome["error"]
        return CheckResult(
            "safe_local_lab_execution", "fail",
            f"built-in raised {type(exc).__name__}: {exc}")
    result = outcome.get("result")
    findings = getattr(result, "findings", None)
    if not isinstance(findings, list):
        return CheckResult(
            "safe_local_lab_execution", "fail",
            "built-in did not return a ToolResult with findings")
    return CheckResult(
        "safe_local_lab_execution", "pass",
        f"real built-in code executed against localhost/fixture lab "
        f"only; ok={bool(getattr(result, 'ok', False))}; "
        f"{len(findings)} finding(s)",
        {"findings": len(findings),
         "error": getattr(result, "error", None)})


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

def verify_tool(adapter, lab=None, executor=None, runner=None,
                binary_override=None, timeout=5.0, fixture_only=False,
                safe_execution=True) -> VerificationRecord:
    """Verify one adapter and return its record (status derived)."""
    started = time.monotonic()
    own_lab = lab is None
    spec_name = getattr(getattr(adapter, "spec", adapter), "name", "")
    lab = lab or _Lab(standard_dns=spec_name == "dig").start()
    try:
        return _verify_tool(adapter, lab, executor, runner,
                            binary_override, timeout, fixture_only,
                            safe_execution, started)
    finally:
        if own_lab:
            lab.close()


def _verify_tool(adapter, lab, executor, runner, binary_override,
                 timeout, fixture_only, safe_execution, started):
    spec = getattr(adapter, "spec", adapter)
    kind = str(getattr(spec, "kind", "") or "")
    checks = []
    limitations = []
    safe_params = _safe_params(spec, lab)

    if runner is not None:
        evidence_source = "injected-runner"
    elif binary_override:
        evidence_source = "binary-override"
    elif fixture_only:
        evidence_source = "fixture-only"
    else:
        evidence_source = "real"
    if evidence_source != "real":
        limitations.append(
            f"evidence source is {evidence_source}; status is capped "
            "at fixture-tested (mocks/fake binaries never mint a "
            "real-binary claim)")

    checks.append(_check_input_validation(adapter, spec, safe_params))

    binary_path = None
    version = None
    argv = None
    prober = _Prober(executor=executor, runner=runner, timeout=timeout)

    if kind == "builtin":
        checks.append(CheckResult(
            "availability", "pass",
            "built-in: code ships with sentinel, always available"))
        checks.append(CheckResult(
            "version_probe", "pass",
            "built-in: version is the sentinel package version"))
        checks.append(CheckResult(
            "supported_args", "pass",
            "built-in: parameters are the declared ParamSpecs, "
            "validated above"))
        if safe_execution and not fixture_only:
            checks.append(_safe_execution_builtin(
                adapter, spec, safe_params, timeout))
        else:
            checks.append(CheckResult(
                "safe_local_lab_execution", "skip",
                "safe execution disabled for this run"))
        checks.append(CheckResult(
            "error_handling", "pass",
            "built-in execution is exception-contained by the harness "
            "and registry; timeout enforced by lab thread join"))
        limitations.append(
            "built-in: top tier means real built-in code ran against "
            "the localhost/fixture lab, not an external binary and "
            "not a production target")
    elif kind == "external":
        argv_check, argv = _check_argv(adapter, spec, safe_params)
        checks.append(argv_check)
        checks.append(_check_parser(adapter, spec, safe_params))

        if binary_override:
            binary_path = binary_override if os.path.isfile(
                binary_override) else None
        elif runner is not None:
            binary_path = spec.binary  # runner decides; still capped
        else:
            binary_path = prober.which(spec.binary) if spec.binary else None

        if not spec.binary:
            checks.append(CheckResult(
                "availability", "fail",
                "external adapter declares no binary"))
        elif binary_path:
            checks.append(CheckResult(
                "availability", "pass",
                f"binary resolved: {binary_path}",
                {"binary_path": binary_path}))
        else:
            checks.append(CheckResult(
                "availability", "fail",
                f"binary not found on PATH: {spec.binary}"))
            limitations.append(
                f"binary {spec.binary!r} absent on this machine; "
                "fixture-tested is the ceiling until verify-tools "
                "runs where it is installed")

        if binary_path and not fixture_only:
            version_check, version, help_text = _probe_version(
                adapter, spec, prober, binary_path)
            checks.append(version_check)
            checks.append(_probe_supported_args(
                adapter, spec, prober, binary_path, argv, help_text))
            if safe_execution:
                checks.append(_safe_execution_external(
                    adapter, spec, prober, binary_path, safe_params,
                    timeout, lab=lab))
            else:
                checks.append(CheckResult(
                    "safe_local_lab_execution", "skip",
                    "safe execution disabled for this run"))
            checks.append(_check_error_handling(prober, spec))
        else:
            reason = ("fixture-only run" if fixture_only
                      else "binary absent; probes not attempted")
            for name in ("version_probe", "supported_args",
                         "safe_local_lab_execution", "error_handling"):
                checks.append(CheckResult(name, "skip", reason))
    else:
        checks.append(CheckResult(
            "availability", "fail",
            f"malformed adapter spec: kind={kind!r}"))
        limitations.append("adapter spec is malformed")

    status = _derive_status(kind, checks, evidence_source, binary_path)
    if status is VerificationStatus.FIXTURE_TESTED and \
            kind == "external" and binary_path and \
            evidence_source == "real":
        skipped = [c.name for c in checks if c.status == "skip"]
        failed = [c.name for c in checks if c.status == "fail"]
        if skipped or failed:
            limitations.append(
                "binary present but not real-binary-verified: "
                + ", ".join(f"{n} skipped" for n in skipped)
                + (", " if skipped and failed else "")
                + ", ".join(f"{n} failed" for n in failed))

    return VerificationRecord(
        tool=str(getattr(spec, "name", "") or "(unknown)"),
        kind=kind, category=str(getattr(spec, "category", "") or ""),
        binary=getattr(spec, "binary", None),
        binary_path=binary_path if kind == "external" else None,
        binary_sha256=(_sha256_file(binary_path)
                       if kind == "external" and binary_path
                       and os.path.isfile(str(binary_path)) else None),
        version=version, status=status, checks=checks,
        limitations=limitations, evidence_source=evidence_source,
        environment={
            "platform": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
        },
        duration=time.monotonic() - started,
    )


def verify_tools(registry, tools=None, category=None, executor=None,
                 runner=None, binary_overrides=None, timeout=5.0,
                 fixture_only=False, safe_execution=True, workers=8,
                 records_path=None, fixture_dir=None) -> list:
    """Verify selected tools; returns records in registry order.

    ``tools``/``category`` filter the registry. ``runner`` and
    ``binary_overrides`` exist for tests with fake binaries and cap
    every affected record at fixture-tested. When ``records_path`` is
    given, records are appended to that :class:`VerificationStore`.
    """
    adapters = list(registry.all()) if hasattr(registry, "all") \
        else list(registry)
    if tools:
        wanted = set(tools)
        adapters = [a for a in adapters
                    if getattr(getattr(a, "spec", a), "name", None)
                    in wanted]
        found = {getattr(getattr(a, "spec", a), "name", None)
                 for a in adapters}
        missing = wanted - found
        if missing:
            raise ValueError(
                f"unknown tool(s): {', '.join(sorted(missing))}")
    if category:
        adapters = [a for a in adapters
                    if getattr(getattr(a, "spec", a), "category", None)
                    == category]
    overrides = dict(binary_overrides or {})
    lab = _Lab(fixture_dir=fixture_dir, standard_dns=any(
        getattr(getattr(a, "spec", a), "name", "") == "dig"
        for a in adapters)).start()
    try:
        def _one(adapter):
            spec = getattr(adapter, "spec", adapter)
            override = overrides.get(spec.name) or \
                overrides.get(getattr(spec, "binary", None))
            return verify_tool(
                adapter, lab=lab, executor=executor, runner=runner,
                binary_override=override, timeout=timeout,
                fixture_only=fixture_only,
                safe_execution=safe_execution)

        if workers and workers > 1 and len(adapters) > 1:
            with ThreadPoolExecutor(max_workers=int(workers)) as pool:
                records = list(pool.map(_one, adapters))
        else:
            records = [_one(a) for a in adapters]
    finally:
        lab.close()
    if records_path:
        VerificationStore(records_path).save(records)
    return records


# ---------------------------------------------------------------------------
# Matrix rendering
# ---------------------------------------------------------------------------

def _md_cell(text) -> str:
    return str(text if text is not None else "-").replace("|", "\\|") \
        .replace("\n", " ")


def render_verification_matrix(registry, records, generated_at=None) -> str:
    """Render docs/VERIFICATION-MATRIX.md from registry + latest records.

    Tools without a record are shown as Implemented (registered, not
    yet verified) -- never upgraded by implication.
    """
    adapters = list(registry.all()) if hasattr(registry, "all") \
        else list(registry)
    latest = {}
    for record in records or []:
        if isinstance(record, dict):
            record = VerificationRecord.from_dict(record)
        current = latest.get(record.tool)
        if current is None or record.checked_at >= current.checked_at:
            latest[record.tool] = record
    rows = []
    for adapter in adapters:
        spec = getattr(adapter, "spec", adapter)
        record = latest.get(spec.name)
        if record is None:
            record = VerificationRecord(
                tool=spec.name, kind=spec.kind,
                category=getattr(spec, "category", ""),
                binary=getattr(spec, "binary", None),
                status=VerificationStatus.IMPLEMENTED,
                limitations=["no verification record yet; run "
                             "`sentinel verify-tools`"])
        rows.append(record)
    summary = summarise_records(rows)
    generated = generated_at or datetime.now(timezone.utc).isoformat()
    lines = [
        "# N0PERM SENTINEL tool verification matrix",
        "",
        f"Generated: {generated} by `sentinel verify-tools` "
        "(registry + persisted verification records). Regenerate "
        "rather than editing by hand.",
        "",
        "## Status definitions (honest ceilings)",
        "",
        "- **Implemented** - adapter registered; fixture checks did "
        "not all pass or have not run.",
        "- **Fixture-tested** - input validation, argv construction "
        "and parser fixtures pass. This is the ceiling when the real "
        "binary is absent, and for any mock/fake-binary evidence.",
        "- **Real-binary-verified** - real binary resolved on the "
        "verification machine (path + SHA-256 in the record), "
        "version/usage probe answered, supported-args probing did "
        "not fail, and a safe local-lab execution probe (localhost "
        "fixtures only) completed and parsed. For built-ins this "
        "tier means the real built-in code ran against the "
        "localhost/fixture lab.",
        "",
        "There is no production-verified status: a local-lab probe "
        "does not prove behaviour against production targets. "
        "Absent binaries are never labelled real-binary-verified.",
        "",
        "## Summary",
        "",
        f"- Tools: {summary['total']} "
        f"({summary['builtin']} built-in, {summary['external']} external)",
        f"- Implemented: {summary['implemented']}",
        f"- Fixture-tested: {summary['fixture-tested']}",
        f"- Real-binary-verified: {summary['real-binary-verified']}",
        f"- External binaries present on verification machine: "
        f"{summary['binary_present']}; absent: "
        f"{summary['binary_absent']}",
        "",
        "## Tools",
        "",
        "| Tool | Kind | Category | Binary | Binary path | Version | "
        "Status | Checks (pass/fail/warn/skip) | Limitations |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for record in sorted(rows, key=lambda r: (r.category, r.tool)):
        counts = {"pass": 0, "fail": 0, "warn": 0, "skip": 0}
        for check in record.checks:
            counts[check.status] = counts.get(check.status, 0) + 1
        check_summary = (f"{counts['pass']}/{counts['fail']}/"
                         f"{counts['warn']}/{counts['skip']}")
        failed = [f"{c.name}: {c.detail}" for c in record.checks
                  if c.status == "fail"]
        limitations = "; ".join(list(record.limitations) + failed) or "-"
        lines.append(
            f"| {_md_cell(record.tool)} | {_md_cell(record.kind)} | "
            f"{_md_cell(record.category)} | {_md_cell(record.binary)} | "
            f"{_md_cell(record.binary_path)} | "
            f"{_md_cell(record.version)} | "
            f"{_md_cell(record.status.label)} | {check_summary} | "
            f"{_md_cell(limitations)} |")
    lines += [
        "",
        "## How to raise a tool's status",
        "",
        "Install the real binary, then run:",
        "",
        "```bash",
        "sentinel verify-tools --tool <name> "
        "--records docs/verification-records.json "
        "--matrix docs/VERIFICATION-MATRIX.md",
        "```",
        "",
        "Tools whose safe local-lab probe is skipped (intrusive, "
        "cloud-credential, OSINT-source or database-downloading "
        "tools) stay fixture-tested until a curated harmless probe "
        "exists; the record states the reason.",
        "",
    ]
    return "\n".join(lines)
