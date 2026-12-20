"""Registry health check: installed? version? usable?

Backs the planned ``sentinel health`` CLI command. For every adapter in
a registry it reports one status:

* ``ok``       -- builtin (always ok), or external binary present and
  its version (when parseable) meets the minimum below.
* ``missing``  -- external binary not found on PATH.
* ``broken``   -- binary present but every version probe failed, timed
  out, or the adapter spec itself is malformed.
* ``outdated`` -- binary present, version parsed, below the documented
  minimum for that tool.

Version probing runs ``<binary> --version``, then ``-version``, then
``version`` (first parseable answer wins) through the Executor with a
short timeout -- argv only, never a shell, no network. Both the
executor and a bare ``runner(argv, timeout)`` callable are injectable
for tests. Results are cached per binary within one report, so tools
sharing a binary are probed once.

Minimum versions are conservative floors (oldest release line whose
output format the parsers were written against), keyed by tool name
with binary name as fallback. Tools not in the table have no floor:
any parseable version, or even an unparseable-but-successful probe,
counts as ``ok`` with ``version: None`` when unknown.
"""
from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone

__all__ = [
    "MIN_VERSIONS",
    "VERSION_ARGS",
    "parse_version",
    "compare_versions",
    "health_report",
    "format_health_report",
]

VERSION_ARGS = ("--version", "-version", "version")
DEFAULT_TIMEOUT = 5.0
_MAX_TIMEOUT = 30.0

# Conservative minimum versions (tool name -> version tuple).
MIN_VERSIONS = {
    "nmap": (7, 0),
    "masscan": (1, 3),
    "rustscan": (2, 0),
    "subfinder": (2, 0),
    "amass": (4, 0),
    "httpx": (1, 0),
    "nuclei": (3, 0),
    "nikto": (2, 1),
    "gobuster": (3, 0),
    "ffuf": (2, 0),
    "feroxbuster": (2, 0),
    "sqlmap": (1, 7),
    "wpscan": (3, 8),
    "hydra": (9, 0),
    "john": (1, 9),
    "hashcat": (6, 0),
    "trivy": (0, 50),
    "prowler": (4, 0),
    "checkov": (3, 0),
    "testssl": (3, 2),
    "sslyze": (5, 0),
    "netexec": (1, 0),
    "enum4linux-ng": (1, 0),
}

_VERSION_RE = re.compile(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?\b")


def parse_version(text) -> tuple | None:
    """First semver-ish version in ``text`` as an int tuple, or None.

    Lines mentioning "version" are searched first (banners often carry
    dates/IPs before the real version); otherwise the first
    ``N.N[.N]`` token in the text wins.
    """
    if not text:
        return None
    text = str(text)
    lines = text.splitlines() or [text]
    ordered = [ln for ln in lines if "version" in ln.lower()] + lines
    for line in ordered:
        match = _VERSION_RE.search(line)
        if match:
            return tuple(int(g) for g in match.groups() if g is not None)
    return None


def compare_versions(left, right) -> int:
    """-1/0/1 comparing version tuples of possibly different lengths."""
    width = max(len(left), len(right))
    a = tuple(left) + (0,) * (width - len(left))
    b = tuple(right) + (0,) * (width - len(right))
    return (a > b) - (a < b)


def _format_version(version) -> str | None:
    return ".".join(str(part) for part in version) if version else None


def _spec_of(entry):
    spec = getattr(entry, "spec", None)
    if spec is not None:
        return spec
    return entry  # a bare spec or dict


def _field(spec, name, default=None):
    if isinstance(spec, dict):
        return spec.get(name, default)
    return getattr(spec, name, default)


def _entries(registry) -> list:
    if registry is None:
        return []
    all_method = getattr(registry, "all", None)
    if callable(all_method):
        return list(all_method())
    return list(registry)  # iterable of adapters/specs/dicts


def _is_ping(binary) -> bool:
    base = os.path.basename(str(binary)).lower()
    return base in ("ping", "ping.exe")


def _probe_ping(binary, run):
    """Platform-aware ping probe.

    Windows ping.exe has no --version (exits 1); Linux iputils ping
    has no usable --version either. Presence + usage output is proof
    the binary works; version is reported as unknown.
    """
    # No-args prints usage on Windows and Linux; -h is the fallback.
    for argv in ([binary], [binary, "-h"]):
        try:
            result = run(argv)
        except Exception as exc:
            if type(exc).__name__ == "CapabilityError" or \
                    isinstance(exc, (FileNotFoundError, NotADirectoryError)):
                return "missing", None, f"binary not found: {binary}"
            continue
        stdout, stderr, returncode, timed_out = _unpack(result)
        if timed_out:
            return "broken", None, "ping probe timed out"
        text = f"{stdout}\n{stderr}".lower()
        if "usage" in text or "ping" in text or returncode == 0:
            platform = "Windows" if sys.platform.startswith("win") else sys.platform
            return "ok", None, f"ping present ({platform}; no version flag)"
    return "broken", None, "ping present but produced no usage output"


def _probe_binary(binary, executor, runner, timeout):
    """Probe one binary. Returns (status, version_tuple|None, detail).

    Status here is ok/missing/broken; outdated is decided by the caller
    (it depends on the tool's minimum, and binaries can be shared).
    """
    # Availability pre-check when the executor supports it: a missing
    # binary is "missing", never probed.
    if runner is None and executor is not None:
        available = getattr(executor, "available", None)
        if callable(available):
            try:
                if available(binary) is not True:
                    return "missing", None, f"binary not found: {binary}"
            except Exception:
                pass  # fall through to probing; probe errors decide

    def run(argv):
        if runner is not None:
            return runner(argv, timeout)
        return executor.run(argv, timeout=timeout)

    if _is_ping(binary):
        return _probe_ping(binary, run)
    saw_success = False
    last_detail = "no version probe succeeded"
    for arg in VERSION_ARGS:
        try:
            result = run([binary, arg])
        except Exception as exc:
            # CapabilityError / FileNotFoundError mean "not installed"
            # even if the availability pre-check was unavailable.
            if type(exc).__name__ == "CapabilityError" or \
                    isinstance(exc, (FileNotFoundError, NotADirectoryError)):
                return "missing", None, f"binary not found: {binary}"
            last_detail = f"probe {arg} raised {type(exc).__name__}"
            continue
        stdout, stderr, returncode, timed_out = _unpack(result)
        if timed_out:
            return "broken", None, f"version probe timed out ({arg})"
        version = parse_version(stdout) or parse_version(stderr)
        if version is not None:
            # Some tools print their version and still exit non-zero;
            # a parsed version is a working binary either way.
            return "ok", version, f"version from `{binary} {arg}`"
        if returncode == 0:
            saw_success = True
        last_detail = f"probe {arg} exited {returncode} with no version"
    if saw_success:
        return "ok", None, "binary runs; version unknown"
    return "broken", None, last_detail


def _unpack(result):
    """Normalize ExecResult-like / tuple / str runner results."""
    if isinstance(result, str):
        return result, "", 0, False
    if isinstance(result, (tuple, list)):
        values = list(result) + ["", "", 0, False]
        return str(values[0] or ""), str(values[1] or ""), values[2], \
            bool(values[3]) if len(values) > 3 else False
    return (str(getattr(result, "stdout", "") or ""),
            str(getattr(result, "stderr", "") or ""),
            getattr(result, "returncode", None),
            bool(getattr(result, "timed_out", False)))


def health_report(registry, executor=None, timeout: float = DEFAULT_TIMEOUT,
                  runner=None, min_versions=None) -> dict:
    """Health-check every adapter in ``registry``.

    ``registry`` is a Registry (``.all()``) or any iterable of
    adapters/specs/dicts. ``executor`` defaults to a real ``Executor``;
    ``runner(argv, timeout)`` overrides execution entirely (tests).
    Returns ``{"tools": [...], "summary": {...}, "checked_at": iso}``
    where each tool entry is ``{name, kind, binary, installed,
    version, min_version, status, detail}``.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not (0 < timeout <= _MAX_TIMEOUT):
        raise ValueError(f"timeout must be in (0, {_MAX_TIMEOUT}] seconds")
    if executor is None and runner is None:
        from sentinel.core.executor import Executor
        executor = Executor(default_timeout=timeout)
    minimums = dict(MIN_VERSIONS)
    if min_versions:
        minimums.update({str(k).lower(): tuple(v)
                         for k, v in min_versions.items()})

    tools = []
    probe_cache: dict[str, tuple] = {}
    for entry in _entries(registry):
        spec = _spec_of(entry)
        name = str(_field(spec, "name", "") or "")
        kind = str(_field(spec, "kind", "") or "")
        binary = _field(spec, "binary", None)

        if not name or kind not in ("builtin", "external"):
            tools.append({
                "name": name or "(unknown)", "kind": kind or "(unknown)",
                "binary": binary, "installed": False, "version": None,
                "min_version": None, "status": "broken",
                "detail": "malformed adapter spec",
            })
            continue

        if kind == "builtin":
            tools.append({
                "name": name, "kind": kind, "binary": None,
                "installed": True, "version": None, "min_version": None,
                "status": "ok", "detail": "builtin (always available)",
            })
            continue

        if not binary or not isinstance(binary, str):
            tools.append({
                "name": name, "kind": kind, "binary": binary,
                "installed": False, "version": None, "min_version": None,
                "status": "broken",
                "detail": "external adapter without a binary",
            })
            continue

        if binary not in probe_cache:
            probe_cache[binary] = _probe_binary(binary, executor, runner,
                                                float(timeout))
        status, version, detail = probe_cache[binary]
        minimum = minimums.get(name.lower()) or \
            minimums.get(binary.lower())
        if status == "ok" and version is not None and minimum is not None \
                and compare_versions(version, minimum) < 0:
            status = "outdated"
            detail = (f"version {_format_version(version)} below minimum "
                      f"{_format_version(minimum)}")
        tools.append({
            "name": name, "kind": kind, "binary": binary,
            "installed": status != "missing",
            "version": _format_version(version),
            "min_version": _format_version(minimum),
            "status": status, "detail": detail,
        })

    summary = {"total": len(tools), "ok": 0, "missing": 0, "broken": 0,
               "outdated": 0, "builtin": 0, "external": 0}
    for tool in tools:
        summary[tool["status"]] += 1
        if tool["kind"] in ("builtin", "external"):
            summary[tool["kind"]] += 1
    return {
        "tools": tools,
        "summary": summary,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def format_health_report(report: dict) -> str:
    """Plain-text rendering for the ``sentinel health`` CLI command."""
    summary = report.get("summary", {})
    lines = [
        f"tools: {summary.get('total', 0)}  ok: {summary.get('ok', 0)}  "
        f"missing: {summary.get('missing', 0)}  "
        f"broken: {summary.get('broken', 0)}  "
        f"outdated: {summary.get('outdated', 0)}",
    ]
    for tool in report.get("tools", []):
        version = tool.get("version") or "-"
        binary = tool.get("binary") or "-"
        lines.append(
            f"{tool.get('status', '?'):<9} {tool.get('name', '?'):<28} "
            f"{tool.get('kind', '?'):<9} {binary:<24} {version:<10} "
            f"{tool.get('detail', '')}")
    return "\n".join(lines)
