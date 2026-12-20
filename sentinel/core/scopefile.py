"""Scope-file discovery and management.

The scope gate stays hard and default-deny; this module only removes
the friction of *creating* the file by hand:

* Discovery: explicit ``--scope`` > ``$SENTINEL_SCOPE_FILE`` >
  ``./scope.json`` > ``~/.sentinel/scope.json``.
* CRUD helpers backing ``sentinel scope init/add/list/remove`` and the
  one-command ``sentinel assess`` flow. Authorization is still an
  explicit human confirmation; nothing here widens scope silently.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
from urllib.parse import urlparse

from sentinel.core.scope import SUBJECT_FIELDS, SUBJECT_LIST_FIELDS, Scope

__all__ = [
    "ScopeFileError",
    "discover_scope_file",
    "default_scope_path",
    "normalize_domain",
    "domain_entries",
    "read_scope_dict",
    "write_scope_dict",
    "init_scope",
    "add_domain",
    "remove_domain",
    "scope_summary",
    "target_in_scope_file",
    "target_subject_entries",
    "ensure_target_subjects",
    "add_subject",
    "remove_subject",
]

ENV_VAR = "SENTINEL_SCOPE_FILE"


class ScopeFileError(ValueError):
    """Scope file missing/invalid, with a human-actionable message."""


def _home(home=None) -> Path:
    return Path(home) if home is not None else Path.home()


def default_scope_path(cwd=None) -> Path:
    """Where a newly created scope file goes: ``./scope.json``."""
    return (Path(cwd) if cwd is not None else Path.cwd()) / "scope.json"


def discover_scope_file(explicit=None, cwd=None, home=None, environ=None):
    """Return the scope file to use, or None if there is none.

    An explicit path is returned as-is (existence is the loader's
    problem, so typos still error clearly). Otherwise the env var,
    ``./scope.json`` and ``~/.sentinel/scope.json`` are checked in
    that order; the first existing file wins.
    """
    if explicit:
        return Path(explicit)
    env = os.environ if environ is None else environ
    env_path = env.get(ENV_VAR)
    if env_path:
        return Path(env_path)
    local = default_scope_path(cwd)
    if local.is_file():
        return local
    user = _home(home) / ".sentinel" / "scope.json"
    if user.is_file():
        return user
    return None


def no_scope_message(target=None) -> str:
    """Friendly, exact-fix error when no scope file can be found."""
    fix_target = target or "example.com"
    return (
        "no scope file found. SENTINEL only tests targets you have "
        "authorized, so it needs a scope file first.\n"
        "Fix (one command, no manual JSON):\n"
        f"  sentinel assess {fix_target}\n"
        "or create the scope only:\n"
        f"  sentinel scope init {fix_target}\n"
        "(looked for ./scope.json and ~/.sentinel/scope.json; "
        "or pass --scope <file>)"
    )


def normalize_domain(text) -> str:
    """Normalize user input (domain, www.domain, URL, IP) to a bare host.

    Raises ScopeFileError on anything that is not a plausible host.
    A leading ``www.`` is stripped so ``assess www.example.com``
    authorizes the apex + wildcard, not just the www host.
    """
    if not isinstance(text, str) or not text.strip():
        raise ScopeFileError(f"invalid target: {text!r}")
    t = text.strip()
    if "://" in t:
        host = urlparse(t).hostname
        if not host:
            raise ScopeFileError(f"invalid target: {text!r}")
        t = host
    else:
        t = t.split("/", 1)[0].split(":", 1)[0]
    t = t.strip().lower().rstrip(".")
    if t.startswith("*."):
        t = t[2:]
    if t.startswith("www."):
        t = t[4:]
    if not t or any(c.isspace() for c in t) or "@" in t:
        raise ScopeFileError(f"invalid target: {text!r}")
    try:
        ip = ipaddress.ip_address(t)
        return str(ip)
    except ValueError:
        pass
    # Validate through Scope itself so we never write a scope file the
    # gate would reject later.
    try:
        Scope(domains=[t])
    except ValueError:
        raise ScopeFileError(f"invalid domain: {text!r}") from None
    if "." not in t:
        raise ScopeFileError(
            f"invalid domain: {text!r} (expected something like example.com)")
    return t


def domain_entries(domain: str) -> list:
    """Scope entries authorizing a domain: apex, wildcard, www."""
    host = normalize_domain(domain)
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        return [host, f"*.{host}", f"www.{host}"]


def read_scope_dict(path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise ScopeFileError(f"scope file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ScopeFileError(f"invalid JSON in scope file {path}: {exc}") from None
    if not isinstance(data, dict):
        raise ScopeFileError(f"scope file {path} must contain a JSON object")
    for key in ("domains", "ips", "cidrs"):
        value = data.setdefault(key, [])
        if not isinstance(value, list):
            raise ScopeFileError(f"scope file {path}: {key!r} must be a list")
    for key in SUBJECT_LIST_FIELDS:
        if key in data and not isinstance(data[key], list):
            raise ScopeFileError(f"scope file {path}: {key!r} must be a list")
    return data


def write_scope_dict(path, data: dict) -> Path:
    path = Path(path)
    # Validate through the real loader semantics before writing,
    # including subject fields and rate_limits config.
    subjects = {field_name: data.get(field_name, [])
                for field_name in SUBJECT_LIST_FIELDS}
    scope = Scope(domains=data.get("domains", []), ips=data.get("ips", []),
                  cidrs=data.get("cidrs", []),
                  allow_localhost=bool(data.get("allow_localhost", False)),
                  engagement=data.get("engagement", ""),
                  rate_limits=data.get("rate_limits"), **subjects)
    if data.get("rate_limits") is not None:
        from sentinel.core.ratelimit import config_from_dict
        config_from_dict(data["rate_limits"])
    # Persist subject entries in normalized form.
    normalized = scope.subject_entries()
    for field_name in SUBJECT_LIST_FIELDS:
        if field_name in data:
            data[field_name] = normalized[field_name]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def init_scope(domain, path=None, cwd=None) -> tuple:
    """Create (or extend) a scope file authorizing ``domain``.

    Returns (path, created). Existing files keep their other entries;
    the domain entries are merged in, never replacing authorization
    the user already declared.
    """
    target_path = Path(path) if path else default_scope_path(cwd)
    created = not target_path.is_file()
    data = {"engagement": "", "domains": [], "ips": [], "cidrs": [],
            "allow_localhost": False} if created else read_scope_dict(target_path)
    _merge_domain(data, domain)
    if not data.get("engagement"):
        data["engagement"] = f"assessment - {normalize_domain(domain)}"
    write_scope_dict(target_path, data)
    return target_path, created


def target_subject_entries(domain) -> dict:
    """Subject entries an assess/init for ``domain`` auto-declares.

    The human already confirmed authorization for this target, so the
    URL/API-endpoint subjects derived from it are declared alongside
    the domain entries -- web/API tools then pass the subject gate
    without hand-editing JSON. Nothing else is inferred: cloud,
    OSINT, interface and local-artifact subjects are never auto-added.
    """
    host = normalize_domain(domain)
    authority = f"[{host}]" if ":" in host else host
    urls = [f"https://{authority}", f"http://{authority}"]
    # Local/source scans during the assessment act on the working
    # directory the operator confirmed from; declare it explicitly
    # (absolute, auditable in the scope file, removable).
    return {"urls": list(urls), "api_endpoints": list(urls),
            "local_artifacts": [str(Path.cwd())]}


def _merge_subjects(data: dict, entries: dict) -> dict:
    added: dict = {}
    for field_name, values in entries.items():
        current = data.setdefault(field_name, [])
        for value in values:
            if value not in current:
                current.append(value)
                added.setdefault(field_name, []).append(value)
    return added


def _merge_domain(data: dict, domain) -> list:
    host = normalize_domain(domain)
    key = "ips" if _is_ip(host) else "domains"
    added = []
    for entry in domain_entries(host):
        if entry not in data[key]:
            data[key].append(entry)
            added.append(entry)
    _merge_subjects(data, target_subject_entries(host))
    return added


def ensure_target_subjects(path, domain) -> dict:
    """Idempotently declare domain + derived subjects in a scope file.

    Used by ``sentinel assess`` when the target is already in scope
    (legacy file without subject fields): returns what was added.
    """
    data = read_scope_dict(path)
    host = normalize_domain(domain)
    before = {k: list(v) for k, v in data.items() if isinstance(v, list)}
    _merge_domain(data, host)
    write_scope_dict(path, data)
    added = {}
    for key, values in data.items():
        if isinstance(values, list):
            new = [v for v in values if v not in before.get(key, [])]
            if new:
                added[key] = new
    return added


def _subject_field(field_or_type) -> str:
    name = str(field_or_type or "").strip().lower()
    if name in SUBJECT_LIST_FIELDS:
        return name
    field_name = SUBJECT_FIELDS.get(name)
    if field_name in SUBJECT_LIST_FIELDS:
        return field_name
    raise ScopeFileError(
        f"unknown subject field/type: {field_or_type!r} "
        f"(fields: {', '.join(SUBJECT_LIST_FIELDS)})")


def add_subject(field_or_type, value, path) -> list:
    """Declare one subject entry in an existing scope file."""
    field_name = _subject_field(field_or_type)
    data = read_scope_dict(path)
    added = _merge_subjects(data, {field_name: [value]})
    write_scope_dict(path, data)
    return added.get(field_name, [])


def remove_subject(field_or_type, value, path) -> list:
    """Remove one subject entry from a scope file."""
    field_name = _subject_field(field_or_type)
    data = read_scope_dict(path)
    removed = []
    for entry in list(data.get(field_name, [])):
        if entry == value:
            data[field_name].remove(entry)
            removed.append(entry)
    write_scope_dict(path, data)
    return removed


def add_domain(domain, path) -> list:
    """Add a domain (apex+wildcard+www) to an existing scope file."""
    data = read_scope_dict(path)
    added = _merge_domain(data, domain)
    write_scope_dict(path, data)
    return added


def remove_domain(domain, path) -> list:
    """Remove a domain and its wildcard/www entries. Returns removed."""
    host = normalize_domain(domain)
    data = read_scope_dict(path)
    removed = []
    for key in ("domains", "ips"):
        for entry in list(data[key]):
            bare = entry[2:] if isinstance(entry, str) and entry.startswith("*.") else entry
            bare = bare[4:] if isinstance(bare, str) and bare.startswith("www.") else bare
            if bare == host:
                data[key].remove(entry)
                removed.append(entry)
    write_scope_dict(path, data)
    return removed


def scope_summary(path) -> dict:
    data = read_scope_dict(path)
    summary = {
        "path": str(path),
        "engagement": data.get("engagement", ""),
        "domains": list(data.get("domains", [])),
        "ips": list(data.get("ips", [])),
        "cidrs": list(data.get("cidrs", [])),
        "allow_localhost": bool(data.get("allow_localhost", False)),
        "subjects": {field_name: list(data[field_name])
                     for field_name in SUBJECT_LIST_FIELDS
                     if data.get(field_name)},
    }
    if data.get("rate_limits"):
        summary["rate_limits"] = data["rate_limits"]
    return summary


def target_in_scope_file(path, target) -> bool:
    from sentinel.core.config import load_scope_file
    try:
        return load_scope_file(path).allows(target)
    except Exception:
        return False
