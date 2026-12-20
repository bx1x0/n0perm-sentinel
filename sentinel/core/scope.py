"""Engagement scope: default-deny target authorization.

A target is allowed only if it explicitly matches a configured domain,
wildcard domain, IP, or CIDR, or if it is a loopback target and
``allow_localhost`` is set. Anything malformed is denied.

This generalizes to *authorization subjects*: besides domains/IPs/
CIDRs an engagement may declare ``urls``, ``api_endpoints``,
``cloud_accounts``, ``cloud_projects``, ``organizations``,
``usernames``, ``emails``, ``repositories``, ``interfaces`` and
``local_artifacts``. ``allows_subject(type, value)`` checks one concrete
subject against the matching field (see ``sentinel.core.subjects`` for
how tools declare which subject they act on). Legacy scope files with
only domains/ips/cidrs keep working unchanged; subject fields default
to empty, which denies those subject types (fail closed, no fallback).
"""
from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from urllib.parse import urlparse

_URL_SCHEMES = {"http", "https", "ws", "wss", "ftp"}
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

#: Subject type -> engagement/scope-file field holding its entries.
#: ``domain``/``ip``/``cidr`` map to the legacy fields.
SUBJECT_FIELDS = {
    "domain": "domains",
    "ip": "ips",
    "cidr": "cidrs",
    "url": "urls",
    "api_endpoint": "api_endpoints",
    "cloud_account": "cloud_accounts",
    "cloud_project": "cloud_projects",
    "organization": "organizations",
    "username": "usernames",
    "email": "emails",
    "repository": "repositories",
    "interface": "interfaces",
    "local_artifact": "local_artifacts",
}
#: Non-legacy subject fields, in scope-file order.
SUBJECT_LIST_FIELDS = (
    "urls", "api_endpoints", "cloud_accounts", "cloud_projects",
    "organizations", "usernames", "emails", "repositories",
    "interfaces", "local_artifacts",
)


class ScopeError(Exception):
    """Raised when a target is outside the authorized scope."""


def _normalize_hostname(host: str) -> str | None:
    """Lowercase, strip one trailing dot, IDNA-encode. None if malformed."""
    if not host or len(host) > 254:
        return None
    host = host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or host.startswith(".") or ".." in host:
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    if len(host) > 253:
        return None
    for label in host.split("."):
        if not label or len(label) > 63 or not _LABEL_RE.match(label):
            return None
    return host


def _parse_ip(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _unwrap_mapped(ip):
    """Unwrap IPv4-mapped IPv6 (::ffff:127.0.0.1) so loopback checks apply."""
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def _extract_host(target: str) -> str | None:
    """Extract the hostname/IP literal from a URL, host, or host:port.

    Returns None for anything malformed. The returned value is the real
    host a connection would go to (userinfo tricks resolve to the host
    after the '@', never the part before it).
    """
    if not isinstance(target, str):
        return None
    t = target.strip()
    if not t:
        return None
    # Whitespace/control/backslash anywhere is malformed (backslash is a
    # path separator to browsers, so it must never smuggle a host past us).
    if any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in t):
        return None

    if "://" in t:
        try:
            parsed = urlparse(t)
        except ValueError:
            return None
        if parsed.scheme.lower() not in _URL_SCHEMES:
            return None
        try:
            host = parsed.hostname
            port = parsed.port  # raises ValueError on out-of-range port
        except ValueError:
            return None
        if not host:
            return None
        if port is not None and not (1 <= port <= 65535):
            return None
        return host

    if t.startswith("//"):
        # Scheme-relative URL: parse as one so the host is unambiguous.
        return _extract_host("http:" + t)

    # Bare form: host, host:port, host/path, IP, [IPv6], [IPv6]:port.
    # '@' or '#' here would be userinfo/fragment smuggling, not a host.
    if "@" in t or "#" in t or "?" in t:
        return None
    authority = t.split("/", 1)[0]
    if not authority:
        return None

    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        host = authority[1:end]
        rest = authority[end + 1:]
        if rest:
            if not rest.startswith(":") or not _valid_port(rest[1:]):
                return None
        return host if _parse_ip(host) is not None else None

    if authority.count(":") >= 2:
        # Bare IPv6 literal (no port; that form must be bracketed).
        return authority if _parse_ip(authority) is not None else None

    if ":" in authority:
        host, _, port = authority.rpartition(":")
        if not host or not _valid_port(port):
            return None
        return host
    return authority


def _valid_port(text: str) -> bool:
    return text.isdigit() and 1 <= int(text) <= 65535


def _normalize_repository(value: str) -> str:
    """Canonical repository/image reference for exact matching."""
    text = str(value or "").strip()
    if "://" in text:
        parsed = urlparse(text)
        text = (parsed.netloc + parsed.path) if parsed.netloc else parsed.path
    text = text.strip().strip("/")
    if text.lower().endswith(".git"):
        text = text[:-4]
    return text.lower()


def _normalize_url_entry(value) -> str | None:
    """Canonical declared URL/endpoint prefix, or None if malformed."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if any(c.isspace() or ord(c) < 0x20 for c in text):
        return None
    if "://" not in text:
        text = "https://" + text
    try:
        parsed = urlparse(text)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() not in _URL_SCHEMES or not host:
        return None
    if parsed.username or parsed.password:
        return None
    authority = host.lower()
    if ":" in authority and not authority.startswith("["):
        authority = f"[{authority}]"
    if port is not None:
        authority += f":{port}"
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{authority}{path}"


class Scope:
    """Default-deny authorization scope for one engagement."""

    def __init__(self, domains=None, ips=None, cidrs=None,
                 allow_localhost: bool = False, engagement: str = "",
                 urls=None, api_endpoints=None, cloud_accounts=None,
                 cloud_projects=None, organizations=None, usernames=None,
                 emails=None, repositories=None, interfaces=None,
                 local_artifacts=None, rate_limits=None):
        self.engagement = str(engagement or "")
        self.allow_localhost = bool(allow_localhost)
        self._exact_domains: set[str] = set()
        self._wildcard_apexes: set[str] = set()
        self._ips: set = set()
        self._networks: list = []
        # Normalized entries as configured, for to_dict().
        self._domain_entries: list[str] = []
        self._ip_entries: list[str] = []
        self._cidr_entries: list[str] = []
        # Subject entries: field -> [entries as declared/normalized]
        self._subjects: dict[str, list[str]] = {
            field_name: [] for field_name in SUBJECT_LIST_FIELDS}
        # Optional per-engagement rate-limit config (validated by
        # sentinel.core.ratelimit when a service is built from it).
        if rate_limits is not None and not isinstance(rate_limits, dict):
            raise ValueError("rate_limits in scope must be an object")
        self.rate_limits = dict(rate_limits) if rate_limits else None

        for entry in domains or []:
            self._add_domain(entry)
        for entry in ips or []:
            self._add_ip(entry)
        for entry in cidrs or []:
            self._add_cidr(entry)
        declared = {
            "urls": urls, "api_endpoints": api_endpoints,
            "cloud_accounts": cloud_accounts,
            "cloud_projects": cloud_projects,
            "organizations": organizations, "usernames": usernames,
            "emails": emails, "repositories": repositories,
            "interfaces": interfaces, "local_artifacts": local_artifacts,
        }
        for field_name, entries in declared.items():
            for entry in entries or []:
                self._add_subject_entry(field_name, entry)

    # -- construction -----------------------------------------------------

    def _add_domain(self, entry) -> None:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(f"invalid domain in scope: {entry!r}")
        text = entry.strip()
        wildcard = text.startswith("*.")
        bare = text[2:] if wildcard else text
        if "*" in bare:
            raise ValueError(f"invalid domain in scope: {entry!r}")
        ip = _parse_ip(bare.strip("[]"))
        if ip is not None and not wildcard:
            # An IP listed under domains is treated as an exact IP entry.
            self._ips.add(_unwrap_mapped(ip))
            self._domain_entries.append(str(ip))
            return
        host = _normalize_hostname(bare)
        if host is None:
            raise ValueError(f"invalid domain in scope: {entry!r}")
        if wildcard:
            self._wildcard_apexes.add(host)
            self._domain_entries.append("*." + host)
        else:
            self._exact_domains.add(host)
            self._domain_entries.append(host)

    def _add_ip(self, entry) -> None:
        ip = _parse_ip(str(entry).strip().strip("[]")) if entry is not None else None
        if ip is None:
            raise ValueError(f"invalid IP in scope: {entry!r}")
        self._ips.add(_unwrap_mapped(ip))
        self._ip_entries.append(str(ip))

    def _add_cidr(self, entry) -> None:
        try:
            network = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            raise ValueError(f"invalid CIDR in scope: {entry!r}") from None
        self._networks.append(network)
        self._cidr_entries.append(str(network))

    def _add_subject_entry(self, field_name: str, entry) -> str:
        """Validate + store one subject entry; returns normalized form."""
        if field_name not in self._subjects:
            raise ValueError(f"unknown subject field: {field_name!r}")
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(
                f"invalid {field_name} entry in scope: {entry!r}")
        text = entry.strip()
        if len(text) > 1024 or any(ord(c) < 0x20 for c in text):
            raise ValueError(
                f"invalid {field_name} entry in scope: {entry!r}")
        if field_name in ("urls", "api_endpoints"):
            normalized = _normalize_url_entry(text)
            if normalized is None:
                raise ValueError(
                    f"invalid {field_name} entry in scope: {entry!r}")
            text = normalized
        elif field_name == "emails":
            if not _EMAIL_RE.match(text):
                raise ValueError(f"invalid emails entry in scope: {entry!r}")
            text = text.lower()
        elif field_name == "repositories":
            if any(c.isspace() for c in text):
                raise ValueError(
                    f"invalid repositories entry in scope: {entry!r}")
            # Keep a trailing "/" as an explicit prefix declaration.
            prefix = text.endswith("/")
            text = _normalize_repository(text)
            if not text:
                raise ValueError(
                    f"invalid repositories entry in scope: {entry!r}")
            if prefix:
                text += "/"
        elif field_name == "local_artifacts":
            if text in ("*", "**"):
                raise ValueError(
                    "local_artifacts must name a path or artifact, "
                    "not a wildcard")
        elif field_name == "organizations":
            pass  # organization names may contain spaces
        else:  # cloud ids, usernames, interfaces: single tokens
            if any(c.isspace() for c in text):
                raise ValueError(
                    f"invalid {field_name} entry in scope: {entry!r}")
        if text not in self._subjects[field_name]:
            self._subjects[field_name].append(text)
        return text

    def add_subjects(self, **fields) -> dict:
        """Add subject entries (field -> iterable); returns what was new."""
        added: dict[str, list[str]] = {}
        for field_name, entries in fields.items():
            if field_name not in self._subjects:
                raise ValueError(f"unknown subject field: {field_name!r}")
            for entry in entries or []:
                before = list(self._subjects[field_name])
                normalized = self._add_subject_entry(field_name, entry)
                if normalized not in before:
                    added.setdefault(field_name, []).append(normalized)
        return added

    def subject_entries(self) -> dict:
        """Declared subject entries by field (legacy fields included)."""
        entries = {
            "domains": list(self._domain_entries),
            "ips": list(self._ip_entries),
            "cidrs": list(self._cidr_entries),
        }
        for field_name in SUBJECT_LIST_FIELDS:
            entries[field_name] = list(self._subjects[field_name])
        return entries

    # -- checks -----------------------------------------------------------

    def allows(self, target: str) -> bool:
        """True only if target is explicitly in scope. Never raises."""
        try:
            # A CIDR target must fit entirely inside a declared CIDR;
            # checking only its base address would authorize the range
            # beyond the engagement boundary.
            if isinstance(target, str) and "://" not in target:
                text = target.strip()
                head, sep, _ = text.partition("/")
                if sep and _parse_ip(head.strip("[]")) is not None:
                    return self._allows_network(text)
            host = _extract_host(target)
            if host is None:
                return False

            ip = _parse_ip(host)
            if ip is not None:
                return self._allows_ip(_unwrap_mapped(ip))

            hostname = _normalize_hostname(host)
            if hostname is None:
                return False

            if hostname == "localhost" or hostname.endswith(".localhost"):
                if self.allow_localhost:
                    return True
                # Fall through: an explicit domain entry may still allow it.

            if hostname in self._exact_domains:
                return True
            for apex in self._wildcard_apexes:
                if hostname == apex or hostname.endswith("." + apex):
                    return True
            return False
        except Exception:
            return False

    def _allows_ip(self, ip) -> bool:
        if ip in self._ips:
            return True
        for network in self._networks:
            if ip.version == network.version and ip in network:
                return True
        if (ip.is_loopback or ip.is_unspecified) and self.allow_localhost:
            return True
        return False

    def _allows_network(self, value: str) -> bool:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            return False
        if "/" not in value:
            return False
        for declared in self._networks:
            if network.version == declared.version \
                    and network.subnet_of(declared):
                return True
        # A single-address network may match an exact IP / localhost.
        if network.num_addresses == 1:
            return self._allows_ip(_unwrap_mapped(network.network_address))
        return False

    def require(self, target: str) -> None:
        """Raise ScopeError unless target is in scope."""
        if not self.allows(target):
            raise ScopeError(f"out of scope: {target}")

    # -- authorization subjects ---------------------------------------

    def allows_subject(self, subject_type: str, value) -> bool:
        """True only if ``value`` is a declared subject of this type.

        Never raises; malformed values and unknown types are denied.
        An email also matches when its domain is in scope (the
        engagement already authorizes that organization's domain);
        every other type needs an explicit entry in its own field --
        there is no cross-type fallback.
        """
        try:
            return self._allows_subject(str(subject_type).lower(), value)
        except Exception:
            return False

    def _allows_subject(self, subject_type: str, value) -> bool:
        if not isinstance(value, str) or not value.strip():
            return False
        text = value.strip()
        if any(ord(c) < 0x20 for c in text):
            return False

        if subject_type == "domain":
            host = _extract_host(text)
            if host is None or _parse_ip(host) is not None:
                return False
            return self.allows(host)
        if subject_type == "ip":
            host = _extract_host(text)
            ip = _parse_ip(host) if host else None
            return ip is not None and self._allows_ip(_unwrap_mapped(ip))
        if subject_type == "cidr":
            return self._allows_network(text)
        if subject_type in ("url", "api_endpoint"):
            return self._allows_url_subject(subject_type, text)
        if subject_type == "email":
            if not _EMAIL_RE.match(text):
                return False
            lowered = text.lower()
            if lowered in self._subjects["emails"]:
                return True
            return self.allows(lowered.rpartition("@")[2])
        if subject_type == "repository":
            normalized = _normalize_repository(text)
            for declared in self._subjects["repositories"]:
                if declared.endswith("/"):
                    if normalized.startswith(declared):
                        return True
                elif normalized == declared:
                    return True
            return False
        if subject_type == "interface":
            return text in self._subjects["interfaces"]
        if subject_type == "local_artifact":
            return self._allows_local_artifact(text)
        field_name = SUBJECT_FIELDS.get(subject_type)
        if field_name in self._subjects:
            # cloud_account / cloud_project / organization / username:
            # exact identifier match, case-insensitive.
            lowered = text.lower()
            return any(lowered == entry.lower()
                       for entry in self._subjects[field_name])
        return False

    def _allows_url_subject(self, subject_type: str, text: str) -> bool:
        if "://" not in text:
            # Bare host/path form: the host must be in scope.
            host = _extract_host(text)
            return host is not None and self.allows(host)
        try:
            parsed = urlparse(text)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            return False
        if parsed.scheme.lower() not in _URL_SCHEMES or not host:
            return False
        if self.allows(host):
            return True
        # Declared URL/endpoint prefixes authorize exactly that subtree,
        # even when the host itself is not a declared domain.
        fields = ("api_endpoints", "urls") if subject_type == "api_endpoint" \
            else ("urls",)
        candidate = _normalize_url_entry(text)
        if candidate is None:
            return False
        for field_name in fields:
            for declared in self._subjects[field_name]:
                if candidate == declared \
                        or candidate.startswith(declared + "/"):
                    return True
        return False

    def _allows_local_artifact(self, text: str) -> bool:
        declared_entries = self._subjects["local_artifacts"]
        if text in declared_entries:
            return True
        # Path form: the resolved artifact must be the declared path
        # or inside the declared directory. Resolution collapses
        # ``..`` and symlinks on both sides, so neither can escape.
        try:
            candidate = Path(os.path.expanduser(text)).resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        for declared in declared_entries:
            try:
                base = Path(os.path.expanduser(declared)).resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            if candidate == base or base in candidate.parents:
                return True
        return False

    def require_subject(self, subject_type: str, value) -> None:
        """Raise ScopeError unless the subject is declared."""
        if not self.allows_subject(subject_type, value):
            raise ScopeError(
                f"out of scope: {subject_type} subject {value!r} is not "
                f"declared in the engagement")

    def to_dict(self) -> dict:
        data = {
            "engagement": self.engagement,
            "domains": list(self._domain_entries),
            "ips": list(self._ip_entries),
            "cidrs": list(self._cidr_entries),
            "allow_localhost": self.allow_localhost,
        }
        # Subject fields appear only when declared, so legacy scope
        # dicts keep their exact legacy shape.
        for field_name in SUBJECT_LIST_FIELDS:
            if self._subjects[field_name]:
                data[field_name] = list(self._subjects[field_name])
        if self.rate_limits:
            data["rate_limits"] = dict(self.rate_limits)
        return data

    def __repr__(self) -> str:
        return (f"Scope(domains={self._domain_entries!r}, "
                f"ips={self._ip_entries!r}, cidrs={self._cidr_entries!r}, "
                f"allow_localhost={self.allow_localhost!r}, "
                f"engagement={self.engagement!r})")
