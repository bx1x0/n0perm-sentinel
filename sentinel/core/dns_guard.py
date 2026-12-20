"""DNS-rebinding / SSRF guard for outbound connections.

Scope checks authorize a *hostname*; this module authorizes what that
hostname actually *resolves to*. A public name that resolves (or
re-resolves, TOCTOU-style) to a private, loopback, link-local,
reserved, or cloud-metadata address is blocked unless the engagement
scope explicitly allows that address. Validation is mandatory for
network tools (wired in ``registry.run_tool``); it is no longer opt-in.

Model:

* :func:`validate_host` resolves a host (injectable ``resolver`` for
  tests; the default uses ``socket.getaddrinfo``), validates **every**
  answer, and returns a :class:`PinnedResolution`. Callers should
  connect to a pinned IP (with the original hostname for Host/SNI)
  rather than re-resolving.
* ``resolutions=2`` performs two independent resolutions and requires
  identical answer sets -- a change between them is the rebinding
  signal, even if both sets are public. The registry preflight and
  the built-in HTTP client use two resolutions.
* :func:`verify_pinned` / :func:`recheck` re-resolve just before use
  and fail if the answer set changed at all.
* Mixed answers (one public, one private) are blocked wholesale: a
  client might pick either answer, so the worst answer decides.
* Cloud metadata addresses are blocked even with
  ``allow_private=True``; only an explicit scope entry for that exact
  IP/CIDR (``scope.allows(ip) is True``) permits them. The same
  explicit-scope rule is the only way past the scope check for any
  non-global address. Lab/localhost targets therefore keep working
  when (and only when) they are explicitly in scope
  (``allow_localhost``, an exact IP, or a CIDR).
* Embedded-IPv4 forms are classified by the embedded address:
  IPv4-mapped (``::ffff:127.0.0.1``), IPv4-compatible
  (``::127.0.0.1``), NAT64 well-known prefix
  (``64:ff9b::a9fe:a9fe`` is the metadata address), 6to4 and Teredo.
  Deprecated site-local ``fec0::/10`` is private, never global.
* With a scope configured, a host is authorized when the hostname is
  in scope (its *global* answers are then accepted) or when every
  resolved IP is explicitly in scope. A hostname in scope never
  authorizes a private answer by itself -- that is exactly the
  rebinding attack.

Nothing here opens a connection; the only network activity possible is
the default resolver's DNS lookup, and tests always inject a fake.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

__all__ = [
    "DnsGuardError",
    "PinnedResolution",
    "UrlValidation",
    "METADATA_IPS",
    "classify_ip",
    "is_blocked_ip",
    "default_resolver",
    "extract_host",
    "validate_host",
    "validate_target",
    "check_host",
    "validate_url",
    "verify_pinned",
    "recheck",
]

# Cloud instance-metadata endpoints. Never reachable unless the scope
# explicitly lists the address (an engagement against the metadata
# service itself, deliberately configured).
METADATA_IPS = frozenset({
    "169.254.169.254",   # AWS / GCP / Azure / OpenStack IMDS
    "169.254.170.2",     # AWS ECS task metadata
    "fd00:ec2::254",     # AWS IMDS over IPv6
    "100.100.100.200",   # Alibaba Cloud metadata
    "192.0.0.192",       # Oracle Cloud metadata (legacy)
})

# Categories that allow_private=True may permit. Metadata, multicast,
# unspecified, reserved, documentation and benchmarking space stay
# blocked regardless; only an explicit scope entry permits them.
_PRIVATE_OK_CATEGORIES = frozenset({"private", "loopback", "link_local",
                                    "cgnat"})

# Special-purpose ranges ipaddress lumps into is_private (or, worse,
# is_global for fec0::/10). Named explicitly so evidence is accurate
# and allow_private cannot silently permit them.
_SPECIAL_NETWORKS = tuple(
    (ipaddress.ip_network(cidr), category) for cidr, category in (
        ("192.0.2.0/24", "documentation"),      # TEST-NET-1
        ("198.51.100.0/24", "documentation"),   # TEST-NET-2
        ("203.0.113.0/24", "documentation"),    # TEST-NET-3
        ("2001:db8::/32", "documentation"),
        ("198.18.0.0/15", "benchmarking"),
        ("240.0.0.0/4", "reserved"),            # incl. 255.255.255.255
        ("192.0.0.0/29", "reserved"),           # IPv4 service continuity
        ("192.88.99.0/24", "reserved"),         # 6to4 relay (deprecated)
        ("100::/64", "reserved"),               # discard-only
        ("fec0::/10", "private"),               # site-local (deprecated)
        ("5f00::/16", "reserved"),              # SRv6 SIDs
    )
)

_MAX_ANSWERS = 64
_ZONE_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


class DnsGuardError(Exception):
    """Raised when a host/URL fails DNS-rebinding validation.

    ``kind`` distinguishes *why*: ``malformed``, ``resolution`` (the
    name did not resolve at all), ``blocked`` (an answer is in a
    blocked category), ``scope`` (outside the engagement scope), or
    ``rebinding`` (answers changed between resolutions). Callers may
    tolerate ``resolution`` for pure DNS-query tools; every other
    kind must fail closed.
    """

    def __init__(self, message, kind: str = "blocked"):
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class PinnedResolution:
    """A validated, pinned DNS answer set for one host."""

    host: str
    ips: tuple  # tuple[str, ...], resolver order, de-duplicated
    resolved_at: float = field(default_factory=time.monotonic)

    @property
    def primary_ip(self) -> str:
        return self.ips[0]

    def to_dict(self) -> dict:
        return {"host": self.host, "ips": list(self.ips)}


@dataclass(frozen=True)
class UrlValidation:
    """A validated URL plus its pinned resolution."""

    url: str
    scheme: str
    host: str
    port: int
    pinned: PinnedResolution

    def to_dict(self) -> dict:
        return {"url": self.url, "scheme": self.scheme, "host": self.host,
                "port": self.port, "ips": list(self.pinned.ips)}


def _embedded_ipv4(ip):
    """IPv4 embedded in an IPv6 transition/translation form, or None.

    Covers IPv4-mapped, IPv4-compatible (``::a.b.c.d``, which
    ipaddress reports as *global*), the NAT64 well-known prefix
    ``64:ff9b::/96`` (also reported global), 6to4 and Teredo.
    """
    if ip.version != 6:
        return None
    mapped = ip.ipv4_mapped
    if mapped is not None:
        return mapped
    value = int(ip)
    if value >> 32 == 0 and value > 1:
        # ::a.b.c.d compatible form (:: and ::1 handled by caller
        # categories unspecified/loopback before this matters).
        return ipaddress.IPv4Address(value & 0xFFFFFFFF)
    if value >> 96 == 0x0064FF9B:
        return ipaddress.IPv4Address(value & 0xFFFFFFFF)
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]  # client IPv4
    return None


def _unwrap(ip):
    embedded = _embedded_ipv4(ip)
    return embedded if embedded is not None else ip


def _split_zone(value: str):
    """(address_text, zone_or_None); zone validated, never trusted."""
    text = str(value).strip().strip("[]")
    if "%" in text:
        addr, _, zone = text.partition("%")
        if not zone or not _ZONE_RE.match(zone):
            return text, None
        return addr, zone
    return text, None


def _parse_ip(value):
    addr, _zone = _split_zone(value)
    try:
        return _unwrap(ipaddress.ip_address(addr))
    except ValueError:
        return None


def classify_ip(value) -> str:
    """Category for an IP: global/metadata/loopback/private/... .

    Returns ``"invalid"`` for unparseable input. ``"global"`` is the
    only category reachable without explicit authorization. Embedded
    IPv4 forms are classified by the embedded address, so
    ``::ffff:169.254.169.254`` and ``64:ff9b::a9fe:a9fe`` are both
    ``"metadata"``.
    """
    addr, _zone = _split_zone(value) if value is not None else ("", None)
    try:
        raw = ipaddress.ip_address(addr)
    except ValueError:
        return "invalid"
    ip = _unwrap(raw)
    if str(ip) in METADATA_IPS or str(raw) in METADATA_IPS:
        return "metadata"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    for network, category in _SPECIAL_NETWORKS:
        if ip.version == network.version and ip in network:
            return category
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat"
    if ip.is_global and not ip.is_reserved:
        return "global"
    if ip.is_private:
        return "private"
    return "reserved"


def _scope_allows_ip(scope, ip_text: str) -> bool:
    if scope is None:
        return False
    allows = getattr(scope, "allows", None)
    if not callable(allows):
        return False
    addr, _zone = _split_zone(ip_text)
    try:
        return allows(addr) is True
    except Exception:
        return False


def is_blocked_ip(value, scope=None, allow_private: bool = False):
    """Return ``(blocked, reason)`` for one IP address.

    An IP is allowed when it is global, when the scope explicitly
    allows it, or (for private/loopback/link-local/CGNAT only) when
    ``allow_private`` is set. Metadata IPs ignore ``allow_private``.
    """
    ip = _parse_ip(value)
    if ip is None:
        return True, f"invalid IP address: {value!r}"
    category = classify_ip(value)
    if _scope_allows_ip(scope, str(ip)):
        return False, f"{ip} explicitly in scope"
    if category == "global":
        return False, f"{ip} is global"
    if allow_private and category in _PRIVATE_OK_CATEGORIES:
        return False, f"{ip} is {category} (allow_private)"
    return True, f"{ip} is {category} (blocked)"


def default_resolver(host: str) -> list:
    """Resolve via getaddrinfo; return de-duplicated IP strings.

    This performs a real DNS lookup. Tests must inject a fake resolver
    instead of calling this.
    """
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(str(sockaddr[0]))
    return ips


def extract_host(value) -> str | None:
    """Host part of a URL / host / host:port / [IPv6]:port, or None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(c.isspace() or ord(c) < 0x20 or c == "\\"
                       for c in text):
        return None
    if "://" in text:
        try:
            parsed = urlparse(text)
            host = parsed.hostname
            _ = parsed.port  # raises on out-of-range port
        except ValueError:
            return None
        return host
    if text.startswith("//"):
        return extract_host("http:" + text)
    if "@" in text or "#" in text or "?" in text:
        return None
    authority = text.split("/", 1)[0]
    if not authority:
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        rest = authority[end + 1:]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()
                         and 1 <= int(rest[1:]) <= 65535):
            return None
        host = authority[1:end]
        return host if _parse_ip(host) is not None else None
    if authority.count(":") >= 2:
        return authority if _parse_ip(authority) is not None else None
    if ":" in authority:
        host, _, port = authority.rpartition(":")
        if not host or not port.isdigit() or not (1 <= int(port) <= 65535):
            return None
        return host
    return authority


_extract_host = extract_host


def _normalize_host(host: str) -> str | None:
    host = host.strip().lower().rstrip(".")
    if not host or len(host) > 253 or ".." in host or host.startswith("."):
        return None
    addr, zone = _split_zone(host)
    literal = _parse_ip(host)
    if literal is not None:
        # Preserve a validated zone id for link-local literals; the
        # address itself is normalized (mapped forms unwrapped).
        return str(literal) + (f"%{zone}" if zone else "")
    if zone is not None:
        return None  # zone ids only make sense on IP literals
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    labels = host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return None
    return host


def _resolve_once(normalized: str, resolver) -> list:
    resolve = resolver if resolver is not None else default_resolver
    if not callable(resolve):
        raise DnsGuardError("resolver is not callable", kind="resolution")
    try:
        raw_answers = resolve(normalized)
    except Exception as exc:
        raise DnsGuardError(
            f"resolution failed for {normalized}: "
            f"{type(exc).__name__}", kind="resolution") from None
    if isinstance(raw_answers, (str, bytes)) or raw_answers is None:
        raise DnsGuardError(
            f"resolver returned invalid answers for {normalized}",
            kind="resolution")
    answers = []
    for answer in raw_answers:
        ip = _parse_ip(answer)
        if ip is None:
            raise DnsGuardError(
                f"resolver returned invalid IP for {normalized}: "
                f"{answer!r}", kind="resolution")
        _addr, zone = _split_zone(str(answer))
        text = str(ip) + (f"%{zone}" if zone else "")
        if text not in answers:
            answers.append(text)
        if len(answers) > _MAX_ANSWERS:
            raise DnsGuardError(
                f"too many DNS answers for {normalized} "
                f"(> {_MAX_ANSWERS})", kind="resolution")
    if not answers:
        raise DnsGuardError(f"no DNS answers for {normalized}",
                            kind="resolution")
    return answers


def _validate_answers(normalized, answers, scope, allow_private):
    # Every answer must pass; the worst answer decides (mixed = blocked).
    for ip_text in answers:
        blocked, reason = is_blocked_ip(ip_text, scope=scope,
                                        allow_private=allow_private)
        if blocked:
            raise DnsGuardError(
                f"DNS rebinding guard: {normalized} -> {reason}",
                kind="blocked")
    # Scope authorization: hostname in scope covers its global answers;
    # otherwise every IP must be explicitly in scope. (Non-global IPs
    # already required explicit scope / allow_private above; with
    # allow_private and a scope, the hostname must still be in scope.)
    if scope is not None:
        host_in_scope = _scope_allows_ip(scope, normalized)
        ips_in_scope = all(_scope_allows_ip(scope, ip) for ip in answers)
        if not host_in_scope and not ips_in_scope:
            raise DnsGuardError(
                f"out of scope: {normalized} -> {', '.join(answers)}",
                kind="scope")


def validate_host(host, scope=None, resolver=None,
                  allow_private: bool = False,
                  resolutions: int = 1) -> PinnedResolution:
    """Resolve and validate ``host``; return its pinned answers.

    ``host`` may be a hostname, IP literal, host:port, or URL (the host
    part is extracted). Raises :class:`DnsGuardError` on any failure:
    malformed host, resolution failure/empty answer, any blocked IP in
    the answer set, or (with a scope) a host/IP set outside scope.
    IP literals and localhost names skip the resolver entirely
    (localhost is pinned to 127.0.0.1 and decided by scope).

    With ``resolutions > 1`` the host is resolved that many times
    independently; every answer set is fully validated and all sets
    must be identical, otherwise the change is treated as a DNS
    rebinding attempt. Mandatory callers (registry preflight,
    built-in HTTP) pass ``resolutions=2``.
    """
    raw_host = extract_host(host)
    if raw_host is None:
        raise DnsGuardError(f"malformed host: {host!r}", kind="malformed")
    normalized = _normalize_host(raw_host)
    if normalized is None:
        raise DnsGuardError(f"malformed host: {host!r}", kind="malformed")

    literal = _parse_ip(normalized)
    if literal is not None:
        _addr, zone = _split_zone(normalized)
        answers = [str(literal) + (f"%{zone}" if zone else "")]
        _validate_answers(normalized, answers, scope, allow_private)
        return PinnedResolution(host=normalized, ips=tuple(answers))
    if normalized == "localhost" or normalized.endswith(".localhost"):
        # Never trust DNS for localhost names; pin to loopback and let
        # the category/scope checks decide.
        answers = ["127.0.0.1"]
        _validate_answers(normalized, answers, scope, allow_private)
        return PinnedResolution(host=normalized, ips=tuple(answers))

    try:
        count = max(1, int(resolutions))
    except (TypeError, ValueError):
        count = 1
    first = None
    for attempt in range(count):
        try:
            answers = _resolve_once(normalized, resolver)
        except DnsGuardError:
            if attempt:
                raise DnsGuardError(
                    f"DNS answers changed for {normalized}: resolution "
                    f"{attempt + 1} failed after a successful answer "
                    f"(rebinding?)", kind="rebinding") from None
            raise
        _validate_answers(normalized, answers, scope, allow_private)
        if first is None:
            first = answers
        elif set(answers) != set(first):
            raise DnsGuardError(
                f"DNS answers changed between resolutions for "
                f"{normalized}: {sorted(first)} -> {sorted(answers)} "
                f"(rebinding?)", kind="rebinding")
    return PinnedResolution(host=normalized, ips=tuple(first))


def validate_target(target, scope=None, resolver=None,
                    allow_private: bool = False,
                    resolutions: int = 2) -> PinnedResolution:
    """Validate a tool target: URL, host, host:port, IP, or CIDR.

    A bare CIDR target (e.g. an nmap range) is checked at both ends of
    the range: the network and last addresses must each pass the
    category guard and, with a scope, be explicitly in scope. The
    returned pin carries those two addresses; it is a preflight
    record, not a connection pin for the whole range.
    """
    if isinstance(target, str):
        text = target.strip()
        if "://" not in text and "/" in text:
            authority = text.split("/", 1)[0]
            if _parse_ip(authority.strip("[]")) is not None:
                try:
                    network = ipaddress.ip_network(text, strict=False)
                except ValueError:
                    raise DnsGuardError(
                        f"malformed CIDR target: {target!r}",
                        kind="malformed") from None
                ends = []
                for ip in (network.network_address,
                           network.broadcast_address):
                    unwrapped = _unwrap(ip)
                    if str(unwrapped) not in ends:
                        ends.append(str(unwrapped))
                _validate_answers(str(network), ends, scope,
                                  allow_private)
                if scope is not None and not all(
                        _scope_allows_ip(scope, ip) for ip in ends):
                    raise DnsGuardError(
                        f"out of scope: CIDR {network} extends beyond "
                        f"the engagement scope", kind="scope")
                return PinnedResolution(host=str(network),
                                        ips=tuple(ends))
    return validate_host(target, scope=scope, resolver=resolver,
                         allow_private=allow_private,
                         resolutions=resolutions)


def check_host(host, scope=None, resolver=None, allow_private: bool = False,
               resolutions: int = 1):
    """Non-raising :func:`validate_host`: ``(ok, reason, pinned|None)``."""
    try:
        pinned = validate_host(host, scope=scope, resolver=resolver,
                               allow_private=allow_private,
                               resolutions=resolutions)
    except DnsGuardError as exc:
        return False, str(exc), None
    except Exception as exc:  # fail closed, never raise
        return False, f"dns guard error: {type(exc).__name__}", None
    return True, "ok", pinned


def validate_url(url, scope=None, resolver=None,
                 allowed_schemes=("http", "https"),
                 allow_private: bool = False,
                 resolutions: int = 1) -> UrlValidation:
    """Validate a URL end-to-end (scheme, credentials, host, DNS pin).

    Rejects non-allowlisted schemes, embedded credentials (userinfo is
    a classic host-confusion vector), backslashes/control characters,
    missing hosts and bad ports, then applies :func:`validate_host`.
    Raises :class:`DnsGuardError` on any failure.
    """
    if not isinstance(url, str) or not url.strip():
        raise DnsGuardError(f"malformed URL: {url!r}", kind="malformed")
    text = url.strip()
    if any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in text):
        raise DnsGuardError(f"malformed URL: {url!r}", kind="malformed")
    try:
        parsed = urlparse(text)
        port = parsed.port
    except ValueError:
        raise DnsGuardError(f"malformed URL: {url!r}",
                            kind="malformed") from None
    scheme = parsed.scheme.lower()
    if scheme not in {str(s).lower() for s in allowed_schemes}:
        raise DnsGuardError(f"scheme not allowed: {scheme or '(none)'}",
                            kind="malformed")
    if parsed.username or parsed.password:
        raise DnsGuardError("URLs with embedded credentials are not allowed",
                            kind="malformed")
    if not parsed.hostname:
        raise DnsGuardError(f"URL has no host: {url!r}", kind="malformed")
    if port is not None and not (1 <= port <= 65535):
        raise DnsGuardError(f"invalid port in URL: {url!r}",
                            kind="malformed")
    pinned = validate_host(parsed.hostname, scope=scope, resolver=resolver,
                           allow_private=allow_private,
                           resolutions=resolutions)
    default_port = 443 if scheme == "https" else 80
    return UrlValidation(url=text, scheme=scheme, host=pinned.host,
                         port=port or default_port, pinned=pinned)


def verify_pinned(pinned: PinnedResolution, scope=None, resolver=None,
                  allow_private: bool = False) -> PinnedResolution:
    """Re-resolve a pinned host; raise if answers changed or turned bad.

    Call immediately before connecting. Any difference in the answer
    set -- added, removed, or swapped addresses -- is treated as a
    rebinding attempt (TOCTOU), even if the new set is all-global.
    Returns the fresh (identical) pin on success.
    """
    if not isinstance(pinned, PinnedResolution) or not pinned.ips:
        raise DnsGuardError("invalid pinned resolution", kind="malformed")
    fresh = validate_host(pinned.host, scope=scope, resolver=resolver,
                          allow_private=allow_private)
    if set(fresh.ips) != set(pinned.ips):
        raise DnsGuardError(
            f"DNS answers changed for {pinned.host}: "
            f"{sorted(pinned.ips)} -> {sorted(fresh.ips)} (rebinding?)",
            kind="rebinding")
    return fresh


def recheck(pinned: PinnedResolution, scope=None, resolver=None,
            allow_private: bool = False) -> bool:
    """Non-raising :func:`verify_pinned`: True only if unchanged & valid."""
    try:
        verify_pinned(pinned, scope=scope, resolver=resolver,
                      allow_private=allow_private)
        return True
    except Exception:
        return False
