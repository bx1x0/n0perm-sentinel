"""Built-in web adapters for N0PERM SENTINEL (stdlib only).

Tools: http_probe, security_headers_audit, tls_inspect, cookie_audit,
cors_check, open_redirect_check, directory_discovery, robots_sitemap,
url_analyzer (offline), http_methods_check.

Requests go through http.client directly so duplicate headers
(Set-Cookie) survive and redirects are handled explicitly.

Outbound protection : every request -- including every
redirect hop -- is validated against the engagement scope and the
DNS guard (two resolutions compared, private/loopback/link-local/
reserved/metadata answers blocked unless explicitly in scope), and
the TCP connection is pinned to a validated IP with the original
hostname used for the Host header and TLS SNI. Ordinary requests
enforce TLS certificate + hostname verification. The single
exception is tls_inspect's explicit certificate-inspection mode: if
verification fails it reconnects unverified *only* to retrieve the
certificate, and records the verification failure as evidence; that
connection is never treated as trusted and no HTTP request is sent
over it. No credentials are ever sent.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import http.client
import re
import socket
import ssl
import tempfile
import time
import urllib.parse
import uuid

from sentinel.adapters.base import BuiltinAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.dns_guard import DnsGuardError, validate_host
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_USER_AGENT = "N0PERM-Sentinel/1.0"
_MAX_BODY = 512_000
_PIN_TTL_SECONDS = 120.0


class OutboundBlockedError(OSError):
    """A request/redirect destination failed scope or DNS validation.

    Subclasses OSError so existing adapter error handling catches it;
    ``_unreachable`` turns it into an explicit blocked finding rather
    than a generic unreachable note. ``location`` is set when a
    redirect hop was blocked.
    """

    def __init__(self, reason: str, url: str = "", location: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.url = url
        self.location = location


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def _effective_timeout(ctx, params: dict, default: float = 5.0) -> float:
    try:
        t = float(params.get("timeout", default) or default)
    except (TypeError, ValueError):
        t = default
    ctx_timeout = getattr(ctx, "timeout", None)
    if ctx_timeout:
        t = min(t, float(ctx_timeout))
    return max(0.1, t)


def _normalize_url(value: str) -> str:
    """Accept a bare host or full URL; return an http(s) URL.

    safe_target() rejects characters like '&' that are legitimate in a
    URL query string, so it is applied to the hostname (the part that
    matters for injection) and the scheme/host are validated here.
    """
    v = str(value).strip()
    if not v:
        raise ValueError("target is empty")
    if v.startswith("-"):
        raise ValueError(f"target must not start with '-': {v!r}")
    if "://" not in v:
        v = "https://" + v
    parsed = urllib.parse.urlparse(v)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"target must be an http(s) URL or host: {value!r}")
    safe_target(parsed.hostname)
    return v


def _origin(url: str) -> str:
    p = urllib.parse.urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _pinned_for_host(host: str, ctx=None, scope=None, resolver=None):
    """Validated pin for ``host``, reusing a fresh ctx pin if present.

    The registry preflight stores its pin on ``ctx.dns_pins``; reusing
    it means the connection goes to exactly the addresses that were
    validated there (no re-resolution TOCTOU). A stale or absent pin
    is re-validated here with two compared resolutions. Raises
    OutboundBlockedError on any guard failure.
    """
    eff_scope = scope if scope is not None else getattr(ctx, "scope", None)
    eff_resolver = (resolver if resolver is not None
                    else getattr(ctx, "dns_resolver", None))
    pins = getattr(ctx, "dns_pins", None) if ctx is not None else None
    if scope is None and resolver is None and isinstance(pins, dict):
        cached = pins.get(str(host).strip().lower().rstrip(".").strip("[]"))
        if cached is not None and getattr(cached, "ips", None) and \
                time.monotonic() - cached.resolved_at < _PIN_TTL_SECONDS:
            return cached
    try:
        pinned = validate_host(host, scope=eff_scope,
                               resolver=eff_resolver, resolutions=2)
    except DnsGuardError as exc:
        raise OutboundBlockedError(f"dns guard: {exc}") from None
    if isinstance(pins, dict):
        pins[pinned.host] = pinned
    return pinned


def _connect_pinned(pinned, port: int, timeout: float, use_tls: bool,
                    server_hostname: str, tls_context=None):
    """Connect to a pinned IP (never re-resolve the hostname).

    Tries each validated address in order. For TLS, SNI and hostname
    verification use ``server_hostname`` (the original host), not the
    IP. The default context verifies certificates; an explicit
    ``tls_context`` is only for tls_inspect's inspection mode.
    """
    last_exc: Exception | None = None
    for ip in pinned.ips:
        raw = None
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            if use_tls:
                context = tls_context or ssl.create_default_context()
                return context.wrap_socket(raw,
                                           server_hostname=server_hostname)
            return raw
        except (OSError, ssl.SSLError) as exc:
            last_exc = exc
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
    assert last_exc is not None  # pinned.ips is never empty
    raise last_exc


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pinned IP, Host header = hostname."""

    def __init__(self, host, port, pinned, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pinned = pinned

    def connect(self):
        self.sock = _connect_pinned(self._pinned, self.port, self.timeout,
                                    use_tls=False,
                                    server_hostname=self.host)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP; SNI/verify = hostname.

    The context is the verifying default context: certificate chain
    and hostname verification are enforced for ordinary requests.
    """

    def __init__(self, host, port, pinned, timeout):
        super().__init__(host, port, timeout=timeout,
                         context=ssl.create_default_context())
        self._pinned = pinned

    def connect(self):
        self.sock = _connect_pinned(self._pinned, self.port, self.timeout,
                                    use_tls=True,
                                    server_hostname=self.host,
                                    tls_context=self._context)


def _validate_outbound_url(url: str, ctx=None, scope=None, resolver=None):
    """Validate scheme/credentials/host and return (parsed, pinned)."""
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError:
        raise OutboundBlockedError(f"malformed URL: {url!r}",
                                   url=url) from None
    if parsed.scheme not in ("http", "https"):
        raise OutboundBlockedError(
            f"scheme not allowed: {parsed.scheme or '(none)'}", url=url)
    if parsed.username or parsed.password:
        raise OutboundBlockedError(
            "URLs with embedded credentials are not allowed", url=url)
    if not parsed.hostname:
        raise OutboundBlockedError(f"URL has no host: {url!r}", url=url)
    if port is not None and not (1 <= port <= 65535):
        raise OutboundBlockedError(f"invalid port in URL: {url!r}", url=url)
    try:
        pinned = _pinned_for_host(parsed.hostname, ctx=ctx, scope=scope,
                                  resolver=resolver)
    except OutboundBlockedError as exc:
        exc.url = url
        raise
    return parsed, pinned


def _http_request(url: str, method: str = "GET", headers: dict | None = None,
                  timeout: float = 5.0, body: bytes | None = None,
                  ctx=None, scope=None, resolver=None) -> dict:
    """One HTTP request, no redirect following.

    The destination is scope/DNS-validated and the connection pinned
    to a validated IP (Host/SNI keep the original hostname); HTTPS
    certificate and hostname verification are enforced.

    Returns {status, reason, headers: [(k, v)], body: bytes, url,
    pinned_ips}. Raises OutboundBlockedError (guard refusal),
    OSError / ssl.SSLError / http.client.HTTPException on failure.
    """
    parsed, pinned = _validate_outbound_url(url, ctx=ctx, scope=scope,
                                            resolver=resolver)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    hdrs = {"User-Agent": _USER_AGENT, "Accept": "*/*", "Connection": "close"}
    if headers:
        hdrs.update(headers)
    if parsed.scheme == "https":
        conn = _PinnedHTTPSConnection(host, port, pinned, timeout)
    else:
        conn = _PinnedHTTPConnection(host, port, pinned, timeout)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read(_MAX_BODY + 1)[:_MAX_BODY]
        return {
            "status": resp.status,
            "reason": resp.reason,
            "headers": resp.getheaders(),
            "body": data,
            "url": url,
            "pinned_ips": list(pinned.ips),
        }
    finally:
        conn.close()


def _fetch_following(url: str, timeout: float, max_redirects: int = 5,
                     headers: dict | None = None, ctx=None, scope=None,
                     resolver=None) -> tuple[dict, list]:
    """GET following redirects. Returns (final_response, chain).

    chain entries: (url, status, location_or_None). Every redirect
    hop is re-validated against scope + DNS guard before it is
    followed; a hop to a private/metadata/out-of-scope destination
    (or a non-http(s) scheme, or embedded credentials) raises
    OutboundBlockedError and is never requested.
    """
    chain = []
    current = url
    for _ in range(max_redirects + 1):
        resp = _http_request(current, headers=headers, timeout=timeout,
                             ctx=ctx, scope=scope, resolver=resolver)
        location = _header(resp["headers"], "Location")
        chain.append((current, resp["status"], location))
        if resp["status"] in (301, 302, 303, 307, 308) and location:
            nxt = urllib.parse.urljoin(current, location)
            try:
                _validate_outbound_url(nxt, ctx=ctx, scope=scope,
                                       resolver=resolver)
            except OutboundBlockedError as exc:
                raise OutboundBlockedError(
                    f"redirect blocked: {current} -> {nxt}: {exc.reason}",
                    url=current, location=nxt) from None
            current = nxt
            continue
        return resp, chain
    return resp, chain


def _header(headers: list, name: str) -> str | None:
    for key, value in headers:
        if key.lower() == name.lower():
            return value
    return None


def _headers_all(headers: list, name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name.lower()]


def _header_map(headers: list) -> dict:
    out: dict[str, str] = {}
    for key, value in headers:
        out.setdefault(key.lower(), value)
    return out


def _unreachable(adapter, target: str, exc: Exception) -> list:
    if isinstance(exc, OutboundBlockedError):
        if exc.location:
            return [adapter.finding(
                target, "Redirect to blocked destination refused",
                Severity.MEDIUM,
                "The target redirected to a destination outside the "
                "engagement scope or resolving to a private/metadata "
                "address. The redirect was not followed.",
                evidence=exc.reason)]
        return [adapter.finding(
            target, "Outbound connection blocked by DNS/scope guard",
            Severity.MEDIUM,
            "The destination failed scope or DNS-rebinding validation "
            "(private/loopback/link-local/reserved/metadata answers "
            "require an explicit scope entry), so no connection was "
            "made.",
            evidence=exc.reason)]
    if isinstance(exc, ssl.SSLCertVerificationError):
        return [adapter.finding(
            target, "TLS certificate verification failed", Severity.MEDIUM,
            "The certificate did not verify against the system trust "
            "store / hostname, so the ordinary request was refused "
            "rather than sent over an unverified connection. Use "
            "tls_inspect to inspect the certificate.",
            evidence=f"{type(exc).__name__}: {exc}")]
    return [adapter.finding(
        target, "Target unreachable", Severity.INFO,
        "The request did not complete; the service may be down, filtered, "
        "or not speaking HTTP(S) on this port.",
        evidence=f"{type(exc).__name__}: {exc}")]



def _web_params(extra: list | None = None) -> list:
    params = [
        ParamSpec("target", "string", required=True,
                  description="URL or host (must be in scope)"),
        ParamSpec("timeout", "integer", default=5,
                  description="Per-request timeout in seconds"),
    ]
    return params + (extra or [])


# --------------------------------------------------------------------------
# http_probe
# --------------------------------------------------------------------------

_TECH_SIGNATURES = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"/sites/default/files|Drupal\.settings", "Drupal"),
    (r"Joomla!|/media/jui/", "Joomla"),
    (r"__NEXT_DATA__|/_next/static", "Next.js"),
    (r"ng-version=", "Angular"),
    (r"data-reactroot|react-dom", "React"),
    (r"vue(\.min)?\.js|__VUE__", "Vue.js"),
    (r"laravel_session", "Laravel"),
    (r"csrftoken|django", "Django"),
    (r"PHPSESSID|X-Powered-By:\s*PHP", "PHP"),
    (r"JSESSIONID", "Java (JSP/Servlet)"),
    (r"ASP\.NET_SessionId|__VIEWSTATE", "ASP.NET"),
    (r"express", "Express (Node.js)"),
    (r"shopify", "Shopify"),
    (r"squarespace", "Squarespace"),
    (r"wix\.com|wixstatic", "Wix"),
]


class HttpProbeAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="http_probe",
        category="web",
        description="Probe an HTTP(S) target: status, redirect chain, title, "
                    "server header and technology fingerprint from headers/body.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("follow_redirects", "boolean", default=True,
                      description="Follow redirects and report the chain"),
        ]),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        try:
            if get_bool(params, "follow_redirects", True):
                resp, chain = _fetch_following(url, timeout, ctx=ctx)
            else:
                resp = _http_request(url, timeout=timeout, ctx=ctx)
                chain = [(url, resp["status"], _header(resp["headers"], "Location"))]
        except (OSError, http.client.HTTPException) as exc:
            return _unreachable(self, url, exc)

        findings = []
        final_url = chain[-1][0]
        if len(chain) > 1:
            evidence = "\n".join(
                f"{status} {u}" + (f" -> {loc}" if loc else "")
                for u, status, loc in chain)
            findings.append(self.finding(
                url, "Redirect chain", Severity.INFO,
                f"{len(chain) - 1} redirect(s) before the final response.",
                evidence=evidence))
            schemes = [urllib.parse.urlparse(u).scheme for u, _s, _l in chain]
            if "https" in schemes and schemes[-1] == "http":
                findings.append(self.finding(
                    url, "Redirect downgrades HTTPS to HTTP", Severity.MEDIUM,
                    "The chain starts on HTTPS but ends on plain HTTP, "
                    "exposing the final page (and any cookies set there) "
                    "to network attackers.", evidence=evidence))

        body_text = resp["body"].decode("utf-8", "replace")
        title_match = re.search(r"<title[^>]*>(.*?)</title>", body_text,
                                re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
        findings.append(self.finding(
            final_url, f"HTTP {resp['status']} {resp['reason']}", Severity.INFO,
            f"Final URL {final_url}" + (f" — title: {title}" if title else ""),
            evidence=f"status={resp['status']} title={title!r} "
                     f"body_bytes={len(resp['body'])}"))

        headers = _header_map(resp["headers"])
        server = headers.get("server", "")
        if server:
            sev = Severity.LOW if re.search(r"\d+\.\d+", server) else Severity.INFO
            findings.append(self.finding(
                final_url, "Server header", sev,
                "Server banner disclosed"
                + (" including a version number, which helps attackers "
                   "match known CVEs." if sev == Severity.LOW else "."),
                evidence=f"Server: {server}"))
        powered = headers.get("x-powered-by", "")
        if powered:
            findings.append(self.finding(
                final_url, "X-Powered-By header disclosed", Severity.LOW,
                "Technology/version disclosure header; remove it.",
                evidence=f"X-Powered-By: {powered}"))
        generator = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
            body_text, re.IGNORECASE)
        if generator:
            findings.append(self.finding(
                final_url, "Generator meta tag disclosed", Severity.LOW,
                "CMS/generator and often version disclosed in page source.",
                evidence=f"generator: {generator.group(1)}"))

        haystack = body_text + "\n" + "\n".join(
            f"{k}: {v}" for k, v in resp["headers"])
        techs = sorted({name for pattern, name in _TECH_SIGNATURES
                        if re.search(pattern, haystack, re.IGNORECASE)})
        if techs:
            findings.append(self.finding(
                final_url, "Technology fingerprint", Severity.INFO,
                "Technologies detected from headers/body signatures: "
                + ", ".join(techs) + ".",
                evidence=", ".join(techs)))
        return findings


# --------------------------------------------------------------------------
# security_headers_audit
# --------------------------------------------------------------------------

def _audit_security_headers(headers: dict, scheme: str) -> list[tuple]:
    """headers: lowercase-name -> value. Returns finding tuples."""
    out = []

    hsts = headers.get("strict-transport-security")
    if not hsts:
        sev = Severity.MEDIUM if scheme == "https" else Severity.LOW
        out.append(("Missing Strict-Transport-Security (HSTS)", sev,
                    "Without HSTS, browsers can be downgraded to HTTP by a "
                    "network attacker (SSL stripping). HSTS only takes "
                    "effect when served over HTTPS.", ""))
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        max_age = int(m.group(1)) if m else 0
        if max_age < 31536000:
            out.append(("HSTS max-age too short", Severity.LOW,
                        f"max-age={max_age} is below the recommended "
                        "31536000 (one year).", hsts))
        if "includesubdomains" not in hsts.lower():
            out.append(("HSTS missing includeSubDomains", Severity.INFO,
                        "Subdomains are not covered by the HSTS policy.",
                        hsts))

    csp = headers.get("content-security-policy")
    if not csp:
        out.append(("Missing Content-Security-Policy", Severity.MEDIUM,
                    "No CSP: injected scripts (XSS) run without a browser-"
                    "enforced allowlist to stop them.", ""))
    else:
        directives = {}
        for part in csp.split(";"):
            bits = part.strip().split()
            if bits:
                directives[bits[0].lower()] = bits[1:]
        script_src = directives.get("script-src", directives.get("default-src", []))
        lowered = [s.lower() for s in script_src]
        if "'unsafe-inline'" in lowered:
            out.append(("CSP allows 'unsafe-inline' scripts", Severity.MEDIUM,
                        "Inline scripts are allowed, which largely defeats "
                        "CSP as an XSS defence.", csp[:500]))
        if "'unsafe-eval'" in lowered:
            out.append(("CSP allows 'unsafe-eval'", Severity.MEDIUM,
                        "eval()-style code execution is allowed by CSP.",
                        csp[:500]))
        if "*" in lowered:
            out.append(("CSP script source is wildcard (*)", Severity.MEDIUM,
                        "Scripts may load from any origin.", csp[:500]))
        if "frame-ancestors" not in directives and \
                "x-frame-options" not in headers:
            out.append(("CSP has no frame-ancestors and no X-Frame-Options",
                        Severity.LOW,
                        "Nothing prevents the page being framed by another "
                        "site (clickjacking).", csp[:500]))

    xfo = headers.get("x-frame-options")
    if not xfo and not (csp and "frame-ancestors" in csp.lower()):
        out.append(("Missing X-Frame-Options / frame-ancestors", Severity.LOW,
                    "The page can be embedded in a frame on another site, "
                    "enabling clickjacking.", ""))
    elif xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
        out.append(("Weak X-Frame-Options value", Severity.LOW,
                    "Only DENY or SAMEORIGIN are reliably honoured; "
                    "ALLOW-FROM is obsolete. Prefer CSP frame-ancestors.",
                    xfo))

    xcto = headers.get("x-content-type-options")
    if not xcto:
        out.append(("Missing X-Content-Type-Options", Severity.LOW,
                    "Browsers may MIME-sniff responses into a different "
                    "content type than declared.", ""))
    elif xcto.strip().lower() != "nosniff":
        out.append(("X-Content-Type-Options is not 'nosniff'", Severity.LOW,
                    "The only valid value is nosniff.", xcto))

    referrer = headers.get("referrer-policy")
    if not referrer:
        out.append(("Missing Referrer-Policy", Severity.LOW,
                    "Full URLs (which may contain tokens in the path/query) "
                    "can leak to third parties via the Referer header.", ""))
    elif referrer.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(("Weak Referrer-Policy", Severity.LOW,
                    f"{referrer} leaks more URL data than necessary; "
                    "strict-origin-when-cross-origin or no-referrer is "
                    "safer.", referrer))

    if "permissions-policy" not in headers:
        out.append(("Missing Permissions-Policy", Severity.INFO,
                    "Browser features (camera, microphone, geolocation) "
                    "are not restricted for this origin/embeds.", ""))

    if headers.get("x-powered-by"):
        out.append(("X-Powered-By header disclosed", Severity.LOW,
                    "Technology/version disclosure; remove the header.",
                    headers["x-powered-by"]))
    server = headers.get("server", "")
    if server and re.search(r"\d+\.\d+", server):
        out.append(("Server version disclosed", Severity.LOW,
                    "Exact server version helps attackers match known CVEs.",
                    server))
    return out


class SecurityHeadersAuditAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="security_headers_audit",
        category="web",
        description="Audit HTTP security headers (HSTS, CSP, X-Frame-Options, "
                    "X-Content-Type-Options, Referrer-Policy, Permissions-Policy).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except (OSError, http.client.HTTPException) as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        scheme = urllib.parse.urlparse(final_url).scheme
        headers = _header_map(resp["headers"])
        tuples = _audit_security_headers(headers, scheme)
        if not tuples:
            return [self.finding(final_url, "Security headers look good",
                                 Severity.INFO,
                                 "All audited security headers are present "
                                 "with sane values.")]
        return [self.finding(final_url, t, s, d, evidence=e)
                for t, s, d, e in tuples]


# --------------------------------------------------------------------------
# tls_inspect
# --------------------------------------------------------------------------

def _flatten_name(name_tuple) -> str:
    parts = []
    for rdn in name_tuple or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _hostname_matches(hostname: str, san_dns: list[str]) -> bool:
    hostname = hostname.lower().rstrip(".")
    for pattern in san_dns:
        pattern = pattern.lower().rstrip(".")
        if pattern == hostname:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if hostname.endswith(suffix) and \
                    hostname[: -len(suffix)].count(".") == 0 and \
                    len(hostname) > len(suffix):
                return True
    return False


def _cert_findings(cert: dict, hostname: str, verified: bool,
                   verify_error: str = "", protocol: str = "",
                   cipher: str = "", now: datetime.datetime | None = None
                   ) -> list[tuple]:
    """Pure cert-dict analysis (getpeercert/_test_decode_cert shape)."""
    out = []
    now = now or datetime.datetime.now(datetime.timezone.utc)
    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    san = cert.get("subjectAltName", ()) or ()
    san_dns = [v for k, v in san if k == "DNS"]
    san_ips = [v for k, v in san if k == "IP Address"]

    out.append(("TLS certificate presented", Severity.INFO,
                f"Subject: {subject or '(empty)'}; Issuer: {issuer or '(empty)'}"
                + (f"; Protocol: {protocol}" if protocol else "")
                + (f"; Cipher: {cipher}" if cipher else ""),
                f"subject={subject} issuer={issuer} "
                f"serial={cert.get('serialNumber', '')} "
                f"SAN DNS={san_dns} SAN IP={san_ips}"))

    if not verified:
        if subject and subject == issuer:
            out.append(("Self-signed TLS certificate", Severity.MEDIUM,
                        "The certificate is self-signed, so browsers warn "
                        "and users cannot distinguish the real server from "
                        "an impostor.", verify_error or f"issuer={issuer}"))
        else:
            out.append(("TLS certificate verification failed", Severity.HIGH,
                        "The certificate did not verify against the system "
                        "trust store / hostname. Browsers will warn and "
                        "connections are exposed to man-in-the-middle "
                        "attacks.", verify_error))

    # Validity window
    for label, key in (("notBefore", "notBefore"), ("notAfter", "notAfter")):
        raw = cert.get(key)
        if not raw:
            continue
        try:
            ts = ssl.cert_time_to_seconds(raw)
        except (ValueError, TypeError):
            continue
        when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
        if key == "notAfter":
            days = (when - now).days
            if when < now:
                out.append(("TLS certificate expired", Severity.CRITICAL,
                            f"Certificate expired on {when.date()} "
                            f"({-days} day(s) ago).", f"notAfter={raw}"))
            elif days < 7:
                out.append(("TLS certificate expires within 7 days",
                            Severity.HIGH,
                            f"Certificate expires on {when.date()}.",
                            f"notAfter={raw}"))
            elif days < 30:
                out.append(("TLS certificate expires within 30 days",
                            Severity.MEDIUM,
                            f"Certificate expires on {when.date()}; renew "
                            "before it lapses.", f"notAfter={raw}"))
            else:
                out.append(("TLS certificate validity", Severity.INFO,
                            f"Valid until {when.date()} ({days} days left).",
                            f"notAfter={raw}"))
        elif when > now:
            out.append(("TLS certificate not yet valid", Severity.HIGH,
                        f"Certificate only becomes valid on {when.date()}.",
                        f"notBefore={raw}"))

    # Hostname coverage
    is_ip = bool(re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", hostname))
    if not san:
        out.append(("Certificate has no Subject Alternative Names",
                    Severity.MEDIUM,
                    "Modern browsers ignore the CN field; without SANs the "
                    "certificate will not validate for any hostname.",
                    f"subject={subject}"))
    elif is_ip:
        if hostname not in san_ips:
            out.append(("Certificate does not cover this IP address",
                        Severity.MEDIUM,
                        f"{hostname} is not in the certificate's IP SANs "
                        f"({san_ips or 'none'}).", f"SAN IP={san_ips}"))
    elif not _hostname_matches(hostname, san_dns):
        out.append(("Certificate hostname mismatch", Severity.HIGH,
                    f"{hostname} is not covered by the certificate SANs "
                    f"({san_dns or 'none'}).", f"SAN DNS={san_dns}"))

    if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        out.append((f"Weak TLS protocol negotiated ({protocol})",
                    Severity.HIGH,
                    "TLS 1.0/1.1 (and SSL) are deprecated and vulnerable; "
                    "disable them and require TLS 1.2+.", protocol))
    if cipher and re.search(r"RC4|DES|3DES|NULL|EXPORT|MD5|anon", cipher,
                            re.IGNORECASE):
        out.append(("Weak TLS cipher negotiated", Severity.HIGH,
                    f"Cipher {cipher} is considered broken/weak.", cipher))
    return out


class TlsInspectAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="tls_inspect",
        category="web",
        description="Inspect a TLS endpoint: certificate validity/expiry, "
                    "issuer, SAN coverage, protocol and cipher strength.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("port", "integer", default=443,
                      description="TLS port (a port in the target URL wins)"),
        ]),
    )

    def run_local(self, ctx, params):
        raw_target = get_str(params, "target").strip()
        timeout = _effective_timeout(ctx, params)
        port_param = get_int(params, "port", 443)
        if "://" in raw_target:
            parsed = urllib.parse.urlparse(raw_target)
            host = parsed.hostname or ""
            port = parsed.port or port_param
        elif raw_target.count(":") == 1 and not raw_target.startswith("["):
            host, _, port_str = raw_target.partition(":")
            port = int(port_str) if port_str.isdigit() else port_param
        else:
            host, port = raw_target.strip("[]"), port_param
        safe_target(host)
        target_label = f"{host}:{port}"

        # Scope/DNS validation + pinning before any connection: the
        # inspection connection below goes to the same validated IP.
        try:
            pinned = _pinned_for_host(host, ctx=ctx)
        except OutboundBlockedError as exc:
            return _unreachable(self, target_label, exc)

        verified, verify_error, cert = True, "", {}
        protocol = cipher = ""
        try:
            # Ordinary verified transport first: chain + hostname.
            with _connect_pinned(pinned, port, timeout, use_tls=True,
                                 server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                protocol = tls.version() or ""
                cipher = (tls.cipher() or ("",))[0]
        except ssl.SSLCertVerificationError as exc:
            # Explicit certificate-inspection mode: verification has
            # FAILED and that failure is recorded as evidence below.
            # Reconnect unverified only to retrieve the certificate
            # for inspection; nothing is sent and the connection is
            # never treated as trusted.
            verified = False
            verify_error = (
                f"verification failed: {exc}; certificate retrieved "
                f"via explicit cert-inspection mode (unverified "
                f"connection, not trusted)")
            try:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                with _connect_pinned(pinned, port, timeout, use_tls=True,
                                     server_hostname=host,
                                     tls_context=context) as tls:
                    protocol = tls.version() or ""
                    cipher = (tls.cipher() or ("",))[0]
                    der = tls.getpeercert(binary_form=True)
                if der:
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    with tempfile.NamedTemporaryFile(
                            "w", suffix=".pem", delete=True) as fh:
                        fh.write(pem)
                        fh.flush()
                        cert = ssl._ssl._test_decode_cert(fh.name)
            except (OSError, ssl.SSLError, AttributeError) as exc2:
                return [self.finding(
                    target_label, "TLS handshake failed", Severity.MEDIUM,
                    "Certificate verification failed and the certificate "
                    "could not be retrieved for inspection.",
                    evidence=f"verify: {verify_error}; retry: {exc2}")]
        except (OSError, ssl.SSLError) as exc:
            return _unreachable(self, target_label, exc)

        tuples = _cert_findings(cert, host, verified, verify_error,
                                protocol, cipher)
        return [self.finding(target_label, t, s, d, evidence=e)
                for t, s, d, e in tuples]


# --------------------------------------------------------------------------
# cookie_audit
# --------------------------------------------------------------------------

_SESSION_COOKIE_HINTS = ("session", "sess", "auth", "token", "jwt", "sid",
                         "login", "remember")


def _parse_set_cookie(value: str) -> dict:
    parts = [p.strip() for p in value.split(";")]
    name, _, cookie_value = parts[0].partition("=")
    attrs: dict[str, str | bool] = {}
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[part.lower()] = True
    return {"name": name.strip(), "value": cookie_value.strip(), "attrs": attrs}


def _cookie_findings(cookies: list[dict], scheme: str) -> list[tuple]:
    out = []
    for cookie in cookies:
        name, attrs = cookie["name"], cookie["attrs"]
        is_session_like = any(h in name.lower() for h in _SESSION_COOKIE_HINTS)
        label = f"Cookie '{name}'"
        if "secure" not in attrs:
            sev = Severity.MEDIUM if scheme == "https" else Severity.LOW
            out.append((f"{label} missing Secure flag", sev,
                        "The cookie can be sent over plain HTTP, where a "
                        "network attacker can read it"
                        + (" — especially serious for a session cookie."
                           if is_session_like else "."), name))
        if "httponly" not in attrs:
            sev = Severity.MEDIUM if is_session_like else Severity.LOW
            out.append((f"{label} missing HttpOnly flag", sev,
                        "JavaScript can read this cookie, so an XSS flaw "
                        "can steal it"
                        + (" (session hijacking)." if is_session_like else "."),
                        name))
        samesite = str(attrs.get("samesite", "")).lower()
        if not samesite:
            out.append((f"{label} missing SameSite attribute", Severity.LOW,
                        "No explicit SameSite; behaviour depends on browser "
                        "defaults and CSRF protection is weaker.", name))
        elif samesite == "none" and "secure" not in attrs:
            out.append((f"{label} SameSite=None without Secure",
                        Severity.MEDIUM,
                        "SameSite=None cookies must also be Secure; browsers "
                        "reject or downgrade this combination and the cookie "
                        "rides along on cross-site requests.", name))
        if name.startswith("__Host-"):
            problems = []
            if "secure" not in attrs:
                problems.append("not Secure")
            if attrs.get("path", "/") != "/":
                problems.append("Path is not /")
            if "domain" in attrs:
                problems.append("has a Domain attribute")
            if problems:
                out.append((f"{label} violates __Host- prefix rules",
                            Severity.MEDIUM,
                            "__Host- cookies must be Secure, Path=/ and have "
                            "no Domain; this one is " + ", ".join(problems)
                            + ". Browsers will reject it.", name))
        if name.startswith("__Secure-") and "secure" not in attrs:
            out.append((f"{label} violates __Secure- prefix rules",
                        Severity.MEDIUM,
                        "__Secure- cookies must carry the Secure flag.",
                        name))
        max_age = attrs.get("max-age")
        if isinstance(max_age, str) and max_age.isdigit() and \
                int(max_age) > 400 * 86400:
            out.append((f"{label} has a very long lifetime", Severity.LOW,
                        f"Max-Age={max_age} exceeds 400 days; long-lived "
                        "cookies widen the window if stolen.", name))
    return out


class CookieAuditAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="cookie_audit",
        category="web",
        description="Audit Set-Cookie flags (Secure, HttpOnly, SameSite, "
                    "__Host-/__Secure- prefix rules, lifetime).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except (OSError, http.client.HTTPException) as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        scheme = urllib.parse.urlparse(final_url).scheme
        raw_cookies = _headers_all(resp["headers"], "Set-Cookie")
        if not raw_cookies:
            return [self.finding(final_url, "No cookies set", Severity.INFO,
                                 "The response sets no cookies.")]
        cookies = [_parse_set_cookie(c) for c in raw_cookies]
        findings = [self.finding(
            final_url, "Cookies set", Severity.INFO,
            f"{len(cookies)} cookie(s) set by the final response.",
            evidence=", ".join(c["name"] for c in cookies))]
        findings += [self.finding(final_url, t, s, d, evidence=e)
                     for t, s, d, e in _cookie_findings(cookies, scheme)]
        return findings


# --------------------------------------------------------------------------
# cors_check
# --------------------------------------------------------------------------

class CorsCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="cors_check",
        category="web",
        description="Test CORS policy with a foreign Origin and Origin: null; "
                    "flags reflected origins, especially with credentials.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("origin", "string",
                      default="https://sentinel-cors-test.example",
                      description="Foreign Origin header to send"),
        ]),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        evil_origin = get_str(params, "origin",
                              "https://sentinel-cors-test.example")
        findings = []
        for origin in (evil_origin, "null"):
            try:
                resp = _http_request(url, headers={"Origin": origin},
                                     timeout=timeout, ctx=ctx)
            except (OSError, http.client.HTTPException) as exc:
                return _unreachable(self, url, exc)
            headers = _header_map(resp["headers"])
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "").lower() == "true"
            evidence = (f"Origin: {origin} -> "
                        f"Access-Control-Allow-Origin: {acao or '(absent)'}; "
                        f"Allow-Credentials: {acac}")
            if not acao:
                findings.append(self.finding(
                    url, f"CORS: origin {origin} not allowed", Severity.INFO,
                    "No Access-Control-Allow-Origin returned for this "
                    "origin.", evidence=evidence))
            elif acao == origin and acac:
                findings.append(self.finding(
                    url, "CORS reflects arbitrary origin with credentials",
                    Severity.HIGH,
                    "Any website can read authenticated responses from this "
                    "origin using the victim's cookies. This effectively "
                    "disables the same-origin policy for this endpoint.",
                    evidence=evidence))
            elif acao == origin:
                findings.append(self.finding(
                    url, "CORS reflects arbitrary origin", Severity.MEDIUM,
                    "Any website can read responses from this endpoint "
                    "(without credentials). If the response contains "
                    "sensitive or internal data, restrict allowed origins "
                    "to an allowlist.", evidence=evidence))
            elif acao == "*" and acac:
                findings.append(self.finding(
                    url, "CORS wildcard origin with credentials header",
                    Severity.MEDIUM,
                    "Access-Control-Allow-Origin: * combined with "
                    "Allow-Credentials: true is invalid (browsers block "
                    "it) and signals a misconfigured CORS policy.",
                    evidence=evidence))
            elif acao == "*":
                findings.append(self.finding(
                    url, "CORS allows any origin (*)", Severity.LOW,
                    "Responses are readable by any website. Fine for truly "
                    "public data; dangerous if the endpoint returns "
                    "anything sensitive.", evidence=evidence))
            else:
                findings.append(self.finding(
                    url, f"CORS: fixed allow-origin ({acao})", Severity.INFO,
                    "The server returns a fixed allowed origin that does "
                    "not match the test origin.", evidence=evidence))
            if acao == origin and "origin" not in \
                    headers.get("vary", "").lower():
                findings.append(self.finding(
                    url, "CORS response missing Vary: Origin", Severity.LOW,
                    "Reflected-origin responses without Vary: Origin can "
                    "be cached and served to other origins.",
                    evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# open_redirect_check
# --------------------------------------------------------------------------

_REDIRECT_PARAMS = ["next", "url", "redirect", "return", "returnUrl",
                    "continue", "dest", "destination", "redir", "target",
                    "goto", "callback"]


class OpenRedirectCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="open_redirect_check",
        category="web",
        description="Test common redirect parameters for open-redirect "
                    "behaviour using an external test URL (no redirect is "
                    "followed).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("param_name", "string", default="",
                      description="Single parameter to test; empty tries "
                                  "common redirect parameter names"),
            ParamSpec("payload", "string",
                      default="https://sentinel-redirect-test.example/",
                      description="External URL used as the redirect value"),
        ]),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        payload = get_str(params, "payload",
                          "https://sentinel-redirect-test.example/")
        payload_host = urllib.parse.urlparse(payload).hostname or ""
        param_name = get_str(params, "param_name").strip()
        names = [param_name] if param_name else list(_REDIRECT_PARAMS)
        parsed = urllib.parse.urlparse(url)
        base_query = dict(urllib.parse.parse_qsl(parsed.query))

        def check(name):
            query = dict(base_query)
            query[name] = payload
            test_url = urllib.parse.urlunparse(
                parsed._replace(query=urllib.parse.urlencode(query)))
            try:
                resp = _http_request(test_url, timeout=timeout, ctx=ctx)
            except (OSError, http.client.HTTPException):
                return name, None, None
            return name, resp["status"], _header(resp["headers"], "Location")

        findings = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(check, names))
        for name, status, location in results:
            if not location:
                continue
            loc_host = urllib.parse.urlparse(
                urllib.parse.urljoin(url, location)).hostname or ""
            if loc_host == payload_host:
                findings.append(self.finding(
                    url, f"Open redirect via '{name}' parameter",
                    Severity.MEDIUM,
                    "The application redirects to an attacker-supplied "
                    "external URL. This enables convincing phishing links "
                    "on the trusted domain and can chain into OAuth/token "
                    "theft. Allowlist relative paths or known hosts.",
                    evidence=f"?{name}={payload} -> {status} "
                             f"Location: {location}"))
        if not findings:
            findings.append(self.finding(
                url, "No open redirect found", Severity.INFO,
                f"Tested parameter(s): {', '.join(names)}; none redirected "
                "to the external test URL."))
        return findings


# --------------------------------------------------------------------------
# directory_discovery
# --------------------------------------------------------------------------

# path -> (severity if HTTP 200, label)
_DISCOVERY_PATHS = {
    "/.env": (Severity.CRITICAL, "environment file with secrets"),
    "/.git/HEAD": (Severity.CRITICAL, "exposed .git repository"),
    "/.git/config": (Severity.CRITICAL, "exposed .git repository"),
    "/.svn/entries": (Severity.HIGH, "exposed .svn metadata"),
    "/backup.zip": (Severity.HIGH, "backup archive"),
    "/backup.sql": (Severity.HIGH, "database dump"),
    "/db.sql": (Severity.HIGH, "database dump"),
    "/config.php": (Severity.HIGH, "configuration file"),
    "/wp-config.php.bak": (Severity.HIGH, "WordPress config backup"),
    "/.aws/credentials": (Severity.CRITICAL, "AWS credentials file"),
    "/phpinfo.php": (Severity.MEDIUM, "phpinfo() disclosure"),
    "/server-status": (Severity.MEDIUM, "Apache server-status"),
    "/actuator": (Severity.MEDIUM, "Spring Boot actuator"),
    "/actuator/env": (Severity.HIGH, "Spring Boot actuator env"),
    "/debug": (Severity.MEDIUM, "debug endpoint"),
    "/console": (Severity.MEDIUM, "web console"),
    "/phpmyadmin": (Severity.MEDIUM, "phpMyAdmin"),
    "/admin": (Severity.LOW, "admin area"),
    "/administrator": (Severity.LOW, "admin area"),
    "/wp-admin": (Severity.LOW, "WordPress admin"),
    "/wp-login.php": (Severity.LOW, "WordPress login"),
    "/login": (Severity.INFO, "login page"),
    "/manager/html": (Severity.MEDIUM, "Tomcat manager"),
    "/swagger-ui.html": (Severity.LOW, "Swagger UI"),
    "/swagger": (Severity.LOW, "Swagger UI"),
    "/api/docs": (Severity.LOW, "API documentation"),
    "/openapi.json": (Severity.LOW, "OpenAPI schema"),
    "/.well-known/security.txt": (Severity.INFO, "security.txt"),
    "/robots.txt": (Severity.INFO, "robots.txt"),
    "/sitemap.xml": (Severity.INFO, "sitemap"),
    "/uploads": (Severity.LOW, "uploads directory"),
    "/backup": (Severity.MEDIUM, "backup directory"),
    "/private": (Severity.LOW, "private area"),
    "/internal": (Severity.MEDIUM, "internal area"),
    "/test": (Severity.LOW, "test area"),
    "/dev": (Severity.LOW, "dev area"),
    "/staging": (Severity.LOW, "staging area"),
    "/.DS_Store": (Severity.LOW, "macOS .DS_Store metadata"),
    "/crossdomain.xml": (Severity.INFO, "Flash cross-domain policy"),
    "/elmah.axd": (Severity.MEDIUM, "ELMAH error log"),
    "/trace.axd": (Severity.MEDIUM, "ASP.NET trace"),
}


class DirectoryDiscoveryAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="directory_discovery",
        category="web",
        description="Probe a small built-in list of sensitive/interesting "
                    "paths (.env, .git, admin, backups, actuator...) with "
                    "soft-404 baseline detection.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("wordlist", "string", default="",
                      description="Comma-separated paths to probe instead of "
                                  "the built-in list"),
            ParamSpec("concurrency", "integer", default=8,
                      description="Parallel requests (max 20)"),
        ]),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        concurrency = max(1, min(20, get_int(params, "concurrency", 8)))
        origin = _origin(url)
        wordlist = get_str(params, "wordlist").strip()
        if wordlist:
            paths = [p.strip() if p.strip().startswith("/") else "/" + p.strip()
                     for p in wordlist.split(",") if p.strip()]
        else:
            paths = list(_DISCOVERY_PATHS)

        # Soft-404 baseline: a random path should 404.
        baseline_status, baseline_len = None, None
        try:
            probe = _http_request(
                f"{origin}/sentinel-nonexistent-{uuid.uuid4().hex[:12]}",
                timeout=timeout, ctx=ctx)
            baseline_status, baseline_len = probe["status"], len(probe["body"])
        except (OSError, http.client.HTTPException) as exc:
            return _unreachable(self, url, exc)

        findings = []
        soft_404 = baseline_status == 200
        if soft_404:
            findings.append(self.finding(
                origin, "Soft-404 behaviour detected", Severity.INFO,
                "A non-existent path returns HTTP 200, so status codes "
                "alone are unreliable; responses matching the baseline "
                "body size are filtered out.",
                evidence=f"baseline status=200 body_bytes={baseline_len}"))

        def check(path):
            try:
                resp = _http_request(origin + path, timeout=timeout, ctx=ctx)
                return path, resp["status"], len(resp["body"]), \
                    _header(resp["headers"], "Location")
            except (OSError, http.client.HTTPException):
                return path, None, 0, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(check, paths))

        hits = 0
        for path, status, body_len, location in results:
            if status is None or status == 404:
                continue
            if soft_404 and status == 200 and baseline_len is not None and \
                    abs(body_len - baseline_len) <= max(64, baseline_len // 20):
                continue  # same page as the baseline: not a real hit
            severity, label = _DISCOVERY_PATHS.get(
                path, (Severity.LOW, "accessible path"))
            if status == 200:
                hits += 1
                findings.append(self.finding(
                    origin + path, f"Accessible: {path} ({label})", severity,
                    f"{path} returns HTTP 200 ({label})."
                    + (" This file typically contains secrets and must not "
                       "be web-accessible." if severity in
                       (Severity.CRITICAL, Severity.HIGH) else ""),
                    evidence=f"GET {path} -> 200, {body_len} bytes"))
            elif status in (401, 403):
                hits += 1
                findings.append(self.finding(
                    origin + path, f"Exists but protected: {path} ({label})",
                    Severity.INFO,
                    f"{path} exists but returns HTTP {status}.",
                    evidence=f"GET {path} -> {status}"))
            elif status in (301, 302, 303, 307, 308):
                hits += 1
                findings.append(self.finding(
                    origin + path, f"Redirects: {path} ({label})",
                    Severity.INFO,
                    f"{path} redirects to {location}.",
                    evidence=f"GET {path} -> {status} Location: {location}"))
        findings.append(self.finding(
            origin, "Directory discovery summary", Severity.INFO,
            f"Probed {len(paths)} path(s); {hits} interesting response(s)."))
        return findings


# --------------------------------------------------------------------------
# robots_sitemap
# --------------------------------------------------------------------------

_INTERESTING_DISALLOW = ("admin", "backup", "config", "private", "internal",
                         ".git", "db", "secret", "staging", "dev", "test",
                         "upload", "api")


class RobotsSitemapAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="robots_sitemap",
        category="web",
        description="Fetch and analyse robots.txt (disallowed/interesting "
                    "paths) and sitemap.xml (URL inventory).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        origin = _origin(url)
        findings = []
        sitemap_urls = [origin + "/sitemap.xml"]

        try:
            resp = _http_request(origin + "/robots.txt", timeout=timeout, ctx=ctx)
        except (OSError, http.client.HTTPException) as exc:
            return _unreachable(self, url, exc)
        if resp["status"] == 200:
            text = resp["body"].decode("utf-8", "replace")
            disallowed, agents = [], []
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                key, value = key.strip().lower(), value.strip()
                if key == "disallow" and value and value != "/":
                    disallowed.append(value)
                elif key == "user-agent":
                    agents.append(value)
                elif key == "sitemap" and value:
                    if value not in sitemap_urls:
                        sitemap_urls.append(value)
            findings.append(self.finding(
                origin + "/robots.txt", "robots.txt present", Severity.INFO,
                f"{len(disallowed)} disallowed path(s) for "
                f"{len(set(agents))} user-agent group(s). robots.txt is a "
                "crawling hint, not access control.",
                evidence="\n".join(f"Disallow: {d}" for d in disallowed[:50])))
            interesting = [d for d in disallowed
                           if any(k in d.lower() for k in _INTERESTING_DISALLOW)]
            if interesting:
                findings.append(self.finding(
                    origin + "/robots.txt",
                    "robots.txt discloses interesting paths", Severity.LOW,
                    "Disallow entries point at sensitive-looking areas; "
                    "attackers read robots.txt first. Ensure these paths "
                    "are actually access-controlled.",
                    evidence="\n".join(interesting[:50])))
        else:
            findings.append(self.finding(
                origin + "/robots.txt", "No robots.txt", Severity.INFO,
                f"robots.txt returned HTTP {resp['status']}."))

        for sitemap_url in sitemap_urls[:3]:
            if urllib.parse.urlparse(sitemap_url).netloc != \
                    urllib.parse.urlparse(origin).netloc:
                findings.append(self.finding(
                    sitemap_url, "External sitemap referenced", Severity.INFO,
                    "robots.txt points at a sitemap on another host; not "
                    "fetched (out of scope)."))
                continue
            try:
                resp = _http_request(sitemap_url, timeout=timeout, ctx=ctx)
            except (OSError, http.client.HTTPException):
                continue
            if resp["status"] != 200:
                findings.append(self.finding(
                    sitemap_url, "No sitemap", Severity.INFO,
                    f"{sitemap_url} returned HTTP {resp['status']}."))
                continue
            text = resp["body"].decode("utf-8", "replace")
            locs = re.findall(r"<loc>\s*([^<]+?)\s*</loc>", text)
            findings.append(self.finding(
                sitemap_url, "Sitemap present", Severity.INFO,
                f"Sitemap lists {len(locs)} URL(s); useful for mapping the "
                "public surface (and for attackers doing the same).",
                evidence="\n".join(locs[:50])))
        return findings


# --------------------------------------------------------------------------
# url_analyzer (offline)
# --------------------------------------------------------------------------

_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
               "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at"}
_SENSITIVE_PARAMS = {"password", "passwd", "pwd", "token", "access_token",
                     "api_key", "apikey", "secret", "auth", "session",
                     "sessionid", "private_key"}
_REDIRECT_PARAM_NAMES = {"next", "url", "redirect", "return", "returnurl",
                         "continue", "dest", "destination", "redir",
                         "goto", "callback", "target"}


def _parse_url_lenient(raw: str):
    """urlparse that also recognises opaque schemes (javascript:, data:...)."""
    if "://" in raw or re.match(
            r"(?i)^(javascript|data|vbscript|file|mailto|tel|sms|ftp|ws|wss):",
            raw):
        return urllib.parse.urlparse(raw)
    return urllib.parse.urlparse("//" + raw)


def _redact_url(raw: str) -> str:
    """URL safe to store in findings: password and sensitive query values
    are replaced so analysed secrets do not leak into evidence stores."""
    parsed = _parse_url_lenient(raw)
    netloc = parsed.hostname or ""
    if parsed.username:
        netloc = f"{parsed.username}:<redacted>@{netloc}"
    try:
        if parsed.port:
            netloc += f":{parsed.port}"
    except ValueError:
        pass
    pairs = [(k, "<redacted>" if k.lower() in _SENSITIVE_PARAMS else v)
             for k, v in urllib.parse.parse_qsl(parsed.query,
                                                keep_blank_values=True)]
    return urllib.parse.urlunparse(parsed._replace(
        netloc=netloc, query=urllib.parse.urlencode(pairs), fragment=""))


class UrlAnalyzerAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="url_analyzer",
        category="web",
        description="Offline URL risk analysis: scheme, embedded credentials, "
                    "punycode/homograph hosts, IP hosts, suspicious query "
                    "parameters, shorteners. No network traffic.",
        kind="builtin",
        network=False,
        target_param="url",
        params=[
            ParamSpec("url", "string", required=True,
                      description="URL to analyse (offline)"),
        ],
    )

    def run_local(self, ctx, params):
        raw = get_str(params, "url").strip()
        findings = []
        if not raw:
            return [self.finding(raw, "Empty URL", Severity.LOW)]
        parsed = _parse_url_lenient(raw)
        label = _redact_url(raw)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()

        if scheme in ("javascript", "data", "vbscript", "file"):
            findings.append(self.finding(
                label, f"Dangerous URL scheme ({scheme}:)", Severity.HIGH,
                "This scheme executes script or reads local files when "
                "clicked/rendered; it should never appear in links.",
                evidence=label[:300]))
        elif scheme == "http":
            findings.append(self.finding(
                label, "Plain HTTP URL", Severity.LOW,
                "Traffic to this URL is unencrypted and can be read or "
                "modified by a network attacker.", evidence=label[:300]))
        elif scheme and scheme not in ("https",):
            findings.append(self.finding(
                label, f"Non-web URL scheme ({scheme}:)", Severity.INFO,
                "Unusual scheme; verify the link does what it claims.",
                evidence=label[:300]))
        elif not scheme:
            findings.append(self.finding(
                label, "URL has no scheme", Severity.INFO,
                "Scheme-relative or bare host; the effective scheme "
                "depends on context.", evidence=label[:300]))

        if parsed.username or parsed.password:
            findings.append(self.finding(
                label, "Credentials embedded in URL", Severity.HIGH,
                "URLs with userinfo (user:pass@host) leak credentials into "
                "logs/history and are a classic phishing trick: the real "
                "host is the part after '@'.",
                evidence=f"userinfo present; real host={host}"))
        if "@" in (parsed.netloc or "") and not parsed.username:
            findings.append(self.finding(
                label, "URL contains '@' in authority", Severity.MEDIUM,
                "Everything before '@' is userinfo, not the host; a common "
                "way to disguise the real destination.", evidence=label[:300]))

        if host:
            if "xn--" in host:
                findings.append(self.finding(
                    label, "Punycode (IDN) hostname", Severity.MEDIUM,
                    "The hostname is punycode-encoded internationalised "
                    "text. It may render as a lookalike of a well-known "
                    "brand (homograph attack); decode it before trusting.",
                    evidence=host))
            elif not host.isascii():
                findings.append(self.finding(
                    label, "Non-ASCII hostname", Severity.MEDIUM,
                    "Unicode hostnames can spoof Latin-script brands with "
                    "lookalike characters (homograph attack).",
                    evidence=host))
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or ":" in host:
                findings.append(self.finding(
                    label, "IP-address host", Severity.LOW,
                    "Legitimate services rarely link to raw IPs; common in "
                    "phishing and malware delivery.", evidence=host))
            if host in _SHORTENERS:
                findings.append(self.finding(
                    label, "URL shortener host", Severity.INFO,
                    "The real destination is hidden behind a shortener; "
                    "expand it before trusting.", evidence=host))
            labels = host.split(".")
            if len(labels) >= 5:
                findings.append(self.finding(
                    label, "Many subdomains", Severity.LOW,
                    f"{len(labels)} labels; brand names buried in "
                    "subdomains (e.g. paypal.com.evil.example) are a "
                    "phishing staple. The registrable domain is "
                    f"{'.'.join(labels[-2:])}.", evidence=host))
            if host.count("-") >= 3:
                findings.append(self.finding(
                    label, "Hyphen-heavy hostname", Severity.INFO,
                    "Multiple hyphens in the hostname is a weak phishing "
                    "signal (brand-secure-login style).", evidence=host))
        else:
            findings.append(self.finding(
                label, "URL has no hostname", Severity.LOW,
                "Could not parse a host from this URL.", evidence=label[:300]))

        try:
            port = parsed.port
        except ValueError:
            port = None
            findings.append(self.finding(
                label, "Invalid port in URL", Severity.LOW, evidence=label[:300]))
        if port and port not in (80, 443):
            findings.append(self.finding(
                label, f"Non-standard port ({port})", Severity.INFO,
                "Service runs on a non-standard port.", evidence=label[:300]))

        query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        for key, value in query_pairs:
            lkey = key.lower()
            if lkey in _SENSITIVE_PARAMS and value:
                findings.append(self.finding(
                    label, f"Sensitive parameter '{key}' in URL", Severity.MEDIUM,
                    "Secrets in URLs leak via logs, browser history and "
                    "Referer headers. Use headers or POST bodies instead.",
                    evidence=f"{key}=<redacted, {len(value)} chars>"))
            if lkey in _REDIRECT_PARAM_NAMES and \
                    re.match(r"(https?:)?//", value or ""):
                findings.append(self.finding(
                    label, f"Redirect parameter '{key}' points externally",
                    Severity.MEDIUM,
                    "A redirect parameter carrying an absolute external URL "
                    "is the shape of an open-redirect/phishing link.",
                    evidence=f"{key}={value[:200]}"))
            if lkey == "debug" and value.lower() in ("true", "1", "yes"):
                findings.append(self.finding(
                    label, "Debug flag in URL", Severity.LOW,
                    "debug=true may enable verbose errors or debug tooling.",
                    evidence=f"{key}={value}"))

        if parsed.fragment and re.search(r"token|access_token|id_token",
                                         parsed.fragment, re.IGNORECASE):
            findings.append(self.finding(
                label, "Token in URL fragment", Severity.LOW,
                "Tokens in fragments are readable by any script on the "
                "page and persist in history.", evidence="#<fragment>"))
        if "%25" in raw:
            findings.append(self.finding(
                label, "Double URL-encoding present", Severity.INFO,
                "%25 (encoded %) suggests double encoding, sometimes used "
                "to slip past filters.", evidence=label[:300]))
        if len(raw) > 500:
            findings.append(self.finding(
                label, "Very long URL", Severity.INFO,
                f"URL is {len(raw)} characters; long URLs can hide the "
                "real destination and payload.", evidence=f"length={len(raw)}"))

        if not findings:
            findings.append(self.finding(
                label, "No URL risk indicators found", Severity.INFO,
                "Scheme, host and parameters look unremarkable. This is "
                "not a guarantee the destination is safe."))
        return findings


# --------------------------------------------------------------------------
# http_methods_check
# --------------------------------------------------------------------------

_DANGEROUS_METHODS = {
    "TRACE": (Severity.MEDIUM, "TRACE enables cross-site tracing (XST) and "
              "can reflect headers back to an attacker."),
    "PUT": (Severity.MEDIUM, "PUT may allow uploading/replacing files if "
            "not authenticated and authorised."),
    "DELETE": (Severity.MEDIUM, "DELETE may allow removing resources if "
               "not authenticated and authorised."),
    "CONNECT": (Severity.MEDIUM, "CONNECT can turn the server into a proxy."),
    "PATCH": (Severity.LOW, "PATCH modifies resources; ensure it requires "
              "authentication."),
}


class HttpMethodsCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="http_methods_check",
        category="web",
        description="Send OPTIONS and flag dangerous allowed methods "
                    "(TRACE/PUT/DELETE/CONNECT); optionally verify TRACE.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("verify_trace", "boolean", default=False,
                      description="Also send a TRACE request to confirm it "
                                  "is actually honoured"),
        ]),
    )

    def run_local(self, ctx, params):
        url = _normalize_url(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        try:
            resp = _http_request(url, method="OPTIONS", timeout=timeout, ctx=ctx)
        except (OSError, http.client.HTTPException) as exc:
            return _unreachable(self, url, exc)
        headers = _header_map(resp["headers"])
        allow = headers.get("allow", "") or \
            headers.get("access-control-allow-methods", "")
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        findings = []
        if not methods:
            findings.append(self.finding(
                url, "No Allow header on OPTIONS", Severity.INFO,
                f"OPTIONS returned HTTP {resp['status']} without an Allow "
                "header; allowed methods could not be enumerated this way.",
                evidence=f"status={resp['status']}"))
        else:
            findings.append(self.finding(
                url, "Allowed HTTP methods", Severity.INFO,
                "Methods advertised by OPTIONS: " + ", ".join(methods) + ".",
                evidence=f"Allow: {allow}"))
            for method in methods:
                if method in _DANGEROUS_METHODS:
                    severity, desc = _DANGEROUS_METHODS[method]
                    findings.append(self.finding(
                        url, f"Dangerous method allowed: {method}", severity,
                        desc + " Advertised via OPTIONS; verify it is "
                        "actually enforced/authenticated before treating as "
                        "exploitable.", evidence=f"Allow: {allow}"))
        if get_bool(params, "verify_trace", False):
            try:
                trace = _http_request(
                    url, method="TRACE", timeout=timeout,
                    headers={"X-Sentinel-Trace": "sentinel-trace-check"}, ctx=ctx)
                body = trace["body"].decode("utf-8", "replace")
                if trace["status"] == 200 and "sentinel-trace-check" in body:
                    findings.append(self.finding(
                        url, "TRACE method confirmed (XST)", Severity.MEDIUM,
                        "The server echoes TRACE requests including "
                        "headers, enabling cross-site tracing attacks.",
                        evidence=body[:300]))
                else:
                    findings.append(self.finding(
                        url, "TRACE not honoured", Severity.INFO,
                        f"TRACE returned HTTP {trace['status']} without "
                        "echoing the request."))
            except (OSError, http.client.HTTPException) as exc:
                findings.append(self.finding(
                    url, "TRACE check failed", Severity.INFO,
                    evidence=str(exc)))
        return findings


WEB_ADAPTER_CLASSES = [
    HttpProbeAdapter,
    SecurityHeadersAuditAdapter,
    TlsInspectAdapter,
    CookieAuditAdapter,
    CorsCheckAdapter,
    OpenRedirectCheckAdapter,
    DirectoryDiscoveryAdapter,
    RobotsSitemapAdapter,
    UrlAnalyzerAdapter,
    HttpMethodsCheckAdapter,
]
