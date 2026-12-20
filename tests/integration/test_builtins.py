"""Integration tests for the built-in adapters.

No external network: HTTP/TLS/TCP/UDP servers run on 127.0.0.1 ephemeral
ports, DNS resolution is monkeypatched (except one local UDP wire-format
test), and offline tools are called directly.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import http.server
import json
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import urllib.parse

import pytest

from sentinel.adapters import builtin_crypto, builtin_dns, builtin_network, builtin_web
from sentinel.core.models import Severity

ALL_CLASSES = (
    builtin_dns.DNS_ADAPTER_CLASSES
    + builtin_web.WEB_ADAPTER_CLASSES
    + builtin_crypto.CRYPTO_ADAPTER_CLASSES
    + builtin_network.NETWORK_ADAPTER_CLASSES
)

# ---------------------------------------------------------------------------
# Execution context: real core classes if present, else a local stub.
# ---------------------------------------------------------------------------
try:
    from sentinel.core.context import ExecutionContext
    from sentinel.core.scope import Scope

    def make_ctx(allow=True):
        scope = (
            Scope(domains=["example.com", "*.example.com"],
                  ips=["127.0.0.1"], allow_localhost=True)
            if allow else Scope()
        )
        return ExecutionContext(scope, timeout=30)

except Exception:  # pragma: no cover - core team modules missing
    class _StubScope:
        def __init__(self, allow=True):
            self._allow = allow
            self.required = []

        def allows(self, target):
            return self._allow

        def require(self, target):
            self.required.append(target)
            if not self._allow:
                raise PermissionError(f"out of scope: {target}")

    class _StubCtx:
        def __init__(self, allow=True):
            self.scope = _StubScope(allow)
            self.executor = None
            self.timeout = 30

    def make_ctx(allow=True):
        return _StubCtx(allow)


@pytest.fixture()
def ctx():
    return make_ctx(allow=True)


def titles(findings):
    return [f.title for f in findings]


def by_title(findings, fragment):
    return [f for f in findings if fragment.lower() in f.title.lower()]


def max_severity(findings):
    return max((f.severity.rank for f in findings), default=-1)


# ---------------------------------------------------------------------------
# Spec sanity
# ---------------------------------------------------------------------------

def test_adapter_inventory_and_specs():
    assert 18 <= len(ALL_CLASSES) <= 25
    names = [c().spec.name for c in ALL_CLASSES]
    assert len(names) == len(set(names)), "tool names must be unique"
    for cls in ALL_CLASSES:
        spec = cls().spec
        assert spec.kind == "builtin"
        assert spec.category and spec.description
        for param in spec.params:
            assert param.type in ("string", "integer", "boolean")
        if spec.network:
            assert spec.target_param == "target"
            timeout = [p for p in spec.params if p.name == "timeout"]
            assert timeout and timeout[0].default == 5
        else:
            assert spec.target_param  # offline tools still name their input


def test_execute_wraps_findings_in_tool_result(ctx):
    adapter = builtin_crypto.HashIdentifierAdapter()
    result = adapter.execute(ctx, {"hash": "5d41402abc4b2a76b9719d911017c592"})
    assert result.ok and result.tool == "hash_identifier"
    assert result.findings and result.duration >= 0


# ---------------------------------------------------------------------------
# Local HTTP server fixture
# ---------------------------------------------------------------------------

class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "TestServer/1.2.3"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=(), content_type="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
        if path == "/":
            self._send(200, """<html><head><title>Test Home</title>
                <meta name="generator" content="WordPress 6.5"></head>
                <body><link href="/wp-content/themes/x/style.css"></body></html>""",
                       headers=[("X-Powered-By", "PHP/8.1.0"),
                                ("Set-Cookie", "sessionid=abc123; Path=/"),
                                ("Set-Cookie", "tracker=xyz; Path=/; SameSite=None")])
        elif path == "/secure":
            self._send(200, "<html><head><title>Secure</title></head></html>",
                       headers=[
                           ("Strict-Transport-Security",
                            "max-age=63072000; includeSubDomains"),
                           ("Content-Security-Policy",
                            "default-src 'self'; frame-ancestors 'none'"),
                           ("X-Frame-Options", "DENY"),
                           ("X-Content-Type-Options", "nosniff"),
                           ("Referrer-Policy", "strict-origin-when-cross-origin"),
                           ("Permissions-Policy", "camera=(), microphone=()"),
                           ("Set-Cookie",
                            "__Host-session=abc; Secure; HttpOnly; "
                            "SameSite=Lax; Path=/"),
                       ])
        elif path == "/csp-weak":
            self._send(200, "ok", headers=[(
                "Content-Security-Policy",
                "default-src 'self' 'unsafe-inline' 'unsafe-eval' *")])
        elif path == "/redirect-home":
            self._send(302, b"", headers=[("Location", "/")])
        elif path == "/redirect":
            values = list(query.values())
            location = values[0][0] if values else "/"
            self._send(302, b"", headers=[("Location", location)])
        elif path == "/safe-redirect":
            self._send(302, b"", headers=[("Location", "/")])
        elif path == "/cors-reflect":
            origin = self.headers.get("Origin", "")
            self._send(200, "{}", headers=[
                ("Access-Control-Allow-Origin", origin),
                ("Access-Control-Allow-Credentials", "true")],
                content_type="application/json")
        elif path == "/cors-star":
            self._send(200, "{}", headers=[("Access-Control-Allow-Origin", "*")],
                       content_type="application/json")
        elif path == "/cors-null":
            headers = []
            if self.headers.get("Origin") == "null":
                headers = [("Access-Control-Allow-Origin", "null"),
                           ("Access-Control-Allow-Credentials", "true")]
            self._send(200, "{}", headers=headers,
                       content_type="application/json")
        elif path == "/admin":
            self._send(200, "<title>Admin</title>admin panel")
        elif path == "/login":
            self._send(200, "<title>Login</title>login form")
        elif path == "/.env":
            self._send(200, "DB_PASSWORD=supersecret", content_type="text/plain")
        elif path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main", content_type="text/plain")
        elif path == "/private":
            self._send(403, "forbidden")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin/\n"
                            "Disallow: /backup/\nDisallow: /public/\n"
                            f"Sitemap: http://{self.headers['Host']}/sitemap.xml\n",
                       content_type="text/plain")
        elif path == "/sitemap.xml":
            host = self.headers["Host"]
            self._send(200, '<?xml version="1.0"?><urlset>'
                            f"<loc>http://{host}/</loc>"
                            f"<loc>http://{host}/about</loc>"
                            f"<loc>http://{host}/contact</loc></urlset>",
                       content_type="application/xml")
        else:
            self._send(404, "not found")

    def do_OPTIONS(self):
        self._send(200, b"", headers=[("Allow", "GET, POST, PUT, DELETE, TRACE")])

    def do_TRACE(self):
        echo = self.headers.get("X-Sentinel-Trace", "")
        self._send(200, f"TRACE / HTTP/1.1\r\nX-Sentinel-Trace: {echo}\r\n",
                   content_type="message/http")


class _Soft404Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/real":
            body = b"<title>Real page</title>" + b"x" * 500
        else:
            body = b"<title>Oops</title>page not found, sorry about that"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture()
def base_url():
    server, url = _serve(_Handler)
    yield url
    server.shutdown()
    server.server_close()


def _closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# ---------------------------------------------------------------------------
# Web tools against the local server
# ---------------------------------------------------------------------------

def test_http_probe(ctx, base_url):
    findings = builtin_web.HttpProbeAdapter().run_local(
        ctx, {"target": base_url + "/", "timeout": 5})
    assert by_title(findings, "HTTP 200")
    assert "Test Home" in by_title(findings, "HTTP 200")[0].description
    server = by_title(findings, "Server header")[0]
    assert server.severity == Severity.LOW  # version disclosed
    assert by_title(findings, "X-Powered-By")[0].severity == Severity.LOW
    tech = by_title(findings, "Technology fingerprint")[0]
    assert "WordPress" in tech.evidence and "PHP" in tech.evidence


def test_http_probe_redirect_chain(ctx, base_url):
    findings = builtin_web.HttpProbeAdapter().run_local(
        ctx, {"target": base_url + "/redirect-home", "timeout": 5})
    chain = by_title(findings, "Redirect chain")
    assert chain and "302" in chain[0].evidence


def test_http_probe_unreachable(ctx):
    findings = builtin_web.HttpProbeAdapter().run_local(
        ctx, {"target": f"http://127.0.0.1:{_closed_port()}/", "timeout": 2})
    assert by_title(findings, "unreachable")


def test_security_headers_audit_missing(ctx, base_url):
    findings = builtin_web.SecurityHeadersAuditAdapter().run_local(
        ctx, {"target": base_url + "/", "timeout": 5})
    found = titles(findings)
    assert any("Content-Security-Policy" in t for t in found)
    assert any("Strict-Transport-Security" in t for t in found)
    assert any("X-Frame-Options" in t for t in found)
    assert any("X-Content-Type-Options" in t for t in found)
    assert any("Referrer-Policy" in t for t in found)
    csp = by_title(findings, "Missing Content-Security-Policy")[0]
    assert csp.severity == Severity.MEDIUM


def test_security_headers_audit_good(ctx, base_url):
    findings = builtin_web.SecurityHeadersAuditAdapter().run_local(
        ctx, {"target": base_url + "/secure", "timeout": 5})
    # Only the test server's versioned Server banner should be flagged.
    assert max_severity(findings) <= Severity.LOW.rank
    assert not by_title(findings, "Missing")


def test_security_headers_weak_csp(ctx, base_url):
    findings = builtin_web.SecurityHeadersAuditAdapter().run_local(
        ctx, {"target": base_url + "/csp-weak", "timeout": 5})
    assert by_title(findings, "unsafe-inline")[0].severity == Severity.MEDIUM
    assert by_title(findings, "unsafe-eval")
    assert by_title(findings, "wildcard")


def test_cookie_audit(ctx, base_url):
    findings = builtin_web.CookieAuditAdapter().run_local(
        ctx, {"target": base_url + "/", "timeout": 5})
    httponly = by_title(findings, "sessionid' missing HttpOnly")
    assert httponly and httponly[0].severity == Severity.MEDIUM
    assert by_title(findings, "sessionid' missing Secure")
    assert by_title(findings, "sessionid' missing SameSite")
    samesite_none = by_title(findings, "SameSite=None without Secure")
    assert samesite_none and samesite_none[0].severity == Severity.MEDIUM


def test_cookie_audit_good_cookie(ctx, base_url):
    findings = builtin_web.CookieAuditAdapter().run_local(
        ctx, {"target": base_url + "/secure", "timeout": 5})
    assert titles(findings) == ["Cookies set"]


def test_cors_reflected_with_credentials(ctx, base_url):
    findings = builtin_web.CorsCheckAdapter().run_local(
        ctx, {"target": base_url + "/cors-reflect", "timeout": 5})
    high = by_title(findings, "reflects arbitrary origin with credentials")
    assert high and high[0].severity == Severity.HIGH
    assert by_title(findings, "Vary: Origin")


def test_cors_wildcard_and_null(ctx, base_url):
    star = builtin_web.CorsCheckAdapter().run_local(
        ctx, {"target": base_url + "/cors-star", "timeout": 5})
    assert by_title(star, "allows any origin")
    null = builtin_web.CorsCheckAdapter().run_local(
        ctx, {"target": base_url + "/cors-null", "timeout": 5})
    assert by_title(null, "reflects arbitrary origin with credentials")


def test_open_redirect(ctx, base_url):
    findings = builtin_web.OpenRedirectCheckAdapter().run_local(
        ctx, {"target": base_url + "/redirect", "timeout": 5,
              "param_name": "next"})
    hit = by_title(findings, "Open redirect via 'next'")
    assert hit and hit[0].severity == Severity.MEDIUM
    safe = builtin_web.OpenRedirectCheckAdapter().run_local(
        ctx, {"target": base_url + "/safe-redirect", "timeout": 5})
    assert by_title(safe, "No open redirect")


def test_directory_discovery(ctx, base_url):
    findings = builtin_web.DirectoryDiscoveryAdapter().run_local(
        ctx, {"target": base_url, "timeout": 5})
    env = [f for f in findings if "/.env" in f.title]
    assert env and env[0].severity == Severity.CRITICAL
    git = [f for f in findings if "/.git/HEAD" in f.title]
    assert git and git[0].severity == Severity.CRITICAL
    assert by_title(findings, "Exists but protected: /private")
    assert by_title(findings, "summary")


def test_directory_discovery_soft_404(ctx):
    server, url = _serve(_Soft404Handler)
    try:
        findings = builtin_web.DirectoryDiscoveryAdapter().run_local(
            ctx, {"target": url, "timeout": 5,
                  "wordlist": "/real,/admin,/nope"})
    finally:
        server.shutdown()
        server.server_close()
    assert by_title(findings, "Soft-404")
    assert by_title(findings, "Accessible: /real")
    assert not by_title(findings, "Accessible: /admin")


def test_robots_sitemap(ctx, base_url):
    findings = builtin_web.RobotsSitemapAdapter().run_local(
        ctx, {"target": base_url, "timeout": 5})
    assert by_title(findings, "robots.txt present")
    interesting = by_title(findings, "discloses interesting paths")
    assert interesting and "/admin/" in interesting[0].evidence
    sitemap = by_title(findings, "Sitemap present")
    assert sitemap and "3 URL" in sitemap[0].description


def test_http_methods(ctx, base_url):
    findings = builtin_web.HttpMethodsCheckAdapter().run_local(
        ctx, {"target": base_url + "/", "timeout": 5, "verify_trace": True})
    for method in ("TRACE", "PUT", "DELETE"):
        hit = by_title(findings, f"Dangerous method allowed: {method}")
        assert hit and hit[0].severity == Severity.MEDIUM
    assert by_title(findings, "TRACE method confirmed")


def test_url_analyzer(ctx):
    adapter = builtin_web.UrlAnalyzerAdapter()
    findings = adapter.run_local(ctx, {
        "url": "http://paypal.com@evil.example/login"
               "?next=https://evil2.example&token=abc123"})
    assert by_title(findings, "Credentials embedded")[0].severity == Severity.HIGH
    assert by_title(findings, "Redirect parameter")
    assert by_title(findings, "Sensitive parameter 'token'")
    # token value must be redacted
    assert all("abc123" not in f.evidence for f in findings)

    puny = adapter.run_local(ctx, {"url": "https://xn--pypal-4ve.example/"})
    assert by_title(puny, "Punycode")[0].severity == Severity.MEDIUM

    js = adapter.run_local(ctx, {"url": "javascript:alert(1)"})
    assert by_title(js, "Dangerous URL scheme")[0].severity == Severity.HIGH

    clean = adapter.run_local(ctx, {"url": "https://example.com/about"})
    assert titles(clean) == ["No URL risk indicators found"]


# ---------------------------------------------------------------------------
# TLS inspect
# ---------------------------------------------------------------------------

def _cert_dict(not_after_days=365, san_dns=("example.com",), subject="CN=example.com",
               issuer="CN=Test CA"):
    def fmt(days):
        when = datetime.datetime.now(datetime.timezone.utc) + \
            datetime.timedelta(days=days)
        return when.strftime("%b %d %H:%M:%S %Y GMT")
    return {
        "subject": ((("commonName", subject.split("=", 1)[-1]),),),
        "issuer": ((("commonName", issuer.split("=", 1)[-1]),),),
        "notBefore": fmt(-10),
        "notAfter": fmt(not_after_days),
        "subjectAltName": tuple(("DNS", d) for d in san_dns),
        "serialNumber": "01",
    }


def test_cert_findings_fixture_dicts():
    expired = builtin_web._cert_findings(
        _cert_dict(not_after_days=-5), "example.com", verified=True)
    assert any(s == Severity.CRITICAL and "expired" in t.lower()
               for t, s, _d, _e in expired)

    soon = builtin_web._cert_findings(
        _cert_dict(not_after_days=3), "example.com", verified=True)
    assert any(s == Severity.HIGH and "7 days" in t for t, s, _d, _e in soon)

    mismatch = builtin_web._cert_findings(
        _cert_dict(san_dns=("other.example",)), "example.com", verified=True)
    assert any(s == Severity.HIGH and "mismatch" in t for t, s, _d, _e in mismatch)

    wildcard = builtin_web._cert_findings(
        _cert_dict(san_dns=("*.example.com",)), "www.example.com", verified=True)
    assert not any("mismatch" in t for t, _s, _d, _e in wildcard)

    old_tls = builtin_web._cert_findings(
        _cert_dict(), "example.com", verified=True, protocol="TLSv1",
        cipher="ECDHE-RSA-DES-CBC3-SHA")
    assert any("Weak TLS protocol" in t for t, _s, _d, _e in old_tls)
    assert any("Weak TLS cipher" in t for t, _s, _d, _e in old_tls)


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    tmp = tmp_path_factory.mktemp("tls")
    cert, key = str(tmp / "cert.pem"), str(tmp / "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
         "-out", cert, "-days", "365", "-nodes", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    def accept_loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=accept_loop, daemon=True).start()
    yield port
    listener.close()


def test_tls_inspect_self_signed(ctx, tls_server):
    findings = builtin_web.TlsInspectAdapter().run_local(
        ctx, {"target": "127.0.0.1", "port": tls_server, "timeout": 5})
    assert by_title(findings, "certificate presented")
    self_signed = by_title(findings, "Self-signed")
    assert self_signed and self_signed[0].severity == Severity.MEDIUM
    assert by_title(findings, "validity")  # ~365 days left
    assert not by_title(findings, "does not cover")  # IP SAN present
    assert not by_title(findings, "expired")


def test_tls_inspect_connection_refused(ctx):
    findings = builtin_web.TlsInspectAdapter().run_local(
        ctx, {"target": "127.0.0.1", "port": _closed_port(), "timeout": 2})
    assert by_title(findings, "unreachable")


# ---------------------------------------------------------------------------
# DNS tools (monkeypatched resolver; one real local UDP wire test)
# ---------------------------------------------------------------------------

def test_dns_records(ctx, monkeypatch):
    monkeypatch.setattr(builtin_dns, "_resolve_addresses",
                        lambda host: (["93.184.216.34"],
                                      ["2606:2800:220:1:248:1893:25c8:1946"]))
    records = {
        "MX": ["10 mail.example.com"],
        "NS": ["ns1.example.com", "ns2.example.com"],
        "CNAME": [],
        "TXT": ["v=spf1 -all"],
        "SOA": ["ns1.example.com hostmaster.example.com serial=2026010101"],
    }
    monkeypatch.setattr(builtin_dns, "dns_query",
                        lambda name, qtype, **kw: records[qtype])
    findings = builtin_dns.DnsRecordsAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5})
    found = titles(findings)
    for expected in ("A records", "AAAA records", "MX records", "NS records",
                     "TXT records", "SOA records"):
        assert expected in found
    assert "mail.example.com" in by_title(findings, "MX records")[0].evidence


def _dns_response(query: bytes, qtype: str, rdata: bytes, rcode: int = 0) -> bytes:
    qid = query[:2]
    _name, offset = builtin_dns._decode_name(query, 12)
    question = query[12:offset + 4]
    flags = 0x8180 | rcode
    header = struct.pack("!HHHHHH", struct.unpack("!H", qid)[0], flags,
                         1, 1 if rcode == 0 else 0, 0, 0)
    if rcode != 0:
        return header + question
    answer = (b"\xc0\x0c"
              + struct.pack("!HHIH", builtin_dns.QTYPE_CODES[qtype], 1, 300,
                            len(rdata))
              + rdata)
    return header + question + answer


def test_dns_wire_query_txt_and_mx(monkeypatch):
    """Wire-format encode/parse, with the transport monkeypatched.

    (UDP sendto is blocked in some sandboxes; the TCP fallback path is
    exercised against a real local server in the next test.)
    """
    seen = []

    def fake_exchange(packet, server, port, timeout, tcp=False):
        seen.append(packet)
        _name, offset = builtin_dns._decode_name(packet, 12)
        qtype_code = struct.unpack("!H", packet[offset:offset + 2])[0]
        if qtype_code == builtin_dns.QTYPE_CODES["TXT"]:
            rdata = b"\x07v=spf1 \x04-all"  # two character-strings
            return _dns_response(packet, "TXT", rdata)
        rdata = struct.pack("!H", 10) + \
            builtin_dns._encode_name("mail.example.com")
        return _dns_response(packet, "MX", rdata)

    monkeypatch.setattr(builtin_dns, "_dns_exchange", fake_exchange)
    txt = builtin_dns.dns_query("example.com", "TXT", server="127.0.0.1",
                                timeout=2)
    mx = builtin_dns.dns_query("example.com", "MX", server="127.0.0.1",
                               timeout=2)
    assert txt == ["v=spf1 -all"]
    assert mx == ["10 mail.example.com"]
    # The query packet itself is well-formed: RD set, one question.
    _qid, flags, qdcount = struct.unpack("!HHH", seen[0][:6])
    assert flags & 0x0100 and qdcount == 1


def test_dns_wire_query_nxdomain_and_servfail(monkeypatch):
    monkeypatch.setattr(
        builtin_dns, "_dns_exchange",
        lambda packet, server, port, timeout, tcp=False:
            _dns_response(packet, "TXT", b"", rcode=3))
    assert builtin_dns.dns_query("nope.example", "TXT",
                                 server="127.0.0.1", timeout=2) == []

    monkeypatch.setattr(
        builtin_dns, "_dns_exchange",
        lambda packet, server, port, timeout, tcp=False:
            _dns_response(packet, "TXT", b"", rcode=2))
    with pytest.raises(builtin_dns.DnsError):
        builtin_dns.dns_query("example.com", "TXT", server="127.0.0.1",
                              timeout=2)


def test_dns_query_tcp_fallback_when_udp_blocked(monkeypatch):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        with conn:
            header = builtin_dns._recv_exact(conn, 2)
            (length,) = struct.unpack("!H", header)
            query = builtin_dns._recv_exact(conn, length)
            packet = _dns_response(query, "TXT", b"\x0bv=spf1 -all")
            conn.sendall(struct.pack("!H", len(packet)) + packet)
        listener.close()

    threading.Thread(target=serve, daemon=True).start()

    real_exchange = builtin_dns._dns_exchange

    def blocked_udp(packet, server, port_, timeout, tcp=False):
        if not tcp:
            raise PermissionError("UDP blocked (simulated)")
        return real_exchange(packet, server, port_, timeout, tcp=True)

    monkeypatch.setattr(builtin_dns, "_dns_exchange", blocked_udp)
    result = builtin_dns.dns_query("example.com", "TXT", server="127.0.0.1",
                                   port=port, timeout=2)
    assert result == ["v=spf1 -all"]


def test_email_auth_weak(ctx, monkeypatch):
    def fake_query(name, qtype="TXT", **kw):
        if name == "example.com":
            return ["v=spf1 +all"]
        if name == "_dmarc.example.com":
            return ["v=DMARC1; p=none"]
        return []
    monkeypatch.setattr(builtin_dns, "dns_query", fake_query)
    findings = builtin_dns.EmailAuthCheckAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5, "dkim_selector": "default"})
    spf = by_title(findings, "+all")
    assert spf and spf[0].severity == Severity.CRITICAL
    dmarc = by_title(findings, "p=none")
    assert dmarc and dmarc[0].severity == Severity.MEDIUM
    dkim = by_title(findings, "No DKIM record")
    assert dkim and dkim[0].severity == Severity.MEDIUM


def test_email_auth_strong(ctx, monkeypatch):
    big_key = base64.b64encode(b"\x30" * 294).decode()

    def fake_query(name, qtype="TXT", **kw):
        if name == "example.com":
            return ["v=spf1 include:_spf.example.net -all"]
        if name == "_dmarc.example.com":
            return ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
        if name == "google._domainkey.example.com":
            return [f"v=DKIM1; k=rsa; p={big_key}"]
        return []
    monkeypatch.setattr(builtin_dns, "dns_query", fake_query)
    findings = builtin_dns.EmailAuthCheckAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5, "dkim_selector": "google"})
    assert max_severity(findings) <= Severity.INFO.rank


def test_email_auth_missing_everything(ctx, monkeypatch):
    monkeypatch.setattr(builtin_dns, "dns_query", lambda name, qtype="TXT", **kw: [])
    findings = builtin_dns.EmailAuthCheckAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5})
    assert by_title(findings, "Missing SPF")[0].severity == Severity.MEDIUM
    assert by_title(findings, "Missing DMARC")[0].severity == Severity.MEDIUM
    assert by_title(findings, "common selectors")


def test_subdomain_enum(ctx, monkeypatch):
    known = {"www.example.com": ["192.0.2.1"], "mail.example.com": ["192.0.2.2"]}
    monkeypatch.setattr(builtin_dns, "_resolve_host", lambda name: known.get(name))
    findings = builtin_dns.SubdomainEnumAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5,
              "wordlist": "www,mail,nope"})
    found = [f for f in findings if f.title == "Subdomain resolves"]
    assert {f.target for f in found} == {"www.example.com", "mail.example.com"}
    assert not by_title(findings, "Wildcard")


def test_subdomain_enum_wildcard(ctx, monkeypatch):
    monkeypatch.setattr(builtin_dns, "_resolve_host", lambda name: ["192.0.2.99"])
    findings = builtin_dns.SubdomainEnumAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5, "wordlist": "www,mail"})
    assert by_title(findings, "Wildcard DNS")[0].severity == Severity.MEDIUM
    assert not [f for f in findings if f.title == "Subdomain resolves"]


def test_parse_crtsh():
    payload = json.dumps([
        {"name_value": "www.example.com\n*.api.example.com",
         "common_name": "example.com"},
        {"name_value": "other.org", "common_name": "other.org"},
    ])
    assert builtin_dns._parse_crtsh(payload, "example.com") == [
        "api.example.com", "example.com", "www.example.com"]
    assert builtin_dns._parse_crtsh("not json", "example.com") == []


def _axfr_server(rcode=0):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        with conn:
            header = builtin_dns._recv_exact(conn, 2)
            (length,) = struct.unpack("!H", header)
            query = builtin_dns._recv_exact(conn, length)
            qid = struct.unpack("!H", query[:2])[0]
            _name, offset = builtin_dns._decode_name(query, 12)
            question = query[12:offset + 4]
            if rcode != 0:
                packet = struct.pack("!HHHHHH", qid, 0x8580 | rcode,
                                     1, 0, 0, 0) + question
            else:
                soa_rdata = (
                    builtin_dns._encode_name("ns1.example.com")
                    + builtin_dns._encode_name("hostmaster.example.com")
                    + struct.pack("!IIIII", 2026010101, 7200, 3600, 1209600, 3600))
                soa = (b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 3600,
                                                 len(soa_rdata)) + soa_rdata)
                a_record = (
                    builtin_dns._encode_name("www.example.com")
                    + struct.pack("!HHIH", 1, 1, 300, 4)
                    + socket.inet_aton("93.184.216.34"))
                packet = (struct.pack("!HHHHHH", qid, 0x8580, 1, 2, 0, 0)
                          + question + soa + a_record)
            conn.sendall(struct.pack("!H", len(packet)) + packet)
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def test_zone_transfer_allowed(ctx):
    port = _axfr_server(rcode=0)
    findings = builtin_dns.DnsZoneTransferCheckAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5,
              "nameserver": "127.0.0.1", "port": port})
    hit = by_title(findings, "zone transfer allowed")
    assert hit and hit[0].severity == Severity.CRITICAL
    assert "www.example.com" in hit[0].evidence


def test_zone_transfer_refused(ctx):
    port = _axfr_server(rcode=5)
    findings = builtin_dns.DnsZoneTransferCheckAdapter().run_local(
        ctx, {"target": "example.com", "timeout": 5,
              "nameserver": "127.0.0.1", "port": port})
    assert by_title(findings, "refused")
    assert max_severity(findings) <= Severity.INFO.rank


def test_zone_transfer_scope_gate():
    with pytest.raises(Exception):
        builtin_dns.DnsZoneTransferCheckAdapter().run_local(
            make_ctx(allow=False),
            {"target": "example.com", "timeout": 5,
             "nameserver": "127.0.0.1", "port": 53})


def test_reverse_dns(ctx, monkeypatch):
    monkeypatch.setattr(builtin_dns, "_ptr_lookup",
                        lambda ip: ("host.example.com", []))
    monkeypatch.setattr(builtin_dns, "_resolve_host",
                        lambda name: ["93.184.216.34"])
    findings = builtin_dns.ReverseDnsAdapter().run_local(
        ctx, {"target": "93.184.216.34", "timeout": 5})
    assert by_title(findings, "PTR record")
    assert by_title(findings, "Forward-confirmed")


# ---------------------------------------------------------------------------
# Network tools (local TCP listener)
# ---------------------------------------------------------------------------

@pytest.fixture()
def banner_port():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n")
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    yield port
    listener.close()


def test_tcp_port_scan(ctx, banner_port):
    closed = _closed_port()
    findings = builtin_network.TcpPortScanAdapter().run_local(
        ctx, {"target": "127.0.0.1", "timeout": 2,
              "ports": f"{banner_port},{closed}"})
    assert by_title(findings, f"Open port {banner_port}/tcp")
    assert not by_title(findings, f"Open port {closed}/tcp")
    assert by_title(findings, "summary")


def test_tcp_port_scan_scope_gate():
    with pytest.raises(Exception):
        builtin_network.TcpPortScanAdapter().run_local(
            make_ctx(allow=False),
            {"target": "127.0.0.1", "timeout": 1, "ports": "80"})


def test_parse_ports():
    assert builtin_network._parse_ports("443,22,8000-8002") == \
        [22, 443, 8000, 8001, 8002]
    with pytest.raises(ValueError):
        builtin_network._parse_ports("70000")
    with pytest.raises(ValueError):
        builtin_network._parse_ports("1-5000")  # over cap


def test_banner_grabber(ctx, banner_port):
    findings = builtin_network.BannerGrabberAdapter().run_local(
        ctx, {"target": "127.0.0.1", "port": banner_port, "timeout": 3})
    banner = by_title(findings, "Service banner (SSH)")
    assert banner and "OpenSSH" in banner[0].evidence
    version = by_title(findings, "version disclosed")
    assert version and version[0].severity == Severity.LOW


def test_banner_grabber_closed(ctx):
    findings = builtin_network.BannerGrabberAdapter().run_local(
        ctx, {"target": "127.0.0.1", "port": _closed_port(), "timeout": 2})
    assert by_title(findings, "Connection failed")


# ---------------------------------------------------------------------------
# Crypto / offline tools
# ---------------------------------------------------------------------------

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _make_jwt(header, payload, secret=None):
    head = _b64url(json.dumps(header).encode())
    body = _b64url(json.dumps(payload).encode())
    if secret is None:
        return f"{head}.{body}."
    signature = hmac.new(secret.encode(), f"{head}.{body}".encode(),
                         hashlib.sha256).digest()
    return f"{head}.{body}.{_b64url(signature)}"


def test_jwt_alg_none(ctx):
    token = _make_jwt({"alg": "none", "typ": "JWT"},
                      {"sub": "1", "admin": True})
    findings = builtin_crypto.JwtAnalyzerAdapter().run_local(
        ctx, {"token": token})
    assert by_title(findings, "alg=none")[0].severity == Severity.CRITICAL
    assert by_title(findings, "no expiry")


def test_jwt_expired_and_secret_verification(ctx):
    past = int(datetime.datetime.now(datetime.timezone.utc).timestamp()) - 3600
    token = _make_jwt({"alg": "HS256", "typ": "JWT"},
                      {"sub": "1", "iss": "example.com", "exp": past},
                      secret="correct-horse")
    adapter = builtin_crypto.JwtAnalyzerAdapter()
    good = adapter.run_local(ctx, {"token": token, "secret": "correct-horse"})
    assert by_title(good, "expired")
    assert by_title(good, "signature verifies")
    bad = adapter.run_local(ctx, {"token": token, "secret": "wrong"})
    assert by_title(bad, "does NOT verify")[0].severity == Severity.MEDIUM


def test_jwt_dangerous_headers_and_malformed(ctx):
    adapter = builtin_crypto.JwtAnalyzerAdapter()
    token = _make_jwt(
        {"alg": "RS256", "kid": "../../etc/passwd",
         "jku": "https://evil.example/keys.json"},
        {"sub": "1", "password": "hunter2", "exp": 4102444800})
    findings = adapter.run_local(ctx, {"token": token})
    assert by_title(findings, "kid")
    assert by_title(findings, "jku")
    assert by_title(findings, "Sensitive claim")
    assert all("hunter2" not in f.evidence for f in findings)
    malformed = adapter.run_local(ctx, {"token": "not-a-jwt"})
    assert by_title(malformed, "Malformed")


def test_hash_identifier(ctx):
    adapter = builtin_crypto.HashIdentifierAdapter()
    md5 = adapter.run_local(ctx, {"hash": "5d41402abc4b2a76b9719d911017c592"})
    assert "MD5" in md5[0].title and md5[0].severity == Severity.HIGH

    sha256 = adapter.run_local(ctx, {"hash": "a" * 64})
    assert "SHA-256" in sha256[0].title

    bcrypt = adapter.run_local(ctx, {"hash": "$2b$12$" + "A" * 53})
    assert "bcrypt" in bcrypt[0].title
    assert bcrypt[0].severity == Severity.INFO
    weak_bcrypt = adapter.run_local(ctx, {"hash": "$2a$04$" + "A" * 53})
    assert weak_bcrypt[0].severity == Severity.LOW

    argon = adapter.run_local(ctx, {
        "hash": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"})
    assert "Argon2id" in argon[0].title

    sha512crypt = adapter.run_local(ctx, {"hash": "$6$rounds=5000$salt$hashvalue"})
    assert "SHA-512 crypt" in sha512crypt[0].title

    unknown = adapter.run_local(ctx, {"hash": "!!!not a hash!!!"})
    assert by_title(unknown, "not recognised")


def test_password_strength(ctx):
    adapter = builtin_crypto.PasswordStrengthAdapter()
    common = adapter.run_local(ctx, {"password": "password123"})
    assert common[0].severity == Severity.CRITICAL
    assert all("password123" not in (f.title + f.description + f.evidence)
               for f in common)

    weak = adapter.run_local(ctx, {"password": "sunshine1"})
    assert weak[0].severity in (Severity.HIGH, Severity.CRITICAL)
    assert by_title(weak, "dictionary")

    strong = adapter.run_local(
        ctx, {"password": "correct-horse-battery-staple-42!Xy"})
    assert strong[0].severity == Severity.INFO
    assert "very strong" in strong[0].title


def test_ip_intel_offline(ctx):
    adapter = builtin_crypto.IpIntelOfflineAdapter()
    private = adapter.run_local(ctx, {"ip": "192.168.1.1"})
    assert "private" in private[0].title
    public = adapter.run_local(ctx, {"ip": "8.8.8.8"})
    assert "public" in public[0].title
    cgnat = adapter.run_local(ctx, {"ip": "100.64.1.1"})
    assert "CGNAT" in cgnat[0].title
    loopback = adapter.run_local(ctx, {"ip": "127.0.0.1"})
    assert "loopback" in loopback[0].title
    mapped = adapter.run_local(ctx, {"ip": "::ffff:192.168.1.1"})
    assert by_title(mapped, "IPv4-mapped")
    invalid = adapter.run_local(ctx, {"ip": "999.1.1.1"})
    assert by_title(invalid, "Not a valid IP")


def test_email_header_analyzer_spoofed(ctx):
    headers = (
        "From: CEO <ceo@example.com>\r\n"
        "To: staff@example.com\r\n"
        "Subject: Urgent wire transfer\r\n"
        "Return-Path: <bounce@evil.example>\r\n"
        "Reply-To: <ceo@evil.example>\r\n"
        "Message-ID: <abc123@evil.example>\r\n"
        "Authentication-Results: mx.example.com; spf=fail "
        "smtp.mailfrom=evil.example; dkim=none; dmarc=fail\r\n"
        "Received: from mail.evil.example by mx.example.com\r\n"
        "Received: from laptop by mail.evil.example\r\n"
    )
    findings = builtin_crypto.EmailHeaderAnalyzerAdapter().run_local(
        ctx, {"headers": headers})
    assert by_title(findings, "SPF authentication FAILED")[0].severity == \
        Severity.HIGH
    assert by_title(findings, "DMARC authentication FAILED")
    assert by_title(findings, "Return-Path domain does not match")
    assert by_title(findings, "Reply-To domain differs")
    assert by_title(findings, "Received chain")


def test_email_header_analyzer_clean(ctx):
    headers = (
        "From: Team <team@example.com>\r\n"
        "To: user@example.net\r\n"
        "Subject: Hello\r\n"
        "Return-Path: <team@example.com>\r\n"
        "Message-ID: <xyz@example.com>\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=google; "
        "h=from:to:subject; bh=abc=; b=def=\r\n"
        "Authentication-Results: mx.example.net; spf=pass; dkim=pass; "
        "dmarc=pass\r\n"
        "Received: from mail.example.com by mx.example.net\r\n"
    )
    findings = builtin_crypto.EmailHeaderAnalyzerAdapter().run_local(
        ctx, {"headers": headers})
    assert max_severity(findings) <= Severity.INFO.rank
    assert by_title(findings, "DMARC authentication passed")
