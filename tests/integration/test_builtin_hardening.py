"""Integration tests for SENTINEL extended builtin packs (web-hardening/dns-email/protocols).

No external network: HTTP labs, fake TCP/UDP protocol servers and a
fake DNS server (UDP + TCP on the same port) all run on 127.0.0.1
ephemeral ports with allow_localhost=True. UDP fakes reply via
connect()+send() because some sandboxes block sendto() on unconnected
sockets; the adapters likewise use one connected UDP socket per run.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import http.server
import json
import socket
import struct
import threading

import pytest

from sentinel.adapters import builtin_dns_email, builtin_protocols, builtin_web_hardening
from sentinel.adapters.builtin_protocols import _ber_integer, _ber_tlv
from sentinel.core.context import ExecutionContext
from sentinel.core.models import Severity
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope, ScopeError

ALL_CLASSES = (builtin_web_hardening.WEB_HARDENING_ADAPTER_CLASSES
               + builtin_dns_email.DNS_EMAIL_ADAPTER_CLASSES
               + builtin_protocols.PROTOCOL_ADAPTER_CLASSES)


@pytest.fixture()
def ctx():
    scope = Scope(domains=["example.com", "*.example.com"],
                  ips=["127.0.0.1"], allow_localhost=True)
    return ExecutionContext(scope, timeout=30)


def titles(findings):
    return [f.title for f in findings]


def by_title(findings, fragment):
    return [f for f in findings if fragment.lower() in f.title.lower()]


def max_rank(findings):
    return max((f.severity.rank for f in findings), default=-1)


def run(adapter_cls, ctx, **params):
    params.setdefault("timeout", 2)
    return adapter_cls().run_local(ctx, params)


# ---------------------------------------------------------------------------
# Lab HTTP server
# ---------------------------------------------------------------------------

class _LabHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LabServer/1.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _handle(self):
        path = self.path.split("?", 1)[0]
        self.server.hits.append((self.command, path))
        if self.command not in self.server.allowed_methods:
            status, headers, body = 501, [], b"method not implemented"
        else:
            route = self.server.routes.get(path, self.server.catch_all)
            if route is None:
                status, headers, body = 404, [], b"not found"
            elif callable(route):
                status, headers, body = route(self)
            else:
                status, headers, body = route
        if isinstance(headers, dict):
            headers = list(headers.items())
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle


@contextlib.contextmanager
def lab(routes=None, catch_all=None, allowed_methods=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    server.daemon_threads = True
    server.routes = routes or {}
    server.catch_all = catch_all
    server.allowed_methods = allowed_methods or {
        "GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH"}
    server.hits = []
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.05), daemon=True)
    thread.start()
    try:
        yield type("Lab", (), {
            "url": f"http://127.0.0.1:{server.server_address[1]}",
            "server": server,
        })()
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Fake TCP / UDP protocol servers
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def fake_tcp(handler):
    """handler(request_bytes) -> response bytes or None. Multi-connection."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.05)
    port = listener.getsockname()[1]
    stop = threading.Event()
    requests = []

    def serve():
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except (socket.timeout, TimeoutError, OSError):
                continue
            with conn:
                conn.settimeout(5)
                try:
                    data = conn.recv(8192)
                except OSError:
                    continue
                conn.settimeout(0.05)
                while True:
                    try:
                        chunk = conn.recv(8192)
                    except (socket.timeout, TimeoutError, OSError):
                        break
                    if not chunk:
                        break
                    data += chunk
                requests.append(data)
                response = handler(data)
                if response:
                    try:
                        conn.sendall(response)
                    except OSError:
                        pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port, requests
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)


@contextlib.contextmanager
def fake_udp(handler):
    """handler(data) -> bytes | list[bytes] | None. One client socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.05)
    port = sock.getsockname()[1]
    stop = threading.Event()
    requests = []

    def serve():
        connected = False
        while not stop.is_set():
            try:
                if connected:
                    data = sock.recv(8192)
                else:
                    data, addr = sock.recvfrom(8192)
                    sock.connect(addr)  # sendto() may be sandbox-blocked
                    connected = True
            except (socket.timeout, TimeoutError, OSError):
                continue
            requests.append(data)
            response = handler(data)
            if response is None:
                continue
            if isinstance(response, (bytes, bytearray)):
                response = [response]
            for packet in response:
                try:
                    sock.send(packet)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port, requests
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)


# ---------------------------------------------------------------------------
# Fake DNS server (UDP + TCP, same port)
# ---------------------------------------------------------------------------

def _dns_name_wire(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _txt_rdata(text: str) -> bytes:
    raw = text.encode()
    out = b""
    for i in range(0, max(len(raw), 1), 255):
        chunk = raw[i:i + 255]
        out += bytes([len(chunk)]) + chunk
    return out


def _caa_rdata(flags: int, tag: str, value: str) -> bytes:
    return bytes([flags, len(tag)]) + tag.encode() + value.encode()


def _ds_rdata(key_tag=12345, algorithm=13, digest_type=2) -> bytes:
    return struct.pack("!HBB", key_tag, algorithm, digest_type) + b"\xab" * 32


def _dnskey_rdata(flags=257, algorithm=13) -> bytes:
    return struct.pack("!HBB", flags, 3, algorithm) + b"\x01\x02\x03\x04" * 8


@contextlib.contextmanager
def fake_dns(records, ad_flag=False):
    """records: {(name, qtype_code): [rdata, ...]}. Yields the port."""
    # The UDP ephemeral port may already be in use on the TCP side
    # (e.g. by an outbound connection), so retry with a fresh port
    # until both sockets bind -- otherwise setup flakes with
    # OSError: [Errno 98] Address already in use under load.
    for _attempt in range(50):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
        udp.settimeout(0.05)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            tcp.bind(("127.0.0.1", port))
            break
        except OSError:
            tcp.close()
            udp.close()
    else:
        raise OSError("fake_dns: no free UDP+TCP port pair found")
    tcp.listen(8)
    tcp.settimeout(0.05)
    stop = threading.Event()

    def build_response(query: bytes) -> bytes:
        qid = query[:2]
        offset = 12
        labels = []
        while query[offset] != 0:
            length = query[offset]
            labels.append(query[offset + 1:offset + 1 + length].decode())
            offset += 1 + length
        offset += 1
        qtype, _qclass = struct.unpack("!HH", query[offset:offset + 4])
        name = ".".join(labels).lower()
        answers = records.get((name, qtype), [])
        flags = 0x8180 | (0x0020 if ad_flag else 0)
        header = qid + struct.pack("!HHHHH", flags, 1, len(answers), 0, 0)
        question = _dns_name_wire(name) + struct.pack("!HH", qtype, 1)
        body = b""
        for rdata in answers:
            body += (b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 3600,
                                               len(rdata)) + rdata)
        return header + question + body

    def serve_udp():
        connected = False
        while not stop.is_set():
            try:
                if connected:
                    data = udp.recv(4096)
                else:
                    data, addr = udp.recvfrom(4096)
                    udp.connect(addr)
                    connected = True
            except (socket.timeout, TimeoutError, OSError):
                continue
            try:
                udp.send(build_response(data))
            except OSError:
                pass

    def serve_tcp():
        while not stop.is_set():
            try:
                conn, _addr = tcp.accept()
            except (socket.timeout, TimeoutError, OSError):
                continue
            with conn:
                conn.settimeout(5)
                try:
                    header = conn.recv(2)
                    if len(header) < 2:
                        continue
                    (length,) = struct.unpack("!H", header)
                    query = b""
                    while len(query) < length:
                        chunk = conn.recv(length - len(query))
                        if not chunk:
                            break
                        query += chunk
                    response = build_response(query)
                    conn.sendall(struct.pack("!H", len(response)) + response)
                except OSError:
                    pass

    threads = [threading.Thread(target=serve_udp, daemon=True),
               threading.Thread(target=serve_tcp, daemon=True)]
    for thread in threads:
        thread.start()
    try:
        yield port
    finally:
        stop.set()
        udp.close()
        tcp.close()
        for thread in threads:
            thread.join(timeout=2)


# ---------------------------------------------------------------------------
# Inventory / registry / scope
# ---------------------------------------------------------------------------

def test_inventory_and_specs():
    assert len(builtin_web_hardening.WEB_HARDENING_ADAPTER_CLASSES) == 16
    assert len(builtin_dns_email.DNS_EMAIL_ADAPTER_CLASSES) == 5
    assert len(builtin_protocols.PROTOCOL_ADAPTER_CLASSES) == 6
    names = [c().spec.name for c in ALL_CLASSES]
    assert len(names) == len(set(names)) == 27
    for cls in ALL_CLASSES:
        spec = cls().spec
        assert spec.kind == "builtin"
        assert spec.category in ("web", "dns", "email", "network")
        assert spec.description and spec.target_param
        for param in spec.params:
            assert param.type in ("string", "integer", "boolean")
        if spec.network:
            assert spec.target_param == "target"
            timeout = [p for p in spec.params if p.name == "timeout"]
            assert timeout and timeout[0].default == 5
        else:
            assert spec.name == "jwt_weakness_check"


def test_registry_scope_gate(ctx):
    registry = Registry()
    for cls in ALL_CLASSES:
        registry.register(cls())
    assert len(registry.names()) == 27
    refused = registry.run_tool(
        "clickjacking_check", ctx, {"target": "https://evil.example.net/"})
    assert not refused.ok and "out of scope" in (refused.error or "")
    refused_net = registry.run_tool(
        "ldap_anonymous_bind_check", ctx, {"target": "evil.example.net"})
    assert not refused_net.ok and "out of scope" in (refused_net.error or "")


def test_direct_scope_recheck(ctx):
    with pytest.raises(ScopeError):
        builtin_web_hardening.HstsCheckAdapter().run_local(
            ctx, {"target": "https://evil.example.net/"})
    with pytest.raises(ScopeError):
        builtin_dns_email.CaaCheckAdapter().run_local(
            ctx, {"target": "evil.example.net"})
    with pytest.raises(ScopeError):
        builtin_protocols.SmbSigningCheckAdapter().run_local(
            ctx, {"target": "evil.example.net"})


# ---------------------------------------------------------------------------
# Web pack
# ---------------------------------------------------------------------------

def test_graphql_introspection_enabled_and_disabled(ctx):
    def schema_handler(handler):
        length = int(handler.headers.get("Content-Length", 0))
        body = json.loads(handler.rfile.read(length))
        assert "__schema" in body["query"]
        return 200, {"Content-Type": "application/json"}, json.dumps(
            {"data": {"__schema": {"queryType": {"name": "Query"},
                                   "types": [{"name": "Query"},
                                             {"name": "User"},
                                             {"name": "__Type"}]}}})
    with lab({"/graphql": schema_handler}) as server:
        findings = run(builtin_web_hardening.GraphqlIntrospectionCheckAdapter, ctx,
                       target=server.url)
    hits = by_title(findings, "introspection enabled")
    assert hits and hits[0].severity == Severity.HIGH
    assert "User" in hits[0].evidence

    disabled = (200, {"Content-Type": "application/json"}, json.dumps(
        {"errors": [{"message": "GraphQL introspection has been disabled"}]}))
    with lab({"/graphql": disabled}) as server:
        findings = run(builtin_web_hardening.GraphqlIntrospectionCheckAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "introspection disabled")
    assert max_rank(findings) == Severity.INFO.rank

    with lab() as server:  # 404 everywhere
        findings = run(builtin_web_hardening.GraphqlIntrospectionCheckAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "No GraphQL endpoint")


def test_api_endpoint_discovery(ctx):
    routes = {
        "/api/v1": (200, {"Content-Type": "application/json"}, '{"ok":true}'),
        "/openapi.json": (200, {"Content-Type": "application/json"},
                          '{"openapi":"3.0.0"}'),
        "/api/users": (401, {}, "unauthorized"),
    }
    with lab(routes) as server:
        findings = run(builtin_web_hardening.ApiEndpointDiscoveryAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "Accessible API path: /api/v1")
    schema = by_title(findings, "/openapi.json")
    assert schema and schema[0].severity == Severity.LOW
    assert by_title(findings, "Protected API path: /api/users")
    assert by_title(findings, "API discovery summary")

    with lab() as server:
        findings = run(builtin_web_hardening.ApiEndpointDiscoveryAdapter, ctx,
                       target=server.url)
    assert not by_title(findings, "Accessible API path")
    assert by_title(findings, "API discovery summary")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _make_jwt(header, payload, secret=None):
    head = _b64url(json.dumps(header).encode())
    body = _b64url(json.dumps(payload).encode())
    if secret is None:
        return f"{head}.{body}."
    signature = hmac.new(secret.encode(), f"{head}.{body}".encode(),
                         hashlib.sha256).digest()
    return f"{head}.{body}.{_b64url(signature)}"


def test_jwt_weakness_check(ctx):
    adapter = builtin_web_hardening.JwtWeaknessCheckAdapter()
    none_token = _make_jwt({"alg": "none"}, {"sub": "1", "admin": True})
    findings = adapter.run_local(ctx, {"token": none_token})
    hits = by_title(findings, "unsigned token")
    assert hits and hits[0].severity == Severity.CRITICAL
    assert by_title(findings, "no expiry")

    weak = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": 9999999999},
                     secret="secret")
    findings = adapter.run_local(ctx, {"token": weak})
    hits = by_title(findings, "weak/guessable secret")
    assert hits and hits[0].severity == Severity.CRITICAL
    assert "'secret'" in hits[0].description

    strong = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": 9999999999},
                       secret="x9Kf!2mQp7zRw4vNt8Ys3Hd6Bj1Gc5Ae0Lu")
    findings = adapter.run_local(ctx, {"token": strong})
    assert by_title(findings, "not in weak list")
    assert max_rank(findings) <= Severity.LOW.rank  # far-future exp only

    findings = adapter.run_local(ctx, {"token": "not-a-jwt"})
    assert by_title(findings, "Malformed JWT")


def test_session_cookie_entropy(ctx):
    weak = {"/": (200, [("Set-Cookie", "session=123456; Path=/")], "hi")}
    with lab(weak) as server:
        findings = run(builtin_web_hardening.SessionCookieEntropyAdapter, ctx,
                       target=server.url)
    hits = by_title(findings, "Low-entropy session cookie")
    assert hits and hits[0].severity == Severity.MEDIUM
    assert "123456" not in hits[0].evidence  # value never echoed

    strong_value = "kX9fQ2mZ8vLp4Rt7Yw3Ns6Hd1Bj5Gc0Ae"
    strong = {"/": (200, [("Set-Cookie",
                           f"session={strong_value}; Path=/; HttpOnly")], "hi")}
    with lab(strong) as server:
        findings = run(builtin_web_hardening.SessionCookieEntropyAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "entropy looks adequate")
    assert max_rank(findings) == Severity.INFO.rank

    with lab({"/": (200, {}, "hi")}) as server:
        findings = run(builtin_web_hardening.SessionCookieEntropyAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "No cookies set")


def test_clickjacking_check(ctx):
    with lab({"/": (200, {}, "<html>framed</html>")}) as server:
        findings = run(builtin_web_hardening.ClickjackingCheckAdapter, ctx,
                       target=server.url)
    hits = by_title(findings, "No clickjacking protection")
    assert hits and hits[0].severity == Severity.MEDIUM

    protected = {"/": (200, {"X-Frame-Options": "DENY",
                             "Content-Security-Policy":
                                 "frame-ancestors 'self'"}, "ok")}
    with lab(protected) as server:
        findings = run(builtin_web_hardening.ClickjackingCheckAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "Framing restricted")
    assert max_rank(findings) == Severity.INFO.rank

    wildcard = {"/": (200, {"Content-Security-Policy":
                            "frame-ancestors *"}, "ok")}
    with lab(wildcard) as server:
        findings = run(builtin_web_hardening.ClickjackingCheckAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "allows any site to frame")


def test_mixed_content_check(ctx):
    page = ('<html><script src="http://cdn.example/app.js"></script>'
            '<img src="http://img.example/logo.png">'
            '<img src="/local.png"></html>')
    with lab({"/": (200, {}, page)}) as server:
        findings = run(builtin_web_hardening.MixedContentCheckAdapter, ctx,
                       target=server.url, assume_https=True)
    active = by_title(findings, "Active mixed content")
    passive = by_title(findings, "Passive mixed content")
    assert active and active[0].severity == Severity.MEDIUM
    assert passive and passive[0].severity == Severity.LOW

    clean = ('<html><script src="https://cdn.example/app.js"></script>'
             '<img src="/local.png"></html>')
    with lab({"/": (200, {}, clean)}) as server:
        findings = run(builtin_web_hardening.MixedContentCheckAdapter, ctx,
                       target=server.url, assume_https=True)
    assert by_title(findings, "No mixed content")

    with lab({"/": (200, {}, page)}) as server:
        findings = run(builtin_web_hardening.MixedContentCheckAdapter, ctx,
                       target=server.url)  # plain HTTP, no assumption
    assert by_title(findings, "Page served over HTTP")


def test_sri_check(ctx):
    page = ('<script src="https://cdn.example/lib.js"></script>'
            '<link rel="stylesheet" href="https://cdn.example/site.css">'
            '<script src="/local.js"></script>')
    with lab({"/": (200, {}, page)}) as server:
        findings = run(builtin_web_hardening.SriCheckAdapter, ctx, target=server.url)
    script_hits = by_title(findings, "Cross-origin script without SRI")
    assert script_hits and script_hits[0].severity == Severity.MEDIUM
    assert by_title(findings, "Cross-origin link without SRI")

    integrity = "sha384-" + "A" * 64
    page = (f'<script src="https://cdn.example/lib.js" '
            f'integrity="{integrity}" crossorigin="anonymous"></script>')
    with lab({"/": (200, {}, page)}) as server:
        findings = run(builtin_web_hardening.SriCheckAdapter, ctx, target=server.url)
    assert by_title(findings, "SRI present")
    assert max_rank(findings) == Severity.INFO.rank

    with lab({"/": (200, {}, '<script src="/local.js"></script>')}) as server:
        findings = run(builtin_web_hardening.SriCheckAdapter, ctx, target=server.url)
    assert by_title(findings, "No cross-origin")


def test_csp_evaluator(ctx):
    weak = {"/": (200, {"Content-Security-Policy":
                        "default-src *; script-src 'unsafe-inline' "
                        "'unsafe-eval' http:"}, "ok")}
    with lab(weak) as server:
        findings = run(builtin_web_hardening.CspEvaluatorAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "unsafe-inline")
    assert by_title(findings, "unsafe-eval")
    assert by_title(findings, "allows any origin")
    assert by_title(findings, "no base-uri")
    assert by_title(findings, "no frame-ancestors")

    strong = {"/": (200, {"Content-Security-Policy":
                          "default-src 'self'; script-src 'self'; "
                          "object-src 'none'; base-uri 'self'; "
                          "frame-ancestors 'self'"}, "ok")}
    with lab(strong) as server:
        findings = run(builtin_web_hardening.CspEvaluatorAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "looks strong")
    assert max_rank(findings) == Severity.INFO.rank

    with lab({"/": (200, {}, "ok")}) as server:
        findings = run(builtin_web_hardening.CspEvaluatorAdapter, ctx,
                       target=server.url)
    hits = by_title(findings, "Missing Content-Security-Policy")
    assert hits and hits[0].severity == Severity.MEDIUM


def test_hsts_check(ctx):
    strong = {"/": (200, {"Strict-Transport-Security":
                          "max-age=63072000; includeSubDomains; preload"},
                    "ok")}
    with lab(strong) as server:
        findings = run(builtin_web_hardening.HstsCheckAdapter, ctx, target=server.url)
    assert by_title(findings, "preload-ready")

    weak = {"/": (200, {"Strict-Transport-Security": "max-age=300"}, "ok")}
    with lab(weak) as server:
        findings = run(builtin_web_hardening.HstsCheckAdapter, ctx, target=server.url)
    assert by_title(findings, "below one year")
    assert by_title(findings, "missing includeSubDomains")

    fake_preload = {"/": (200, {"Strict-Transport-Security":
                                "max-age=300; preload"}, "ok")}
    with lab(fake_preload) as server:
        findings = run(builtin_web_hardening.HstsCheckAdapter, ctx, target=server.url)
    hits = by_title(findings, "not preload-ready")
    assert hits and hits[0].severity == Severity.MEDIUM

    with lab({"/": (200, {}, "ok")}) as server:
        findings = run(builtin_web_hardening.HstsCheckAdapter, ctx, target=server.url)
    assert by_title(findings, "Missing Strict-Transport-Security")


def test_exposed_files_check(ctx):
    routes = {
        "/.env": (200, {}, "SECRET_KEY=hunter2secretvalue\nDEBUG=1\n"),
        "/.git/HEAD": (200, {}, "ref: refs/heads/main\n"),
        "/backup.sql": (403, {}, "forbidden"),
    }
    with lab(routes) as server:
        findings = run(builtin_web_hardening.ExposedFilesCheckAdapter, ctx,
                       target=server.url)
    env_hits = by_title(findings, "Exposed file: /.env")
    assert env_hits and env_hits[0].severity == Severity.CRITICAL
    assert by_title(findings, "Exposed file: /.git/HEAD")
    assert by_title(findings, "Exists but protected: /backup.sql")
    blob = " ".join(f.title + f.description + f.evidence for f in findings)
    assert "hunter2secretvalue" not in blob  # secrets never copied out

    with lab() as server:
        findings = run(builtin_web_hardening.ExposedFilesCheckAdapter, ctx,
                       target=server.url)
    assert not by_title(findings, "Exposed file:")
    assert by_title(findings, "Exposed files summary")


def test_directory_listing_check(ctx):
    listing = ("<html><head><title>Index of /uploads</title></head>"
               "<body><h1>Index of /uploads</h1>"
               '<a href="secret-backup.zip">secret-backup.zip</a>'
               "</body></html>")
    with lab({"/uploads/": (200, {}, listing),
              "/": (200, {}, "<html>home</html>")}) as server:
        findings = run(builtin_web_hardening.DirectoryListingCheckAdapter, ctx,
                       target=server.url)
    hits = by_title(findings, "Directory listing enabled at /uploads/")
    assert hits and hits[0].severity == Severity.MEDIUM

    with lab({"/": (200, {}, "<html>home</html>")}) as server:
        findings = run(builtin_web_hardening.DirectoryListingCheckAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "No directory listings")


def test_http_method_tampering_check(ctx):
    def writable(handler):
        if handler.command in ("PUT", "DELETE", "PATCH", "POST"):
            return 204, [], b""
        return 404, [], b"not found"
    with lab(catch_all=writable) as server:
        findings = run(builtin_web_hardening.HttpMethodTamperingCheckAdapter, ctx,
                       target=server.url)
    for method in ("PUT", "DELETE", "PATCH"):
        hits = by_title(findings, f"Write method accepted: {method}")
        assert hits and hits[0].severity == Severity.MEDIUM
    assert by_title(findings, "Method override honoured")
    # Only the sentinel path was touched with write methods.
    write_paths = {path for method, path in server.server.hits
                   if method in ("PUT", "DELETE", "PATCH")}
    assert len(write_paths) == 1
    assert write_paths.pop().startswith("/sentinel-method-probe-")

    def read_only(handler):
        return 404, [], b"not found"
    with lab(catch_all=read_only,
             allowed_methods={"GET", "POST", "HEAD", "OPTIONS"}) as server:
        findings = run(builtin_web_hardening.HttpMethodTamperingCheckAdapter, ctx,
                       target=server.url)
    assert not by_title(findings, "Write method accepted")
    assert by_title(findings, "PUT rejected")
    assert by_title(findings, "override headers not honoured")


def test_rate_limit_probe(ctx):
    counter = {"n": 0}

    def limited(handler):
        counter["n"] += 1
        if counter["n"] > 3:
            return 429, {"Retry-After": "60"}, "slow down"
        return 200, {}, "ok"
    with lab(catch_all=limited) as server:
        findings = run(builtin_web_hardening.RateLimitProbeAdapter, ctx,
                       target=server.url, requests=10)
    assert by_title(findings, "Rate limiting active")
    assert counter["n"] == 4  # stops at the first 429

    with lab(catch_all=lambda h: (200, {}, "ok")) as server:
        findings = run(builtin_web_hardening.RateLimitProbeAdapter, ctx,
                       target=server.url, requests=100)
    hits = by_title(findings, "No rate limiting observed")
    assert hits and hits[0].severity == Severity.LOW
    assert len(server.server.hits) == 20  # hard cap honoured


def test_websocket_probe(ctx):
    def accept_all(request: bytes) -> bytes:
        key = None
        for line in request.decode("iso-8859-1").split("\r\n"):
            if line.lower().startswith("sec-websocket-key:"):
                key = line.split(":", 1)[1].strip()
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
        ).digest()).decode()
        return (f"HTTP/1.1 101 Switching Protocols\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode()

    with fake_tcp(accept_all) as (port, requests):
        findings = run(builtin_web_hardening.WebsocketProbeAdapter, ctx,
                       target=f"http://127.0.0.1:{port}/ws")
    assert by_title(findings, "WebSocket endpoint confirmed")
    hits = by_title(findings, "accepts foreign Origin")
    assert hits and hits[0].severity == Severity.MEDIUM
    assert len(requests) == 2  # plain + foreign-Origin handshake

    def reject(request: bytes) -> bytes:
        return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    with fake_tcp(reject) as (port, _requests):
        findings = run(builtin_web_hardening.WebsocketProbeAdapter, ctx,
                       target=f"http://127.0.0.1:{port}/ws")
    assert by_title(findings, "No WebSocket upgrade accepted")
    assert max_rank(findings) == Severity.INFO.rank


def test_subdomain_takeover_check(ctx):
    dangling = {"/": (404, {}, "<html>There isn't a GitHub Pages site "
                               "here.</html>")}
    with lab(dangling) as server:
        findings = run(builtin_web_hardening.SubdomainTakeoverCheckAdapter, ctx,
                       target=server.url, cname="victim.github.io")
    hits = by_title(findings, "likely takeover")
    assert hits and hits[0].severity == Severity.HIGH

    with lab(dangling) as server:
        findings = run(builtin_web_hardening.SubdomainTakeoverCheckAdapter, ctx,
                       target=server.url)  # no CNAME supplied
    hits = by_title(findings, "Dangling GitHub Pages fingerprint")
    assert hits and hits[0].severity == Severity.MEDIUM

    with lab({"/": (200, {}, "<html>real site</html>")}) as server:
        findings = run(builtin_web_hardening.SubdomainTakeoverCheckAdapter, ctx,
                       target=server.url, cname="victim.github.io")
    assert by_title(findings, "content looks live")
    assert max_rank(findings) == Severity.LOW.rank

    with lab({"/": (200, {}, "<html>real site</html>")}) as server:
        findings = run(builtin_web_hardening.SubdomainTakeoverCheckAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "No subdomain takeover fingerprint")


def test_cache_poisoning_probe(ctx):
    def reflecting(handler):
        host = handler.headers.get("X-Forwarded-Host", "real.example")
        return (200, {"Cache-Control": "public, max-age=300"},
                f'<html><a href="https://{host}/login">login</a></html>')
    with lab(catch_all=reflecting) as server:
        findings = run(builtin_web_hardening.CachePoisoningProbeAdapter, ctx,
                       target=server.url)
    hits = by_title(findings, "cache poisoning risk")
    assert hits and hits[0].severity == Severity.HIGH

    def clean(handler):
        return (200, {"Cache-Control": "public, max-age=300"},
                '<html><a href="https://real.example/login">login</a></html>')
    with lab(catch_all=clean) as server:
        findings = run(builtin_web_hardening.CachePoisoningProbeAdapter, ctx,
                       target=server.url)
    assert by_title(findings, "No unkeyed-header reflection")
    assert max_rank(findings) == Severity.INFO.rank


# ---------------------------------------------------------------------------
# DNS / email pack (fake DNS UDP server)
# ---------------------------------------------------------------------------

# qtype codes: A=1 TXT=16 DS=43 DNSKEY=48 CAA=257


def test_dnssec_check_signed_unsigned_broken(ctx):
    records = {
        ("example.com", 43): [_ds_rdata()],
        ("example.com", 48): [_dnskey_rdata(flags=257),
                              _dnskey_rdata(flags=256)],
        ("example.com", 1): [socket.inet_aton("127.0.0.1")],
    }
    with fake_dns(records, ad_flag=True) as port:
        findings = run(builtin_dns_email.DnssecCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "chain of trust present")
    assert by_title(findings, "AD flag set")
    assert by_title(findings, "DS record published")
    assert max_rank(findings) == Severity.INFO.rank

    with fake_dns({}) as port:
        findings = run(builtin_dns_email.DnssecCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "not DNSSEC-signed")
    assert hits and hits[0].severity == Severity.LOW

    with fake_dns({("example.com", 43): [_ds_rdata()]}) as port:
        findings = run(builtin_dns_email.DnssecCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "Broken DNSSEC")
    assert hits and hits[0].severity == Severity.HIGH

    weak = {("example.com", 43): [_ds_rdata(algorithm=5)],
            ("example.com", 48): [_dnskey_rdata(algorithm=5)]}
    with fake_dns(weak) as port:
        findings = run(builtin_dns_email.DnssecCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "Weak/deprecated DNSSEC algorithm")


def test_caa_check(ctx):
    records = {("example.com", 257): [
        _caa_rdata(0, "issue", "letsencrypt.org"),
        _caa_rdata(0, "iodef", "mailto:security@example.com"),
    ]}
    with fake_dns(records) as port:
        findings = run(builtin_dns_email.CaaCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "CAA records published")
    assert not by_title(findings, "No CAA iodef")
    assert max_rank(findings) == Severity.INFO.rank

    with fake_dns({}) as port:
        findings = run(builtin_dns_email.CaaCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "No CAA records")
    assert hits and hits[0].severity == Severity.LOW

    no_iodef = {("example.com", 257): [_caa_rdata(0, "issue", "digicert.com")]}
    with fake_dns(no_iodef) as port:
        findings = run(builtin_dns_email.CaaCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "No CAA iodef")


def test_mta_sts_check(ctx):
    records = {("_mta-sts.example.com", 16):
               [_txt_rdata("v=STSv1; id=2026122001")]}
    policy = ("version: STSv1\nmode: enforce\n"
              "mx: mail.example.com\nmax_age: 604800\n")
    with lab({"/.well-known/mta-sts.txt": (200, {}, policy)}) as server, \
            fake_dns(records) as port:
        findings = run(builtin_dns_email.MtaStsCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port,
                       policy_url=server.url + "/.well-known/mta-sts.txt")
    assert by_title(findings, "mode: enforce")
    assert max_rank(findings) == Severity.INFO.rank

    testing = policy.replace("enforce", "testing")
    with lab({"/.well-known/mta-sts.txt": (200, {}, testing)}) as server, \
            fake_dns(records) as port:
        findings = run(builtin_dns_email.MtaStsCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port,
                       policy_url=server.url + "/.well-known/mta-sts.txt")
    hits = by_title(findings, "mode: testing")
    assert hits and hits[0].severity == Severity.LOW

    with fake_dns({}) as port:
        findings = run(builtin_dns_email.MtaStsCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "No MTA-STS record")
    assert hits and hits[0].severity == Severity.LOW


def test_tls_rpt_check(ctx):
    records = {("_smtp._tls.example.com", 16):
               [_txt_rdata("v=TLSRPTv1; rua=mailto:tls@example.com,"
                           "https://example.com/tls-reports")]}
    with fake_dns(records) as port:
        findings = run(builtin_dns_email.TlsRptCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "TLS-RPT reporting configured")
    assert max_rank(findings) == Severity.INFO.rank

    with fake_dns({}) as port:
        findings = run(builtin_dns_email.TlsRptCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "No TLS-RPT record")
    assert hits and hits[0].severity == Severity.LOW

    no_rua = {("_smtp._tls.example.com", 16): [_txt_rdata("v=TLSRPTv1")]}
    with fake_dns(no_rua) as port:
        findings = run(builtin_dns_email.TlsRptCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "without rua")
    assert hits and hits[0].severity == Severity.MEDIUM


def test_bimi_check(ctx):
    full = {("default._bimi.example.com", 16): [_txt_rdata(
        "v=BIMI1; l=https://example.com/logo.svg; "
        "a=https://example.com/vmc.pem")]}
    with fake_dns(full) as port:
        findings = run(builtin_dns_email.BimiCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "BIMI record present")
    assert max_rank(findings) == Severity.INFO.rank

    logo_only = {("default._bimi.example.com", 16): [_txt_rdata(
        "v=BIMI1; l=https://example.com/logo.svg")]}
    with fake_dns(logo_only) as port:
        findings = run(builtin_dns_email.BimiCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    hits = by_title(findings, "without Verified Mark Certificate")
    assert hits and hits[0].severity == Severity.LOW

    with fake_dns({}) as port:
        findings = run(builtin_dns_email.BimiCheckAdapter, ctx,
                       target="example.com", dns_server="127.0.0.1",
                       dns_port=port)
    assert by_title(findings, "No BIMI record")


# ---------------------------------------------------------------------------
# Network pack (fake TCP/UDP protocol servers)
# ---------------------------------------------------------------------------

def test_grpc_reflection_probe(ctx):
    settings_frame = (b"\x00\x00\x06\x04\x00\x00\x00\x00\x00"
                      b"\x00\x03\x00\x00\x00\x64")  # SETTINGS + one entry
    with fake_tcp(lambda req: settings_frame) as (port, requests):
        findings = run(builtin_protocols.GrpcReflectionProbeAdapter, ctx,
                       target="127.0.0.1", port=port)
    hits = by_title(findings, "HTTP/2 endpoint detected")
    assert hits and hits[0].severity == Severity.LOW  # cleartext h2c
    assert requests[0].startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

    http11 = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
    with fake_tcp(lambda req: http11) as (port, _requests):
        findings = run(builtin_protocols.GrpcReflectionProbeAdapter, ctx,
                       target="127.0.0.1", port=port)
    assert by_title(findings, "not h2c gRPC")
    assert max_rank(findings) == Severity.INFO.rank


def _ldap_bind_response(code: int, diagnostic: str = "") -> bytes:
    body = (_ber_integer(code, tag=0x0A) + _ber_tlv(0x04, b"")
            + _ber_tlv(0x04, diagnostic.encode()))
    return _ber_tlv(0x30, _ber_integer(1) + _ber_tlv(0x61, body))


def test_ldap_anonymous_bind_check(ctx):
    with fake_tcp(lambda req: _ldap_bind_response(0)) as (port, requests):
        findings = run(builtin_protocols.LdapAnonymousBindCheckAdapter, ctx,
                       target="127.0.0.1", port=port)
    hits = by_title(findings, "anonymous bind accepted")
    assert hits and hits[0].severity == Severity.HIGH
    # Request really is an anonymous bind: empty DN + empty simple auth.
    assert b"\x60" in requests[0] and requests[0].endswith(b"\x80\x00") \
        or b"\x04\x00\x80\x00" in requests[0]

    rejected = _ldap_bind_response(49, "invalid credentials")
    with fake_tcp(lambda req: rejected) as (port, _requests):
        findings = run(builtin_protocols.LdapAnonymousBindCheckAdapter, ctx,
                       target="127.0.0.1", port=port)
    assert by_title(findings, "anonymous bind rejected")
    assert max_rank(findings) == Severity.INFO.rank


def _smb2_negotiate_response(security_mode: int) -> bytes:
    header = b"\xfeSMB" + b"\x00" * 60  # 64-byte SMB2 header
    body = struct.pack("<HHH", 65, security_mode, 0x0311) + b"\x00" * 50
    packet = header + body
    return b"\x00" + len(packet).to_bytes(3, "big") + packet


def _smb1_negotiate_response(security_mode: int) -> bytes:
    packet = (b"\xffSMB" + b"\x00" * 28 + bytes([17])
              + struct.pack("<H", 0) + bytes([security_mode])
              + b"\x00" * 30)
    return b"\x00" + len(packet).to_bytes(3, "big") + packet


def test_smb_signing_check(ctx):
    # Signing enabled (0x0001) but not required (0x0002 clear).
    with fake_tcp(lambda req: _smb2_negotiate_response(0x0001)) as (port, reqs):
        findings = run(builtin_protocols.SmbSigningCheckAdapter, ctx,
                       target="127.0.0.1", port=port)
    hits = by_title(findings, "enabled but not required")
    assert hits and hits[0].severity == Severity.MEDIUM
    assert b"\xffSMB" in reqs[0] and b"SMB 2.002" in reqs[0]

    with fake_tcp(lambda req: _smb2_negotiate_response(0x0003)) as (port, _r):
        findings = run(builtin_protocols.SmbSigningCheckAdapter, ctx,
                       target="127.0.0.1", port=port)
    assert by_title(findings, "SMB signing required")
    assert max_rank(findings) == Severity.INFO.rank

    with fake_tcp(lambda req: _smb2_negotiate_response(0x0000)) as (port, _r):
        findings = run(builtin_protocols.SmbSigningCheckAdapter, ctx,
                       target="127.0.0.1", port=port)
    hits = by_title(findings, "SMB signing disabled")
    assert hits and hits[0].severity == Severity.HIGH

    with fake_tcp(lambda req: _smb1_negotiate_response(0x0F)) as (port, _r):
        findings = run(builtin_protocols.SmbSigningCheckAdapter, ctx,
                       target="127.0.0.1", port=port)
    hits = by_title(findings, "SMB1 negotiated")
    assert hits and hits[0].severity == Severity.HIGH


def test_ntp_check(ctx):
    def vulnerable(data: bytes):
        mode = data[0] & 0x7
        if mode == 3:  # normal client query -> server reply stratum 2
            return bytes([0x24, 2]) + b"\x00" * 46
        if mode == 7:  # monlist answered: mode 7, request code 42
            return bytes([0x97, 0x00, 0x03, 42]) + b"\x00" * 100
        return None
    with fake_udp(vulnerable) as (port, requests):
        findings = run(builtin_protocols.NtpCheckAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5)
    assert by_title(findings, "NTP service responding")
    hits = by_title(findings, "monlist enabled")
    assert hits and hits[0].severity == Severity.HIGH
    assert len(requests) == 2  # one time query + one detection packet

    def hardened(data: bytes):
        if data[0] & 0x7 == 3:
            return bytes([0x24, 2]) + b"\x00" * 46
        return None  # mode 7 silently dropped
    with fake_udp(hardened) as (port, _requests):
        findings = run(builtin_protocols.NtpCheckAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5)
    assert by_title(findings, "monlist not answered")
    assert max_rank(findings) == Severity.INFO.rank

    with fake_udp(lambda data: None) as (port, _requests):
        findings = run(builtin_protocols.NtpCheckAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5)
    assert by_title(findings, "No NTP response")


def _snmp_get_response(community: bytes, sys_descr: bytes) -> bytes:
    oid = bytes([0x06, 8, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00])
    varbind = _ber_tlv(0x30, oid + _ber_tlv(0x04, sys_descr))
    pdu = _ber_tlv(0xA2, _ber_integer(1) + _ber_integer(0)
                   + _ber_integer(0) + _ber_tlv(0x30, varbind))
    return _ber_tlv(0x30, _ber_integer(0) + _ber_tlv(0x04, community) + pdu)


def test_snmp_community_check(ctx):
    def agent(data: bytes):
        if b"public" in data:
            return _snmp_get_response(b"public", b"Linux lab-router 5.4")
        return None
    with fake_udp(agent) as (port, requests):
        findings = run(builtin_protocols.SnmpCommunityCheckAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5)
    hits = by_title(findings, "community 'public' accepted")
    assert hits and hits[0].severity == Severity.HIGH
    assert "lab-router" in hits[0].evidence
    assert b"public" in requests[0]

    with fake_udp(lambda data: None) as (port, _requests):
        findings = run(builtin_protocols.SnmpCommunityCheckAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5,
                       communities="public,private")
    assert by_title(findings, "No SNMP response")
    assert max_rank(findings) == Severity.INFO.rank


def test_upnp_discovery(ctx):
    ssdp = (b"HTTP/1.1 200 OK\r\n"
            b"CACHE-CONTROL: max-age=1800\r\n"
            b"LOCATION: http://127.0.0.1:1900/description.xml\r\n"
            b"SERVER: Linux/5.4 UPnP/1.1 LabRouter/1.0\r\n"
            b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            b"USN: uuid:1234::urn:schemas-upnp-org:device:"
            b"InternetGatewayDevice:1\r\n\r\n")
    with fake_udp(lambda data: ssdp) as (port, requests):
        findings = run(builtin_protocols.UpnpDiscoveryAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5)
    hits = by_title(findings, "UPnP/SSDP service responding")
    assert hits and hits[0].severity == Severity.MEDIUM
    assert "LabRouter" in hits[0].evidence
    assert requests[0].startswith(b"M-SEARCH * HTTP/1.1")
    assert b"ssdp:discover" in requests[0]

    with fake_udp(lambda data: None) as (port, _requests):
        findings = run(builtin_protocols.UpnpDiscoveryAdapter, ctx,
                       target="127.0.0.1", port=port, timeout=0.5)
    assert by_title(findings, "No SSDP/UPnP response")
    assert max_rank(findings) == Severity.INFO.rank
