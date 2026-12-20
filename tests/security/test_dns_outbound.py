"""mandatory DNS validation, redirect guard, IP pinning, TLS.

Fake resolvers and 127.0.0.1 lab servers only; no external network.
"""
from __future__ import annotations

import http.server
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from sentinel.adapters.builtin_protocols import _tcp_exchange
from sentinel.adapters.builtin_web import (
    HttpProbeAdapter,
    OutboundBlockedError,
    TlsInspectAdapter,
    _fetch_following,
    _http_request,
)
from sentinel.core.context import ExecutionContext
from sentinel.core.dns_guard import (
    DnsGuardError,
    classify_ip,
    validate_host,
    validate_target,
)
from sentinel.core.models import Finding, ParamSpec, Severity, ToolResult, ToolSpec
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope

PUBLIC = "93.184.216.34"
PUBLIC2 = "93.184.216.35"


def resolver(mapping):
    def resolve(host):
        if host not in mapping:
            raise OSError(f"NXDOMAIN {host}")
        return list(mapping[host])
    return resolve


def sequence_resolver(sequence):
    calls = {"n": 0}

    def resolve(host):
        index = min(calls["n"], len(sequence) - 1)
        calls["n"] += 1
        return list(sequence[index])
    resolve.calls = calls
    return resolve


# ---------------------------------------------------------------------------
# Classification edge cases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ip,category", [
    (PUBLIC, "global"),
    ("2606:2800:220:1:248:1893:25c:1946", "global"),
    ("::ffff:127.0.0.1", "loopback"),          # v4-mapped
    ("::127.0.0.1", "loopback"),               # v4-compatible (was "global")
    ("::ffff:169.254.169.254", "metadata"),    # mapped metadata
    ("64:ff9b::a9fe:a9fe", "metadata"),        # NAT64-embedded metadata
    ("64:ff9b::a00:1", "private"),             # NAT64-embedded 10.0.0.1
    ("64:ff9b::808:808", "global"),            # NAT64-embedded 8.8.8.8
    ("fec0::1", "private"),                    # site-local (was "global")
    ("fe80::1%eth0", "link_local"),            # zone id
    ("fd00:ec2::254", "metadata"),
    ("169.254.169.254", "metadata"),
    ("100.64.0.1", "cgnat"),
    ("198.18.0.1", "benchmarking"),
    ("192.0.2.1", "documentation"),
    ("203.0.113.1", "documentation"),
    ("2001:db8::1", "documentation"),
    ("240.0.0.1", "reserved"),
    ("255.255.255.255", "reserved"),
    ("224.0.0.1", "multicast"),
    ("0.0.0.0", "unspecified"),
    ("::", "unspecified"),
    ("10.0.0.1", "private"),
    ("::1", "loopback"),
])
def test_classify_edge_cases(ip, category):
    assert classify_ip(ip) == category


def test_embedded_metadata_blocked_as_answer():
    with pytest.raises(DnsGuardError):
        validate_host("example.com", resolver=resolver(
            {"example.com": ["64:ff9b::a9fe:a9fe"]}))
    with pytest.raises(DnsGuardError):
        validate_host("example.com", resolver=resolver(
            {"example.com": ["::127.0.0.1"]}))


# ---------------------------------------------------------------------------
# Resolution consistency / rebinding / mixed answers
# ---------------------------------------------------------------------------

def test_consistency_public_then_private_is_rebinding():
    resolve = sequence_resolver([[PUBLIC], ["10.0.0.1"]])
    with pytest.raises(DnsGuardError):
        validate_host("example.com", resolver=resolve, resolutions=2)


def test_consistency_public_then_different_public_is_rebinding():
    resolve = sequence_resolver([[PUBLIC], [PUBLIC2]])
    with pytest.raises(DnsGuardError) as excinfo:
        validate_host("example.com", resolver=resolve, resolutions=2)
    assert excinfo.value.kind == "rebinding"


def test_consistency_same_set_reordered_ok():
    resolve = sequence_resolver([[PUBLIC, PUBLIC2], [PUBLIC2, PUBLIC]])
    pinned = validate_host("example.com", resolver=resolve, resolutions=2)
    assert set(pinned.ips) == {PUBLIC, PUBLIC2}


def test_consistency_second_resolution_failure_is_rebinding():
    calls = {"n": 0}

    def resolve(host):
        calls["n"] += 1
        if calls["n"] == 1:
            return [PUBLIC]
        raise OSError("SERVFAIL")

    with pytest.raises(DnsGuardError) as excinfo:
        validate_host("example.com", resolver=resolve, resolutions=2)
    assert excinfo.value.kind == "rebinding"


@pytest.mark.parametrize("answers", [
    [PUBLIC, "10.0.0.1"],
    [PUBLIC, "169.254.169.254"],
    [PUBLIC, "::ffff:127.0.0.1"],
    ["2606:2800:220:1:248:1893:25c:1946", "fe80::1"],
])
def test_mixed_answers_blocked_wholesale(answers):
    with pytest.raises(DnsGuardError):
        validate_host("example.com",
                      resolver=resolver({"example.com": answers}),
                      resolutions=2)


def test_metadata_only_with_explicit_scope():
    with pytest.raises(DnsGuardError):
        validate_host("169.254.169.254")
    scope = Scope(ips=["169.254.169.254"])
    assert validate_host("169.254.169.254", scope=scope).ips == \
        ("169.254.169.254",)


def test_lab_localhost_explicitly_scoped_still_works():
    def explode(host):
        raise AssertionError("resolver must not be called")

    scope = Scope(allow_localhost=True)
    assert validate_host("localhost", scope=scope,
                         resolver=explode).ips == ("127.0.0.1",)
    assert validate_host("127.0.0.1", scope=scope,
                         resolver=explode).ips == ("127.0.0.1",)
    assert validate_host("[::1]:8080", scope=scope,
                         resolver=explode).ips == ("::1",)
    # ...but not without the explicit scope.
    with pytest.raises(DnsGuardError):
        validate_host("localhost", resolver=explode)


def test_cidr_target_preflight():
    scope = Scope(cidrs=["10.0.0.0/8"])
    pinned = validate_target("10.1.0.0/24", scope=scope)
    assert pinned.ips == ("10.1.0.0", "10.1.0.255")
    # Range extending beyond scope is refused.
    with pytest.raises(DnsGuardError):
        validate_target("10.0.0.0/7", scope=scope)
    # Private range with no scope entry is refused.
    with pytest.raises(DnsGuardError):
        validate_target("192.168.0.0/24", scope=Scope(domains=["x.example"]))


# ---------------------------------------------------------------------------
# Registry: mandatory, cannot be opted out
# ---------------------------------------------------------------------------

class _StubNetwork:
    def __init__(self, category="test"):
        self.spec = ToolSpec(
            name=f"stub_net_{category}", category=category,
            description="stub", kind="builtin", network=True,
            target_param="target",
            params=[ParamSpec("target", required=True)])
        self.executed = []

    def execute(self, ctx, params):
        self.executed.append(params["target"])
        return ToolResult(tool=self.spec.name, target=params["target"],
                          ok=True, findings=[Finding(
                              tool=self.spec.name, target=params["target"],
                              title="ran", severity=Severity.INFO)])


def _registry_with(adapter):
    reg = Registry()
    reg.register(adapter)
    return reg


def test_registry_dns_mandatory_even_if_dns_guard_false():
    adapter = _StubNetwork()
    ctx = ExecutionContext(
        scope=Scope(domains=["example.com"]), dns_guard=False,
        dns_resolver=resolver({"example.com": ["10.0.0.1"]}))
    result = _registry_with(adapter).run_tool(
        adapter.spec.name, ctx, {"target": "example.com"})
    assert not result.ok and "dns guard" in result.error
    assert adapter.executed == []


def test_registry_dns_rebinding_between_resolutions_blocked():
    adapter = _StubNetwork()
    ctx = ExecutionContext(
        scope=Scope(domains=["example.com"]),
        dns_resolver=sequence_resolver([[PUBLIC], ["169.254.169.254"]]))
    result = _registry_with(adapter).run_tool(
        adapter.spec.name, ctx, {"target": "example.com"})
    assert not result.ok and "dns guard" in result.error
    assert adapter.executed == []


def test_registry_public_answer_runs_and_pin_cached():
    adapter = _StubNetwork()
    ctx = ExecutionContext(
        scope=Scope(domains=["example.com"]),
        dns_resolver=resolver({"example.com": [PUBLIC]}))
    result = _registry_with(adapter).run_tool(
        adapter.spec.name, ctx, {"target": "example.com"})
    assert result.ok and adapter.executed == ["example.com"]
    assert ctx.dns_pins["example.com"].ips == (PUBLIC,)


def test_registry_localhost_lab_runs_without_resolver():
    adapter = _StubNetwork()

    def explode(host):
        raise AssertionError("resolver must not be called for localhost")

    ctx = ExecutionContext(scope=Scope(allow_localhost=True),
                           dns_resolver=explode)
    result = _registry_with(adapter).run_tool(
        adapter.spec.name, ctx, {"target": "http://127.0.0.1:8080/"})
    assert result.ok


def test_registry_metadata_target_blocked():
    adapter = _StubNetwork()
    ctx = ExecutionContext(scope=Scope(cidrs=["169.254.0.0/16"]))
    # Scope CIDR contains it, so policy passes; explicit scope entry
    # permits it at the DNS layer too (deliberate engagement).
    result = _registry_with(adapter).run_tool(
        adapter.spec.name, ctx, {"target": "169.254.169.254"})
    assert result.ok
    # Without that scope entry it never reaches the adapter.
    adapter2 = _StubNetwork()
    ctx2 = ExecutionContext(scope=Scope(domains=["example.com"]))
    result2 = _registry_with(adapter2).run_tool(
        adapter2.spec.name, ctx2, {"target": "169.254.169.254"})
    assert not result2.ok and adapter2.executed == []


def test_registry_dns_query_tool_tolerates_no_resolution_only():
    adapter = _StubNetwork(category="dns")

    def nxdomain(host):
        raise OSError("NXDOMAIN")

    ctx = ExecutionContext(scope=Scope(domains=["example.com"]),
                           dns_resolver=nxdomain)
    result = _registry_with(adapter).run_tool(
        adapter.spec.name, ctx, {"target": "example.com"})
    assert result.ok  # connects to a resolver, not the target

    adapter2 = _StubNetwork(category="dns")
    ctx2 = ExecutionContext(
        scope=Scope(domains=["example.com"]),
        dns_resolver=resolver({"example.com": ["10.0.0.1"]}))
    result2 = _registry_with(adapter2).run_tool(
        adapter2.spec.name, ctx2, {"target": "example.com"})
    assert not result2.ok and adapter2.executed == []


# ---------------------------------------------------------------------------
# Built-in HTTP: pinning, Host header, redirects
# ---------------------------------------------------------------------------

class _Lab:
    """Local HTTP server recording hits and Host headers."""

    def __init__(self, routes, host="127.0.0.1"):
        self.routes = routes
        self.hits = []
        lab = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                lab.hits.append((self.path, self.headers.get("Host")))
                status, headers, body = lab.routes.get(
                    self.path, (404, {}, "not found"))
                payload = body.encode()
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        class Server(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

        self.server = Server((host, 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.02),
            daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _lab_ctx(resolver_map, domains=("lab.example", "lab2.example")):
    return ExecutionContext(
        scope=Scope(domains=list(domains), ips=["127.0.0.1"]),
        dns_resolver=resolver(resolver_map), timeout=10)


def test_http_pinned_to_validated_ip_with_host_header():
    with _Lab({"/": (200, {}, "hello")}) as lab:
        resolve = sequence_resolver([["127.0.0.1"], ["127.0.0.1"]])
        ctx = ExecutionContext(
            scope=Scope(domains=["lab.example"], ips=["127.0.0.1"]),
            dns_resolver=resolve, timeout=10)
        resp = _http_request(f"http://lab.example:{lab.port}/",
                             timeout=5, ctx=ctx)
        assert resp["status"] == 200 and resp["body"] == b"hello"
        assert resp["pinned_ips"] == ["127.0.0.1"]
        # Host header keeps the hostname, not the pinned IP.
        assert lab.hits == [("/", f"lab.example:{lab.port}")]
        assert resolve.calls["n"] == 2  # two compared resolutions
        # Second request reuses the fresh pin: no re-resolution, so a
        # later rebinding answer cannot redirect the connection.
        resp2 = _http_request(f"http://lab.example:{lab.port}/",
                              timeout=5, ctx=ctx)
        assert resp2["status"] == 200
        assert resolve.calls["n"] == 2


def test_http_rebinding_answer_blocked_before_connect():
    with _Lab({"/": (200, {}, "hello")}) as lab:
        ctx = ExecutionContext(
            scope=Scope(domains=["lab.example"], ips=["127.0.0.1"]),
            dns_resolver=sequence_resolver([[PUBLIC], ["127.0.0.1"]]),
            timeout=10)
        with pytest.raises(OutboundBlockedError):
            _http_request(f"http://lab.example:{lab.port}/",
                          timeout=5, ctx=ctx)
        assert lab.hits == []


def test_redirect_to_private_canary_blocked_and_not_requested():
    with _Lab({"/": (200, {}, "canary")}, host="127.0.0.2") as canary, \
            _Lab({"/": (302, {"Location":
                              f"http://127.0.0.2:{canary.port}/"}, "")}) as lab:
        ctx = _lab_ctx({"lab.example": ["127.0.0.1"]})
        with pytest.raises(OutboundBlockedError) as excinfo:
            _fetch_following(f"http://lab.example:{lab.port}/",
                             timeout=5, ctx=ctx)
        assert excinfo.value.location == f"http://127.0.0.2:{canary.port}/"
        assert canary.hits == []  # redirect destination never requested


def test_redirect_to_metadata_and_out_of_scope_blocked():
    for location in ("http://169.254.169.254/latest/meta-data/",
                     "http://other.example/",
                     "file:///etc/passwd",
                     "http://user:pass@lab.example/"):
        with _Lab({"/": (302, {"Location": location}, "")}) as lab:
            ctx = _lab_ctx({"lab.example": ["127.0.0.1"],
                            "other.example": [PUBLIC]})
            with pytest.raises(OutboundBlockedError):
                _fetch_following(f"http://lab.example:{lab.port}/",
                                 timeout=5, ctx=ctx)


def test_redirect_same_host_and_in_scope_host_followed():
    with _Lab({"/": (302, {"Location": "/final"}, ""),
               "/final": (200, {}, "done")}) as lab:
        ctx = _lab_ctx({"lab.example": ["127.0.0.1"]})
        resp, chain = _fetch_following(f"http://lab.example:{lab.port}/",
                                       timeout=5, ctx=ctx)
        assert resp["status"] == 200 and len(chain) == 2

    with _Lab({"/": (200, {}, "second")}) as lab2, \
            _Lab({"/": (302, {"Location":
                              f"http://lab2.example:{lab2.port}/"}, "")}) as lab:
        ctx = _lab_ctx({"lab.example": ["127.0.0.1"],
                        "lab2.example": ["127.0.0.1"]})
        resp, chain = _fetch_following(f"http://lab.example:{lab.port}/",
                                       timeout=5, ctx=ctx)
        assert resp["body"] == b"second" and len(chain) == 2


def test_http_probe_reports_blocked_redirect_as_finding():
    with _Lab({"/": (302, {"Location": "http://169.254.169.254/"}, "")}) as lab:
        ctx = _lab_ctx({"lab.example": ["127.0.0.1"]})
        findings = HttpProbeAdapter().run_local(
            ctx, {"target": f"http://lab.example:{lab.port}/", "timeout": 5})
        titles = [f.title for f in findings]
        assert "Redirect to blocked destination refused" in titles


def test_http_ipv6_loopback_and_mapped_literal():
    with _Lab({"/": (200, {}, "v4")}) as lab:
        ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)
        resp = _http_request(
            f"http://[::ffff:127.0.0.1]:{lab.port}/", timeout=5, ctx=ctx)
        assert resp["status"] == 200 and resp["pinned_ips"] == ["127.0.0.1"]
    try:
        lab6 = _Lab({"/": (200, {}, "v6")}, host="::1")
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    with lab6:
        ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)
        resp = _http_request(f"http://[::1]:{lab6.port}/",
                             timeout=5, ctx=ctx)
        assert resp["status"] == 200 and resp["pinned_ips"] == ["::1"]
        assert lab6.hits[0][1] == f"[::1]:{lab6.port}"


def test_http_private_without_scope_blocked():
    with _Lab({"/": (200, {}, "hello")}) as lab:
        ctx = ExecutionContext(scope=Scope(domains=["lab.example"]),
                               dns_resolver=resolver(
                                   {"lab.example": ["127.0.0.1"]}),
                               timeout=10)
        with pytest.raises(OutboundBlockedError):
            _http_request(f"http://lab.example:{lab.port}/",
                          timeout=5, ctx=ctx)
        assert lab.hits == []


# ---------------------------------------------------------------------------
# TLS: verified ordinary transport vs explicit cert inspection
# ---------------------------------------------------------------------------

def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True,
                   capture_output=True, text=True)


@pytest.fixture()
def self_signed_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", "key.pem",
             "-out", "cert.pem", "-days", "2", "-nodes",
             "-subj", "/CN=localhost", cwd=tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    lab = _Lab({"/": (200, {}, "secret")})
    lab.server.socket = context.wrap_socket(lab.server.socket,
                                            server_side=True)
    with lab:
        yield lab


def test_ordinary_https_enforces_cert_verification(self_signed_server):
    lab = self_signed_server
    ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)
    with pytest.raises(ssl.SSLCertVerificationError):
        _http_request(f"https://127.0.0.1:{lab.port}/", timeout=5, ctx=ctx)
    findings = HttpProbeAdapter().run_local(
        ctx, {"target": f"https://127.0.0.1:{lab.port}/", "timeout": 5})
    assert [f.title for f in findings] == \
        ["TLS certificate verification failed"]


def test_tls_inspect_records_verification_failure_as_evidence(
        self_signed_server):
    lab = self_signed_server
    ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)
    findings = TlsInspectAdapter().run_local(
        ctx, {"target": "127.0.0.1", "port": lab.port, "timeout": 5})
    titles = [f.title for f in findings]
    assert any("Self-signed" in t or "verification failed" in t
               for t in titles)
    evidence = " ".join(f.evidence for f in findings)
    assert "cert-inspection mode" in evidence
    assert "not trusted" in evidence


def test_net2_tls_exchange_enforces_verification(self_signed_server):
    lab = self_signed_server
    with pytest.raises(ssl.SSLCertVerificationError):
        _tcp_exchange("127.0.0.1", lab.port, b"", timeout=5,
                      use_tls=True, server_hostname="127.0.0.1")


@pytest.fixture()
def ca_signed_lab(tmp_path, monkeypatch):
    """HTTPS lab with a CA-signed cert for lab.example; records SNI."""
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca-key.pem",
             "-out", "ca.pem", "-days", "2", "-nodes", "-subj", "/CN=Test CA",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             cwd=tmp_path)
    _openssl("req", "-newkey", "rsa:2048", "-keyout", "key.pem",
             "-out", "csr.pem", "-nodes", "-subj", "/CN=lab.example",
             cwd=tmp_path)
    (tmp_path / "ext.cnf").write_text(
        "subjectAltName=DNS:lab.example\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n")
    _openssl("x509", "-req", "-in", "csr.pem", "-CA", "ca.pem",
             "-CAkey", "ca-key.pem", "-CAcreateserial", "-out", "cert.pem",
             "-days", "2", "-extfile", "ext.cnf", cwd=tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "ca.pem"))
    sni_seen = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    context.sni_callback = lambda sock, name, ctx: sni_seen.append(name)
    lab = _Lab({"/": (200, {}, "verified")})
    lab.server.socket = context.wrap_socket(lab.server.socket,
                                            server_side=True)
    with lab:
        yield lab, sni_seen


def test_https_pinned_ip_with_sni_and_hostname_verification(ca_signed_lab):
    lab, sni_seen = ca_signed_lab
    ctx = _lab_ctx({"lab.example": ["127.0.0.1"]})
    resp = _http_request(f"https://lab.example:{lab.port}/",
                         timeout=5, ctx=ctx)
    assert resp["status"] == 200 and resp["body"] == b"verified"
    assert resp["pinned_ips"] == ["127.0.0.1"]
    # SNI + Host use the hostname even though TCP went to the pinned IP,
    # and hostname verification passed against lab.example (the cert
    # has no IP SAN, so verifying against 127.0.0.1 would have failed).
    assert sni_seen == ["lab.example"]
    assert lab.hits == [("/", f"lab.example:{lab.port}")]
