"""Built-in network protocol adapters, extended pack, for N0PERM SENTINEL.

Tools: grpc_reflection_probe, ldap_anonymous_bind_check,
smb_signing_check, ntp_check, snmp_community_check, upnp_discovery.

All probes are detection-only and scope-gated twice (registry +
run_local re-check, like builtin_network): no credentials are guessed
beyond the well-known SNMP community strings the operator asks to
test, the LDAP bind is the anonymous empty-DN bind, the NTP monlist
request is a single detection packet (never amplified traffic), and
SSDP discovery is unicast to the in-scope target, never multicast.

UDP probes use one connected socket per invocation, which also works
in sandboxes that block sendto() to unconnected sockets.
"""
from __future__ import annotations

import re
import socket
import ssl
import struct

from sentinel.adapters.base import BuiltinAdapter, get_bool, get_int, get_str
from sentinel.adapters.builtin_network import (
    _clean_host,
    _effective_timeout,
    _require_scope,
)
from sentinel.adapters.builtin_web import OutboundBlockedError, _pinned_for_host
from sentinel.core.models import ParamSpec, Severity, ToolSpec


def _net_params(default_port: int, extra: list | None = None) -> list:
    params = [
        ParamSpec("target", "string", required=True,
                  description="Host or IP (must be in scope)"),
        ParamSpec("timeout", "integer", default=5,
                  description="Per-operation timeout in seconds"),
        ParamSpec("port", "integer", default=default_port,
                  description=f"Port to probe (default {default_port})"),
    ]
    return params + (extra or [])


def _prepare(ctx, params, default_port: int):
    """Clean + scope-check target, resolve, validate port."""
    host = _clean_host(get_str(params, "target"))
    _require_scope(ctx, host)
    timeout = _effective_timeout(ctx, params)
    port = get_int(params, "port", default_port)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return host, port, timeout


def _resolve_or_finding(adapter, host: str, ctx=None):
    """Scope/DNS-validate and pin the target; return (pinned_ip, None).

    Replaces the old unvalidated re-resolution: the probe connects to
    exactly the address that passed the DNS guard (rebinding-safe),
    and private/metadata answers are refused unless explicitly in
    scope.
    """
    try:
        return _pinned_for_host(host, ctx=ctx).primary_ip, None
    except OutboundBlockedError as exc:
        if "resolution failed" in exc.reason or \
                "no DNS answers" in exc.reason:
            return None, [adapter.finding(
                host, "Target does not resolve", Severity.LOW,
                "Hostname could not be resolved, so the probe was "
                "not sent.", evidence=exc.reason)]
        return None, [adapter.finding(
            host, "Outbound connection blocked by DNS/scope guard",
            Severity.MEDIUM,
            "The target failed scope or DNS-rebinding validation, "
            "so the probe was not sent.", evidence=exc.reason)]


def _tcp_exchange(ip: str, port: int, payload: bytes, timeout: float,
                  max_bytes: int = 8192, read_timeout: float | None = None,
                  use_tls: bool = False, server_hostname: str | None = None,
                  alpn: list | None = None):
    """Send payload, read until timeout/EOF/max_bytes.

    Returns (data, tls_alpn_or_None). Raises OSError on connect failure.
    """
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    selected_alpn = None
    try:
        raw.connect((ip, port))
        sock = raw
        if use_tls:
            # Ordinary TLS transport: certificate + hostname
            # verification enforced (SNI = original hostname). This
            # is not a certificate-inspection tool; tls_inspect is.
            context = ssl.create_default_context()
            if alpn:
                context.set_alpn_protocols(alpn)
            sock = context.wrap_socket(
                raw, server_hostname=server_hostname or ip)
            selected_alpn = sock.selected_alpn_protocol()
        sock.settimeout(read_timeout if read_timeout is not None else timeout)
        if payload:
            sock.sendall(payload)
        data = b""
        while len(data) < max_bytes:
            try:
                chunk = sock.recv(min(4096, max_bytes - len(data)))
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            data += chunk
        return data, selected_alpn
    finally:
        raw.close()


class _UdpPeer:
    """Connected UDP socket to one target (send/recv, no sendto)."""

    def __init__(self, ip: str, port: int, timeout: float):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self.sock.connect((ip, port))

    def exchange(self, payload: bytes, timeout: float | None = None,
                 max_bytes: int = 4096) -> bytes | None:
        """Send and wait for one reply; None on timeout/refused."""
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            self.sock.send(payload)
            return self.sock.recv(max_bytes)
        except (socket.timeout, TimeoutError, ConnectionRefusedError):
            return None

    def recv_more(self, timeout: float, max_bytes: int = 4096) -> bytes | None:
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(max_bytes)
        except (socket.timeout, TimeoutError, ConnectionRefusedError):
            return None

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _no_answer(adapter, label, what):
    return [adapter.finding(
        label, f"No {what} response", Severity.INFO,
        "The probe got no reply; the service is absent, filtered, or "
        "does not answer this request type.")]


# --------------------------------------------------------------------------
# grpc_reflection_probe
# --------------------------------------------------------------------------

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_H2_FRAME_TYPES = {0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM",
                   4: "SETTINGS", 5: "PUSH_PROMISE", 6: "PING",
                   7: "GOAWAY", 8: "WINDOW_UPDATE", 9: "CONTINUATION"}


def _parse_h2_frames(data: bytes) -> list[tuple[int, int, int, bytes]]:
    """Parse complete HTTP/2 frames: (type, flags, stream_id, payload)."""
    frames = []
    offset = 0
    while offset + 9 <= len(data):
        length = int.from_bytes(data[offset:offset + 3], "big")
        frame_type = data[offset + 3]
        flags = data[offset + 4]
        stream_id = struct.unpack("!I", data[offset + 5:offset + 9])[0] \
            & 0x7FFFFFFF
        end = offset + 9 + length
        if end > len(data):
            break
        frames.append((frame_type, flags, stream_id, data[offset + 9:end]))
        offset = end
    return frames


class GrpcReflectionProbeAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="grpc_reflection_probe",
        category="network",
        description="Detect gRPC-style HTTP/2 endpoints: send the HTTP/2 "
                    "prior-knowledge client preface (h2c) plus an empty "
                    "SETTINGS frame and parse the server's frames. Flags "
                    "cleartext h2c; reflection itself is not enumerated "
                    "(that needs full HPACK/protobuf), so a detected "
                    "endpoint is reported for follow-up with a real gRPC "
                    "client. Optional TLS+ALPN mode.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_net_params(50051, [
            ParamSpec("use_tls", "boolean", default=False,
                      description="Probe over TLS with ALPN h2 instead of "
                                  "cleartext h2c"),
        ]),
    )

    def run_local(self, ctx, params):
        host, port, timeout = _prepare(ctx, params, 50051)
        ip, error = _resolve_or_finding(self, host, ctx=ctx)
        if error:
            return error
        use_tls = get_bool(params, "use_tls", False)
        label = f"{host}:{port}"
        # Empty SETTINGS frame: length 0, type 4, flags 0, stream 0.
        payload = _H2_PREFACE + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        try:
            data, alpn = _tcp_exchange(
                ip, port, payload, timeout, max_bytes=16384,
                read_timeout=min(timeout, 3.0), use_tls=use_tls,
                server_hostname=host, alpn=["h2"] if use_tls else None)
        except (OSError, ssl.SSLError) as exc:
            return [self.finding(
                label, "Connection failed", Severity.INFO,
                "Could not connect; the port is closed or filtered.",
                evidence=f"{type(exc).__name__}: {exc}")]
        if not data:
            return _no_answer(self, label, "HTTP/2")
        if data.startswith(b"HTTP/"):
            first_line = data.split(b"\r\n", 1)[0].decode("iso-8859-1",
                                                          "replace")
            return [self.finding(
                label, "HTTP/1.x service, not h2c gRPC", Severity.INFO,
                "The service answered the HTTP/2 preface with HTTP/1.x, "
                "so it is not a cleartext HTTP/2 (gRPC) endpoint.",
                evidence=first_line[:200])]
        frames = _parse_h2_frames(data)
        if not frames:
            return [self.finding(
                label, "Unrecognised response to HTTP/2 preface",
                Severity.INFO,
                "The service replied but not with parseable HTTP/2 frames.",
                evidence=f"{len(data)} bytes: {data[:64].hex()}")]
        frame_names = [_H2_FRAME_TYPES.get(t, f"type{t}")
                       for t, _f, _s, _p in frames]
        settings = [p for t, _f, _s, p in frames if t == 4]
        goaway = [p for t, _f, _s, p in frames if t == 7]
        evidence = (f"frames={frame_names} alpn={alpn or '(none)'} "
                    f"bytes={len(data)}")
        if settings:
            findings = [self.finding(
                label,
                "HTTP/2 endpoint detected (gRPC candidate)",
                Severity.LOW if not use_tls else Severity.INFO,
                "The server answered the client preface with its own "
                "SETTINGS frame, confirming HTTP/2"
                + (" over cleartext h2c: gRPC traffic (including any "
                   "metadata/tokens) is unencrypted on the wire."
                   if not use_tls else
                   " over TLS" + (f" (ALPN {alpn})." if alpn else "."))
                + " If this is gRPC, check whether server reflection is "
                  "enabled in production (it discloses every service/"
                  "method) with a real client, e.g. grpcurl list.",
                evidence=evidence)]
            return findings
        if goaway:
            return [self.finding(
                label, "HTTP/2 GOAWAY in response to preface",
                Severity.INFO,
                "The server speaks HTTP/2 but immediately sent GOAWAY, "
                "rejecting prior-knowledge h2c (it may require TLS/ALPN "
                "or HTTP/1.1 upgrade). Retry with use_tls=true.",
                evidence=evidence)]
        return [self.finding(
            label, "HTTP/2 frames without SETTINGS", Severity.INFO,
            "Parseable HTTP/2 frames arrived but no server SETTINGS; "
            "this is unusual and may be a proxy or non-gRPC service.",
            evidence=evidence)]


# --------------------------------------------------------------------------
# BER helpers (LDAP + SNMP)
# --------------------------------------------------------------------------

def _ber_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_length(len(value)) + value


def _ber_integer(value: int, tag: int = 0x02) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big",
                         signed=False)
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _ber_tlv(tag, raw)


def _ber_read(data: bytes, offset: int):
    """Read one BER TLV. Returns (tag, value_bytes, next_offset)."""
    if offset + 2 > len(data):
        raise ValueError("truncated BER")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag: not needed here, skip it
        while offset < len(data) and data[offset] & 0x80:
            offset += 1
        offset += 1
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or offset + count > len(data):
            raise ValueError("invalid BER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    value = data[offset:offset + length]
    if len(value) != length:
        raise ValueError("truncated BER value")
    return tag, value, offset + length


# --------------------------------------------------------------------------
# ldap_anonymous_bind_check
# --------------------------------------------------------------------------

_LDAP_RESULT_NAMES = {
    0: "success", 1: "operationsError", 32: "noSuchObject",
    34: "invalidDNSyntax", 48: "inappropriateAuthentication",
    49: "invalidCredentials", 50: "insufficientAccessRights",
    53: "unwillingToPerform",
}


def _ldap_anonymous_bind_request() -> bytes:
    # BindRequest [APPLICATION 0]: version 3, empty name, simple auth ""
    bind = _ber_tlv(0x60, _ber_integer(3) + _ber_tlv(0x04, b"")
                    + _ber_tlv(0x80, b""))
    return _ber_tlv(0x30, _ber_integer(1) + bind)


def _parse_ldap_bind_response(data: bytes):
    """Returns (result_code, diagnostic) or (None, '')."""
    try:
        tag, message, _ = _ber_read(data, 0)
        if tag != 0x30:
            return None, ""
        _tag, _msgid, offset = _ber_read(message, 0)
        tag, body, _ = _ber_read(message, offset)
        if tag != 0x61:  # [APPLICATION 1] BindResponse
            return None, ""
        _tag, code_raw, offset = _ber_read(body, 0)
        code = int.from_bytes(code_raw, "big", signed=True) if code_raw else -1
        diagnostic = ""
        # matchedDN, then diagnosticMessage
        _tag, _dn, offset = _ber_read(body, offset)
        _tag, diag_raw, _ = _ber_read(body, offset)
        diagnostic = diag_raw.decode("utf-8", "replace")
        return code, diagnostic
    except (ValueError, IndexError):
        return None, ""


class LdapAnonymousBindCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="ldap_anonymous_bind_check",
        category="network",
        description="Send an LDAP anonymous bind (empty DN, empty "
                    "password) and report whether the directory accepts "
                    "it. Anonymous bind often allows unauthenticated "
                    "enumeration of users/groups.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_net_params(389),
    )

    def run_local(self, ctx, params):
        host, port, timeout = _prepare(ctx, params, 389)
        ip, error = _resolve_or_finding(self, host, ctx=ctx)
        if error:
            return error
        label = f"{host}:{port}"
        try:
            data, _ = _tcp_exchange(
                ip, port, _ldap_anonymous_bind_request(), timeout,
                max_bytes=4096, read_timeout=min(timeout, 3.0))
        except OSError as exc:
            return [self.finding(
                label, "Connection failed", Severity.INFO,
                "Could not connect; the port is closed or filtered.",
                evidence=f"{type(exc).__name__}: {exc}")]
        if not data:
            return _no_answer(self, label, "LDAP")
        code, diagnostic = _parse_ldap_bind_response(data)
        if code is None:
            return [self.finding(
                label, "Not an LDAP bind response", Severity.INFO,
                "The service replied but not with an LDAP BindResponse; "
                "it may not be LDAP (or requires StartTLS first).",
                evidence=f"{len(data)} bytes: {data[:64].hex()}")]
        evidence = (f"resultCode={code} "
                    f"({_LDAP_RESULT_NAMES.get(code, '?')})"
                    + (f" diagnostic={diagnostic!r}" if diagnostic else ""))
        if code == 0:
            return [self.finding(
                label, "LDAP anonymous bind accepted", Severity.HIGH,
                "The directory accepted an anonymous (empty DN/password) "
                "bind. Depending on ACLs this allows unauthenticated "
                "enumeration of users, groups and attributes, a common "
                "first step in AD/LDAP attacks. Disable anonymous bind "
                "or restrict it to a minimal naming-context read.",
                evidence=evidence)]
        return [self.finding(
            label, "LDAP anonymous bind rejected", Severity.INFO,
            f"The directory refused the anonymous bind "
            f"({_LDAP_RESULT_NAMES.get(code, code)}), as it should.",
            evidence=evidence)]


# --------------------------------------------------------------------------
# smb_signing_check
# --------------------------------------------------------------------------

def _smb_negotiate_request() -> bytes:
    """SMB1 multi-protocol negotiate offering SMB2 dialects too."""
    dialects = b""
    for dialect in (b"NT LM 0.12", b"SMB 2.002", b"SMB 2.???"):
        dialects += b"\x02" + dialect + b"\x00"
    # SMB1 header: magic, command 0x72 (negotiate), status, flags,
    # flags2, pidhigh, signature(8), reserved, tid, pid, uid, mid = 32
    header = (b"\xffSMB" + bytes([0x72]) + b"\x00" * 4
              + bytes([0x18]) + struct.pack("<H", 0xC853)
              + b"\x00" * 2 + b"\x00" * 8 + b"\x00" * 2
              + struct.pack("<HHHH", 0, 0xFEFF, 0, 0))
    assert len(header) == 32
    body = bytes([0]) + struct.pack("<H", len(dialects)) + dialects
    packet = header + body
    # NetBIOS session header: type 0 + 3-byte length
    return b"\x00" + len(packet).to_bytes(3, "big") + packet


def _parse_smb_negotiate_response(data: bytes) -> dict | None:
    """Strip NetBIOS header; classify SMB1 vs SMB2 negotiate response."""
    if len(data) >= 4 and data[0] == 0x00:
        length = int.from_bytes(data[1:4], "big")
        data = data[4:4 + length] if length else data[4:]
    if data.startswith(b"\xfeSMB") and len(data) >= 68:
        # SMB2 header is 64 bytes; NegotiateResponse follows:
        # StructureSize(2)=65, SecurityMode(2), DialectRevision(2), ...
        security_mode, dialect = struct.unpack("<HH", data[66:70]) \
            if len(data) >= 70 else (0, 0)
        return {"version": "SMB2", "dialect": dialect,
                "signing_enabled": bool(security_mode & 0x0001),
                "signing_required": bool(security_mode & 0x0002),
                "security_mode": security_mode}
    if data.startswith(b"\xffSMB") and len(data) >= 36:
        # SMB1 negotiate response: header(32), WordCount(1)=17,
        # DialectIndex(2), SecurityMode(1): bit2 signing enabled,
        # bit3 signing required.
        security_mode = data[35] if len(data) > 35 else 0
        return {"version": "SMB1", "dialect": None,
                "signing_enabled": bool(security_mode & 0x04),
                "signing_required": bool(security_mode & 0x08),
                "security_mode": security_mode}
    return None


class SmbSigningCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="smb_signing_check",
        category="network",
        description="Send an SMB negotiate request and parse the "
                    "SecurityMode: flag SMB1, and signing enabled-but-"
                    "not-required / disabled, which enables NTLM relay "
                    "attacks.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_net_params(445),
    )

    def run_local(self, ctx, params):
        host, port, timeout = _prepare(ctx, params, 445)
        ip, error = _resolve_or_finding(self, host, ctx=ctx)
        if error:
            return error
        label = f"{host}:{port}"
        try:
            data, _ = _tcp_exchange(
                ip, port, _smb_negotiate_request(), timeout,
                max_bytes=8192, read_timeout=min(timeout, 3.0))
        except OSError as exc:
            return [self.finding(
                label, "Connection failed", Severity.INFO,
                "Could not connect; the port is closed or filtered.",
                evidence=f"{type(exc).__name__}: {exc}")]
        if not data:
            return _no_answer(self, label, "SMB")
        parsed = _parse_smb_negotiate_response(data)
        if parsed is None:
            return [self.finding(
                label, "Not an SMB negotiate response", Severity.INFO,
                "The service replied but not with an SMB1/SMB2 negotiate "
                "response.",
                evidence=f"{len(data)} bytes: {data[:64].hex()}")]
        dialect = parsed["dialect"]
        dialect_text = (f"dialect=0x{dialect:04x}" if dialect else "dialect=?")
        evidence = (f"{parsed['version']} {dialect_text} "
                    f"security_mode=0x{parsed['security_mode']:02x} "
                    f"signing_enabled={parsed['signing_enabled']} "
                    f"signing_required={parsed['signing_required']}")
        findings = []
        if parsed["version"] == "SMB1":
            findings.append(self.finding(
                label, "SMB1 negotiated", Severity.HIGH,
                "The server negotiated SMB1, the protocol behind "
                "EternalBlue/WannaCry and with no modern protections. "
                "Disable SMB1 entirely.", evidence=evidence))
        if parsed["signing_required"]:
            findings.append(self.finding(
                label, "SMB signing required", Severity.INFO,
                "The server requires SMB signing, blocking NTLM relay "
                "to this host.", evidence=evidence))
        elif parsed["signing_enabled"]:
            findings.append(self.finding(
                label, "SMB signing enabled but not required",
                Severity.MEDIUM,
                "Signing is supported but not required, so relayed NTLM "
                "authentication is still accepted unsigned: classic "
                "NTLM relay target. Set 'Microsoft network server: "
                "Digitally sign communications (always)'.",
                evidence=evidence))
        else:
            findings.append(self.finding(
                label, "SMB signing disabled", Severity.HIGH,
                "The server neither enables nor requires SMB signing, "
                "making it a prime NTLM relay target. Require signing.",
                evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# ntp_check
# --------------------------------------------------------------------------

def _ntp_client_request() -> bytes:
    # LI=0, VN=4, Mode=3 (client) -> 0x23; 48-byte packet.
    return bytes([0x23]) + b"\x00" * 47


def _ntp_monlist_request() -> bytes:
    # Private mode 7, version 2, implementation 3, request code 42
    # (MON_GETLIST_1). Single detection packet only.
    return bytes([0x17, 0x00, 0x03, 42]) + b"\x00" * 4


class NtpCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="ntp_check",
        category="network",
        description="Check the NTP service (version/stratum) and send a "
                    "single mode-7 monlist detection request: a monlist "
                    "response means the server can be abused for UDP "
                    "amplification DDoS. Detection only, one packet.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_net_params(123),
    )

    def run_local(self, ctx, params):
        host, port, timeout = _prepare(ctx, params, 123)
        ip, error = _resolve_or_finding(self, host, ctx=ctx)
        if error:
            return error
        label = f"{host}:{port}/udp"
        probe_timeout = min(timeout, 2.0)
        findings = []
        try:
            with _UdpPeer(ip, port, probe_timeout) as peer:
                reply = peer.exchange(_ntp_client_request(),
                                      timeout=probe_timeout)
                if reply and len(reply) >= 2:
                    leap = reply[0] >> 6
                    version = (reply[0] >> 3) & 0x7
                    mode = reply[0] & 0x7
                    stratum = reply[1]
                    findings.append(self.finding(
                        label, "NTP service responding", Severity.INFO,
                        f"NTPv{version} server, stratum {stratum}"
                        + (" (unsynchronised/leap alarm set)."
                           if leap == 3 else "."),
                        evidence=f"version={version} mode={mode} "
                                 f"stratum={stratum} leap={leap}"))
                    if stratum == 0:
                        findings.append(self.finding(
                            label, "NTP stratum 0 (kiss-o'-death / invalid)",
                            Severity.LOW,
                            "Stratum 0 in a reply usually means rate "
                            "limiting (KoD) or a misconfigured server.",
                            evidence=f"stratum=0 version={version}"))
                monlist_reply = peer.exchange(_ntp_monlist_request(),
                                              timeout=probe_timeout)
        except OSError as exc:
            return [self.finding(
                label, "NTP probe failed", Severity.INFO,
                evidence=f"{type(exc).__name__}: {exc}")]
        if monlist_reply:
            mode = monlist_reply[0] & 0x7
            request_code = monlist_reply[3] if len(monlist_reply) > 3 else None
            if mode == 7 and request_code == 42:
                findings.append(self.finding(
                    label, "NTP monlist enabled (amplification risk)",
                    Severity.HIGH,
                    "The server answered a mode-7 monlist request. "
                    "Monlist returns the last ~600 clients in a response "
                    "many times larger than the request, making this "
                    "host a UDP amplification reflector for DDoS. "
                    "Disable mode 7 / restrict with 'noquery' and "
                    "upgrade ntpd (CVE-2013-5211 class).",
                    evidence=f"monlist response {len(monlist_reply)} bytes "
                             f"to an 8-byte request"))
                return findings
            findings.append(self.finding(
                label, "Unexpected reply to monlist probe", Severity.INFO,
                "Something replied to the mode-7 probe but not with a "
                "monlist response.",
                evidence=f"{len(monlist_reply)} bytes mode={mode} "
                         f"request_code={request_code}"))
            return findings
        if findings:
            findings.append(self.finding(
                label, "NTP monlist not answered", Severity.INFO,
                "The server answers normal time queries but ignored the "
                "mode-7 monlist request, as a hardened server should."))
            return findings
        return _no_answer(self, label, "NTP")


# --------------------------------------------------------------------------
# snmp_community_check
# --------------------------------------------------------------------------

_SYS_DESCR_OID = (1, 3, 6, 1, 2, 1, 1, 1, 0)


def _ber_oid(oid: tuple) -> bytes:
    first = 40 * oid[0] + oid[1]
    encoded = bytes([first])
    for arc in oid[2:]:
        chunks = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunks.append(0x80 | (arc & 0x7F))
            arc >>= 7
        encoded += bytes(reversed(chunks))
    return _ber_tlv(0x06, encoded)


def _snmp_get_request(community: str, request_id: int = 1) -> bytes:
    varbind = _ber_tlv(0x30, _ber_oid(_SYS_DESCR_OID) + _ber_tlv(0x05, b""))
    pdu = _ber_tlv(0xA0, _ber_integer(request_id) + _ber_integer(0)
                   + _ber_integer(0) + _ber_tlv(0x30, varbind))
    return _ber_tlv(0x30, _ber_integer(0)  # version: SNMPv1 = 0
                    + _ber_tlv(0x04, community.encode()) + pdu)


def _parse_snmp_response(data: bytes):
    """Returns (community, sys_descr_or_None, error_status) or None."""
    try:
        tag, message, _ = _ber_read(data, 0)
        if tag != 0x30:
            return None
        _tag, _version, offset = _ber_read(message, 0)
        _tag, community_raw, offset = _ber_read(message, offset)
        community = community_raw.decode("utf-8", "replace")
        tag, pdu, _ = _ber_read(message, offset)
        if tag != 0xA2:  # GetResponse
            return None
        _tag, _req_id, offset = _ber_read(pdu, 0)
        _tag, error_raw, offset = _ber_read(pdu, offset)
        error_status = int.from_bytes(error_raw, "big") if error_raw else 0
        _tag, _error_index, offset = _ber_read(pdu, offset)
        _tag, varbinds, _ = _ber_read(pdu, offset)
        _tag, varbind, _ = _ber_read(varbinds, 0)
        _tag, _oid, offset = _ber_read(varbind, 0)
        value_tag, value_raw, _ = _ber_read(varbind, offset)
        value = None
        if value_tag == 0x04:  # OCTET STRING
            value = value_raw.decode("utf-8", "replace")
        return community, value, error_status
    except (ValueError, IndexError):
        return None


class SnmpCommunityCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="snmp_community_check",
        category="network",
        description="Send SNMPv1 GET sysDescr.0 with well-known community "
                    "strings (default: public; at most 5, operator-"
                    "supplied) and flag any that answer. Default "
                    "communities disclose full device inventory; migrate "
                    "to SNMPv3 authPriv.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_net_params(161, [
            ParamSpec("communities", "string", default="public",
                      description="Comma-separated communities to test "
                                  "(max 5)"),
        ]),
    )

    def run_local(self, ctx, params):
        host, port, timeout = _prepare(ctx, params, 161)
        ip, error = _resolve_or_finding(self, host, ctx=ctx)
        if error:
            return error
        label = f"{host}:{port}/udp"
        communities = [c.strip() for c in
                       get_str(params, "communities", "public").split(",")
                       if c.strip()][:5] or ["public"]
        probe_timeout = min(timeout, 2.0)
        findings = []
        try:
            with _UdpPeer(ip, port, probe_timeout) as peer:
                for index, community in enumerate(communities):
                    reply = peer.exchange(
                        _snmp_get_request(community, request_id=index + 1),
                        timeout=probe_timeout)
                    if not reply:
                        continue
                    parsed = _parse_snmp_response(reply)
                    if parsed is None:
                        findings.append(self.finding(
                            label, "Unrecognised SNMP reply", Severity.INFO,
                            "Something answered the SNMP probe but not "
                            "with a parseable GetResponse.",
                            evidence=f"{len(reply)} bytes"))
                        continue
                    _community, sys_descr, error_status = parsed
                    if error_status == 0:
                        findings.append(self.finding(
                            label,
                            f"SNMP community '{community}' accepted",
                            Severity.HIGH,
                            f"SNMPv1 GET with community '{community}' "
                            "returned sysDescr: anyone who can reach UDP/"
                            f"{port} can read device inventory/config "
                            "with this well-known string. Disable SNMPv1/"
                            "v2c or move to SNMPv3 authPriv with unique "
                            "credentials, and ACL the port.",
                            evidence=f"community={community} "
                                     f"sysDescr={sys_descr!r}"[:500]))
                    else:
                        findings.append(self.finding(
                            label,
                            f"SNMP error response for '{community}'",
                            Severity.INFO,
                            f"The agent replied with error-status "
                            f"{error_status} rather than data.",
                            evidence=f"community={community} "
                                     f"error_status={error_status}"))
        except OSError as exc:
            return [self.finding(
                label, "SNMP probe failed", Severity.INFO,
                evidence=f"{type(exc).__name__}: {exc}")]
        if not findings:
            findings.append(self.finding(
                label, "No SNMP response to tested communities",
                Severity.INFO,
                "No reply for communit"
                + ("y " if len(communities) == 1 else "ies ")
                + ", ".join(communities)
                + " (wrong communities are silently dropped, so this is "
                  "the expected result for a hardened agent)."))
        return findings


# --------------------------------------------------------------------------
# upnp_discovery
# --------------------------------------------------------------------------

class UpnpDiscoveryAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="upnp_discovery",
        category="network",
        description="Unicast an SSDP M-SEARCH to the in-scope target "
                    "(never multicast) and parse UPnP responses: SERVER/"
                    "LOCATION disclosure, and the amplification/SSRF "
                    "surface of an exposed UPnP stack.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_net_params(1900, [
            ParamSpec("search_target", "string", default="ssdp:all",
                      description="SSDP ST header (default ssdp:all)"),
        ]),
    )

    def run_local(self, ctx, params):
        host, port, timeout = _prepare(ctx, params, 1900)
        ip, error = _resolve_or_finding(self, host, ctx=ctx)
        if error:
            return error
        label = f"{host}:{port}/udp"
        search_target = get_str(params, "search_target",
                                "ssdp:all").strip() or "ssdp:all"
        if not re.fullmatch(r"[A-Za-z0-9:._\-/]+", search_target):
            raise ValueError(f"invalid search_target: {search_target!r}")
        request = (
            "M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {host}:{port}\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 2\r\n"
            f"ST: {search_target}\r\n"
            "USER-AGENT: N0PERM-Sentinel/1.0 UPnP/1.1\r\n"
            "\r\n"
        ).encode()
        probe_timeout = min(timeout, 3.0)
        responses = []
        try:
            with _UdpPeer(ip, port, probe_timeout) as peer:
                first = peer.exchange(request, timeout=probe_timeout,
                                      max_bytes=8192)
                if first:
                    responses.append(first)
                    for _ in range(4):  # collect a few more, briefly
                        extra = peer.recv_more(0.5, max_bytes=8192)
                        if not extra:
                            break
                        responses.append(extra)
        except OSError as exc:
            return [self.finding(
                label, "SSDP probe failed", Severity.INFO,
                evidence=f"{type(exc).__name__}: {exc}")]
        if not responses:
            return _no_answer(self, label, "SSDP/UPnP")
        findings = []
        for raw in responses:
            text = raw.decode("iso-8859-1", "replace")
            status_line = text.split("\r\n", 1)[0]
            headers = {}
            for line in text.split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            server = headers.get("server", "")
            location = headers.get("location", "")
            st = headers.get("st", "")
            usn = headers.get("usn", "")
            findings.append(self.finding(
                label, "UPnP/SSDP service responding", Severity.MEDIUM,
                "The target answers SSDP discovery"
                + (f" as {server}" if server else "")
                + ". Exposed UPnP discloses device/service details, its "
                  "description XML (LOCATION) often enables further "
                  "control actions (port mapping etc.), and SSDP is a "
                  "known UDP amplification vector. Disable UPnP or ACL "
                  f"UDP/{port} to trusted networks.",
                evidence=f"{status_line} SERVER={server or '?'} "
                         f"LOCATION={location or '?'} ST={st or '?'} "
                         f"USN={usn or '?'}"[:600]))
        return findings


PROTOCOL_ADAPTER_CLASSES = [
    GrpcReflectionProbeAdapter,
    LdapAnonymousBindCheckAdapter,
    SmbSigningCheckAdapter,
    NtpCheckAdapter,
    SnmpCommunityCheckAdapter,
    UpnpDiscoveryAdapter,
]
