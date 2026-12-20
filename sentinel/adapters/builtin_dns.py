"""Built-in DNS adapters for N0PERM SENTINEL (stdlib only).

Tools: dns_records, email_auth_check, subdomain_enum,
dns_zone_transfer_check, reverse_dns.

TXT/MX/NS/CNAME/SOA lookups use a hand-rolled DNS wire-format client
(struct-packed UDP queries, TCP fallback on truncation) because the
stdlib resolver cannot fetch those record types. A/AAAA use
socket.getaddrinfo. The module-level functions ``dns_query``,
``_resolve_addresses``, ``_resolve_host`` and ``_axfr_attempt`` are the
patch points tests use so no real DNS is queried under test.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import random
import socket
import struct
import urllib.request
import uuid

from sentinel.adapters.base import BuiltinAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

# --------------------------------------------------------------------------
# DNS wire-format client
# --------------------------------------------------------------------------

QTYPE_CODES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
    "MX": 15, "TXT": 16, "AAAA": 28, "AXFR": 252,
}
_CODE_TO_QTYPE = {v: k for k, v in QTYPE_CODES.items()}
_RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                4: "NOTIMP", 5: "REFUSED"}


class DnsError(Exception):
    """DNS-level failure (SERVFAIL/REFUSED/malformed response)."""

    def __init__(self, message, rcode=None):
        super().__init__(message)
        self.rcode = rcode


def _encode_name(name: str) -> bytes:
    name = name.strip().rstrip(".")
    out = b""
    if name:
        for label in name.split("."):
            raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
            if len(raw) > 63:
                raise ValueError(f"DNS label too long: {label!r}")
            out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) DNS name. Returns (name, next_offset)."""
    labels: list[str] = []
    next_offset = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise DnsError("truncated DNS name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(data):
                raise DnsError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if next_offset is None:
                next_offset = offset + 2
            offset = pointer
            jumps += 1
            if jumps > 20:
                raise DnsError("compression pointer loop")
            continue
        if length & 0xC0:
            raise DnsError("invalid DNS label type")
        offset += 1
        label = data[offset:offset + length]
        if len(label) != length:
            raise DnsError("truncated DNS label")
        labels.append(label.decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (next_offset if next_offset is not None else offset)


def _build_query(name: str, qtype: str, query_id: int | None = None) -> bytes:
    if query_id is None:
        query_id = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # RD set
    question = _encode_name(name) + struct.pack("!HH", QTYPE_CODES[qtype], 1)
    return header + question


def _parse_rdata(data: bytes, offset: int, rdlength: int, qtype: str) -> str:
    rdata = data[offset:offset + rdlength]
    try:
        if qtype == "A" and rdlength == 4:
            return socket.inet_ntop(socket.AF_INET, rdata)
        if qtype == "AAAA" and rdlength == 16:
            return socket.inet_ntop(socket.AF_INET6, rdata)
        if qtype in ("NS", "CNAME", "PTR"):
            return _decode_name(data, offset)[0]
        if qtype == "MX" and rdlength >= 3:
            (pref,) = struct.unpack("!H", rdata[:2])
            return f"{pref} {_decode_name(data, offset + 2)[0]}"
        if qtype == "TXT":
            parts, pos = [], 0
            while pos < rdlength:
                ln = rdata[pos]
                pos += 1
                parts.append(rdata[pos:pos + ln].decode("utf-8", "replace"))
                pos += ln
            return "".join(parts)
        if qtype == "SOA":
            mname, pos = _decode_name(data, offset)
            rname, pos = _decode_name(data, pos)
            serial = struct.unpack("!I", data[pos:pos + 4])[0] if pos + 4 <= len(data) else 0
            return f"{mname} {rname} serial={serial}"
    except (DnsError, struct.error, OSError):
        pass
    return rdata.hex()


def _parse_dns_response(data: bytes) -> dict:
    """Parse a DNS response packet into {id, rcode, truncated, answers[]}."""
    if len(data) < 12:
        raise DnsError("DNS response too short")
    qid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            raise DnsError("truncated resource record")
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        qtype = _CODE_TO_QTYPE.get(rtype, f"TYPE{rtype}")
        value = _parse_rdata(data, offset, rdlength, qtype)
        answers.append({"name": name, "type": qtype, "ttl": ttl, "value": value})
        offset += rdlength
    return {
        "id": qid,
        "rcode": flags & 0x000F,
        "truncated": bool(flags & 0x0200),
        "answers": answers,
    }


def _system_nameserver() -> str | None:
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return None


def _dns_exchange(packet: bytes, server: str, port: int, timeout: float,
                  tcp: bool = False) -> bytes:
    if tcp:
        with socket.create_connection((server, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            header = _recv_exact(sock, 2)
            (length,) = struct.unpack("!H", header)
            return _recv_exact(sock, length)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, port))
        data, _addr = sock.recvfrom(4096)
        return data


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise DnsError("connection closed mid-message")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def dns_query(name: str, qtype: str, server: str | None = None,
              timeout: float = 5.0, port: int = 53, _depth: int = 0) -> list[str]:
    """Query one record type; return record values as strings.

    NXDOMAIN / no-data returns []. SERVFAIL/REFUSED raise DnsError.
    Follows one CNAME hop when the answer contains only a CNAME.
    Patchable in tests.
    """
    qtype = qtype.upper()
    server = server or _system_nameserver() or "8.8.8.8"
    query_id = random.randint(0, 0xFFFF)
    packet = _build_query(name, qtype, query_id)
    try:
        data = _dns_exchange(packet, server, port, timeout)
    except PermissionError:
        # UDP blocked by local policy/firewall: DNS over TCP is equivalent.
        data = _dns_exchange(packet, server, port, timeout, tcp=True)
    parsed = _parse_dns_response(data)
    if parsed["id"] != query_id:  # stray/mismatched packet: one retry read
        data = _dns_exchange(packet, server, port, timeout)
        parsed = _parse_dns_response(data)
    if parsed["truncated"]:
        data = _dns_exchange(packet, server, port, timeout, tcp=True)
        parsed = _parse_dns_response(data)
    rcode = parsed["rcode"]
    if rcode == 3:  # NXDOMAIN
        return []
    if rcode != 0:
        raise DnsError(
            f"DNS query {name} {qtype} failed: {_RCODE_NAMES.get(rcode, rcode)}",
            rcode=rcode,
        )
    values = [a["value"] for a in parsed["answers"] if a["type"] == qtype]
    if not values and _depth < 3:
        cnames = [a["value"] for a in parsed["answers"] if a["type"] == "CNAME"]
        if cnames:
            return dns_query(cnames[0], qtype, server=server, timeout=timeout,
                             port=port, _depth=_depth + 1)
    return values


def _resolve_addresses(host: str) -> tuple[list[str], list[str]]:
    """Return (ipv4_list, ipv6_list) via the system resolver. Patchable."""
    infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    v4: list[str] = []
    v6: list[str] = []
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if family == socket.AF_INET and ip not in v4:
            v4.append(ip)
        elif family == socket.AF_INET6 and ip not in v6:
            v6.append(ip)
    return v4, v6


def _resolve_host(name: str) -> list[str] | None:
    """Return IPs for a hostname, or None if it does not resolve. Patchable."""
    try:
        v4, v6 = _resolve_addresses(name)
    except (socket.gaierror, UnicodeError):
        return None
    addrs = v4 + v6
    return addrs or None


def _axfr_attempt(server_ip: str, domain: str, timeout: float = 5.0,
                  port: int = 53) -> dict:
    """Attempt a TCP zone transfer. Returns {rcode, records:[str]}. Patchable."""
    packet = _build_query(domain, "AXFR")
    records: list[str] = []
    rcode = 0
    with socket.create_connection((server_ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        while True:
            try:
                header = _recv_exact(sock, 2)
            except (DnsError, socket.timeout, TimeoutError):
                break  # EOF or idle: transfer finished (or refused silently)
            (length,) = struct.unpack("!H", header)
            data = _recv_exact(sock, length)
            parsed = _parse_dns_response(data)
            rcode = parsed["rcode"]
            if rcode != 0:
                break
            for ans in parsed["answers"]:
                records.append(f"{ans['name']} {ans['type']} {ans['value']}")
            soa_count = sum(1 for r in records if " SOA " in r)
            if soa_count >= 2:  # opening + closing SOA: complete transfer
                break
    return {"rcode": rcode, "records": records}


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


def _require_scope(ctx, target: str) -> None:
    scope = getattr(ctx, "scope", None)
    require = getattr(scope, "require", None)
    if callable(require):
        require(target)


def _clean_domain(value: str) -> str:
    v = safe_target(value)
    # Accept a URL or host:port by reducing to the hostname.
    if "://" in v:
        from urllib.parse import urlparse
        v = urlparse(v).hostname or v
    elif ":" in v and v.count(":") == 1:
        v = v.split(":")[0]
    return v.rstrip(".").lower()


def _dns_params(extra: list | None = None) -> list:
    params = [
        ParamSpec("target", "string", required=True,
                  description="Domain name (must be in scope)"),
        ParamSpec("timeout", "integer", default=5,
                  description="Per-query timeout in seconds"),
        ParamSpec("dns_server", "string", default="",
                  description="Resolver IP to query (default: system resolver)"),
        ParamSpec("dns_port", "integer", default=53,
                  description="Resolver port"),
    ]
    return params + (extra or [])


# --------------------------------------------------------------------------
# dns_records
# --------------------------------------------------------------------------

class DnsRecordsAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="dns_records",
        category="dns",
        description="Enumerate A/AAAA/MX/TXT/NS/CNAME/SOA records for a domain "
                    "using the system resolver plus a DNS wire-format client.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params(),
    )

    def run_local(self, ctx, params):
        domain = _clean_domain(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        server = get_str(params, "dns_server") or None
        port = get_int(params, "dns_port", 53)
        findings = []

        try:
            v4, v6 = _resolve_addresses(domain)
        except (socket.gaierror, UnicodeError) as exc:
            v4, v6 = [], []
            findings.append(self.finding(
                domain, "Domain does not resolve (A/AAAA)", Severity.LOW,
                "The system resolver returned no address records; the domain "
                "may not exist or has no address records.",
                evidence=str(exc)))
        if v4:
            findings.append(self.finding(
                domain, "A records", Severity.INFO,
                f"{len(v4)} IPv4 address(es) for {domain}.",
                evidence=", ".join(v4)))
        if v6:
            findings.append(self.finding(
                domain, "AAAA records", Severity.INFO,
                f"{len(v6)} IPv6 address(es) for {domain}.",
                evidence=", ".join(v6)))

        for qtype in ("MX", "NS", "CNAME", "TXT", "SOA"):
            try:
                values = dns_query(domain, qtype, server=server,
                                   timeout=timeout, port=port)
            except (DnsError, OSError) as exc:
                findings.append(self.finding(
                    domain, f"{qtype} lookup failed", Severity.LOW,
                    f"Could not retrieve {qtype} records.",
                    evidence=str(exc)))
                continue
            if values:
                findings.append(self.finding(
                    domain, f"{qtype} records", Severity.INFO,
                    f"{len(values)} {qtype} record(s) for {domain}.",
                    evidence="\n".join(values[:50])))
            elif qtype == "MX":
                findings.append(self.finding(
                    domain, "No MX records", Severity.INFO,
                    "Domain publishes no MX records; it likely does not "
                    "receive email (or relies on the A-record fallback)."))
            elif qtype == "NS":
                findings.append(self.finding(
                    domain, "No NS records returned", Severity.LOW,
                    "Resolver returned no NS records, which is unusual for a "
                    "delegated domain."))
        return findings


# --------------------------------------------------------------------------
# email_auth_check (SPF / DKIM / DMARC)
# --------------------------------------------------------------------------

_COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2",
                          "k1", "mail", "dkim", "s1", "s2"]


def _spf_findings(domain: str, records: list[str]) -> list[tuple]:
    """Return (title, severity, description, evidence) tuples."""
    out = []
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        out.append(("Missing SPF record", Severity.MEDIUM,
                    "No SPF record found. Anyone can spoof mail from this "
                    "domain and receivers have no sender policy to check.",
                    "No TXT record starting with v=spf1 at " + domain))
        return out
    if len(spf) > 1:
        out.append(("Multiple SPF records", Severity.MEDIUM,
                    "More than one SPF record is published; receivers treat "
                    "this as a permanent error (permerror) and SPF fails.",
                    "\n".join(spf)))
    record = spf[0]
    tokens = record.split()[1:]
    mechanisms = [t for t in tokens if "=" not in t]
    lookups = sum(1 for t in mechanisms
                  if t.lstrip("+-~?").split(":")[0].split("/")[0]
                  in ("include", "a", "mx", "ptr", "exists", "redirect")
                  or t.startswith("redirect="))
    all_mech = [t for t in mechanisms if t.lstrip("+-~?") == "all"]
    if not all_mech and not any(t.startswith("redirect=") for t in tokens):
        out.append(("SPF record has no 'all' mechanism", Severity.LOW,
                    "Without a final all/redirect, the default result for "
                    "unmatched senders is neutral, weakening enforcement.",
                    record))
    for mech in all_mech:
        qualifier = mech[0] if mech[0] in "+-~?" else "+"
        if qualifier == "+":
            out.append(("SPF allows any sender (+all)", Severity.CRITICAL,
                        "The SPF record authorises every host on the internet "
                        "to send mail as this domain. This is worse than no "
                        "SPF at all.", record))
        elif qualifier == "?":
            out.append(("SPF neutral policy (?all)", Severity.MEDIUM,
                        "?all tells receivers to draw no conclusion about "
                        "unmatched senders; spoofed mail is not flagged.",
                        record))
        elif qualifier == "~":
            out.append(("SPF softfail policy (~all)", Severity.LOW,
                        "~all marks unmatched senders as softfail; most "
                        "receivers still deliver. Move to -all once all "
                        "legitimate senders are listed.", record))
        else:
            out.append(("SPF hardfail policy (-all)", Severity.INFO,
                        "SPF ends in -all: unmatched senders fail outright.",
                        record))
    if any(t.lstrip("+-~?") == "ptr" or t.lstrip("+-~?").startswith("ptr:")
           for t in mechanisms):
        out.append(("SPF uses ptr mechanism", Severity.LOW,
                    "The ptr mechanism is slow, unreliable and deprecated "
                    "by RFC 7208; replace it with ip4/ip6/include.", record))
    if lookups > 10:
        out.append(("SPF exceeds 10 DNS lookups", Severity.MEDIUM,
                    f"SPF evaluation needs about {lookups} DNS lookups; RFC "
                    "7208 caps this at 10, beyond which receivers return "
                    "permerror and SPF fails.", record))
    return out


def _dmarc_findings(domain: str, records: list[str]) -> list[tuple]:
    out = []
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append(("Missing DMARC record", Severity.MEDIUM,
                    "No DMARC policy at _dmarc." + domain + ". Receivers have "
                    "no instruction for mail that fails SPF/DKIM alignment, "
                    "making domain spoofing much easier.",
                    "No TXT record starting with v=DMARC1"))
        return out
    record = dmarc[0]
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    policy = tags.get("p", "").lower()
    if policy == "none":
        out.append(("DMARC policy is p=none (monitoring only)", Severity.MEDIUM,
                    "p=none asks receivers to take no action on failing "
                    "mail. Spoofed messages are still delivered; move to "
                    "quarantine/reject once reports look clean.", record))
    elif policy == "quarantine":
        out.append(("DMARC policy is p=quarantine", Severity.LOW,
                    "Failing mail is quarantined (usually spam folder). "
                    "p=reject is the stronger end state.", record))
    elif policy == "reject":
        out.append(("DMARC policy is p=reject", Severity.INFO,
                    "Receivers are told to reject mail that fails DMARC "
                    "alignment. This is the strongest policy.", record))
    else:
        out.append(("DMARC record has no valid p= policy", Severity.MEDIUM,
                    "The DMARC record lacks a recognised p= tag, so "
                    "receivers may ignore it.", record))
    pct = tags.get("pct")
    if pct is not None and pct.isdigit() and int(pct) < 100:
        out.append((f"DMARC only applies to {pct}% of mail (pct={pct})",
                    Severity.LOW,
                    "A pct below 100 leaves a share of spoofed mail "
                    "outside the policy.", record))
    sp = tags.get("sp", "").lower()
    if sp == "none" and policy in ("quarantine", "reject"):
        out.append(("DMARC subdomain policy sp=none", Severity.MEDIUM,
                    "Subdomains are exempt from enforcement (sp=none) even "
                    "though the organisational domain enforces; spoofing "
                    "can move to a subdomain.", record))
    if "rua" not in tags:
        out.append(("DMARC has no aggregate reporting (rua)", Severity.INFO,
                    "Without rua= you receive no DMARC aggregate reports, "
                    "so spoofing attempts and alignment problems stay "
                    "invisible.", record))
    return out


def _dkim_findings(domain: str, selector: str, records: list[str],
                   explicit_selector: bool) -> list[tuple]:
    out = []
    name = f"{selector}._domainkey.{domain}"
    dkim = [r for r in records if "v=dkim1" in r.lower() or "p=" in r]
    if not dkim:
        if explicit_selector:
            out.append((f"No DKIM record for selector '{selector}'",
                        Severity.MEDIUM,
                        f"No DKIM public key published at {name}. Mail "
                        "signed with this selector cannot be verified.",
                        f"No TXT record at {name}"))
        return out
    record = "".join(dkim[0].split())  # DKIM TXT is often split with spaces
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    key_b64 = tags.get("p", "")
    if not key_b64:
        out.append((f"DKIM key revoked for selector '{selector}'",
                    Severity.HIGH,
                    "The DKIM record has an empty p= tag, which means the "
                    "key is revoked. Mail signed with it fails verification.",
                    dkim[0][:500]))
        return out
    if tags.get("t", "").lower() == "y":
        out.append((f"DKIM selector '{selector}' in testing mode (t=y)",
                    Severity.LOW,
                    "t=y tells verifiers the domain is testing DKIM; "
                    "failures may not be enforced.", dkim[0][:500]))
    # Rough RSA key-size estimate from DER SubjectPublicKeyInfo length:
    # 1024-bit ~162 bytes, 2048-bit ~294 bytes, 4096-bit ~550 bytes.
    import base64
    try:
        der_len = len(base64.b64decode(key_b64 + "=" * (-len(key_b64) % 4)))
    except Exception:
        der_len = 0
    if der_len and der_len < 200:
        out.append((f"DKIM key for selector '{selector}' looks like "
                    "1024-bit or smaller", Severity.MEDIUM,
                    "Short RSA DKIM keys can be factored by a motivated "
                    "attacker, allowing forged signatures. Rotate to at "
                    "least 2048-bit.",
                    f"selector={selector} public-key DER length={der_len} bytes"))
    else:
        out.append((f"DKIM record present for selector '{selector}'",
                    Severity.INFO,
                    "A DKIM public key is published for this selector.",
                    f"{name} key DER length={der_len} bytes"))
    return out


class EmailAuthCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="email_auth_check",
        category="email",
        description="Check SPF, DKIM and DMARC records for a domain and flag "
                    "missing or weak email-authentication policy (spoofing risk).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params([
            ParamSpec("dkim_selector", "string", default="",
                      description="DKIM selector to check; empty tries common "
                                  "selectors (default, google, selector1, ...)"),
        ]),
    )

    def run_local(self, ctx, params):
        domain = _clean_domain(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        server = get_str(params, "dns_server") or None
        port = get_int(params, "dns_port", 53)
        selector = get_str(params, "dkim_selector").strip()
        findings = []

        def query(name, qtype="TXT"):
            return dns_query(name, qtype, server=server, timeout=timeout, port=port)

        try:
            findings += [self.finding(domain, t, s, d, evidence=e)
                         for t, s, d, e in _spf_findings(domain, query(domain))]
        except (DnsError, OSError) as exc:
            findings.append(self.finding(domain, "SPF lookup failed",
                                         Severity.LOW, evidence=str(exc)))
        try:
            findings += [self.finding(domain, t, s, d, evidence=e)
                         for t, s, d, e in
                         _dmarc_findings(domain, query(f"_dmarc.{domain}"))]
        except (DnsError, OSError) as exc:
            findings.append(self.finding(domain, "DMARC lookup failed",
                                         Severity.LOW, evidence=str(exc)))

        if selector:
            try:
                records = query(f"{selector}._domainkey.{domain}")
                findings += [self.finding(domain, t, s, d, evidence=e)
                             for t, s, d, e in
                             _dkim_findings(domain, selector, records, True)]
            except (DnsError, OSError) as exc:
                findings.append(self.finding(domain, "DKIM lookup failed",
                                             Severity.LOW, evidence=str(exc)))
        else:
            found_any = False
            for candidate in _COMMON_DKIM_SELECTORS:
                try:
                    records = query(f"{candidate}._domainkey.{domain}")
                except (DnsError, OSError):
                    continue
                tuples = _dkim_findings(domain, candidate, records, False)
                if tuples:
                    found_any = True
                    findings += [self.finding(domain, t, s, d, evidence=e)
                                 for t, s, d, e in tuples]
            if not found_any:
                findings.append(self.finding(
                    domain, "No DKIM record found for common selectors",
                    Severity.LOW,
                    "None of the common selectors ("
                    + ", ".join(_COMMON_DKIM_SELECTORS)
                    + ") publish a key. The domain may use a custom selector "
                    "or may not sign mail with DKIM at all; pass "
                    "dkim_selector to check a specific one."))
        return findings


# --------------------------------------------------------------------------
# subdomain_enum
# --------------------------------------------------------------------------

_DEFAULT_SUBDOMAINS = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "imap", "ns1", "ns2",
    "mx", "api", "dev", "staging", "stage", "test", "beta", "admin",
    "portal", "vpn", "remote", "blog", "shop", "store", "app", "mobile",
    "cdn", "static", "assets", "img", "images", "docs", "support", "help",
    "status", "git", "gitlab", "jenkins", "ci", "jira", "confluence",
    "db", "database", "backup", "old", "new", "demo", "internal",
    "intranet", "secure", "login", "auth", "sso", "oauth", "pay",
    "billing", "crm", "erp", "hr", "careers", "jobs", "cloud", "server",
    "host", "panel", "cpanel", "whm", "autodiscover", "lyncdiscover",
]


def _parse_crtsh(json_text: str, domain: str) -> list[str]:
    """Extract unique subdomain names from a crt.sh JSON response."""
    import json
    names: set[str] = set()
    try:
        entries = json.loads(json_text)
    except (ValueError, TypeError):
        return []
    suffix = "." + domain.lower()
    for entry in entries if isinstance(entries, list) else []:
        for field in ("name_value", "common_name"):
            value = entry.get(field, "") if isinstance(entry, dict) else ""
            for name in str(value).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name == domain.lower() or name.endswith(suffix):
                    names.add(name)
    return sorted(names)


class SubdomainEnumAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="subdomain_enum",
        category="dns",
        description="Discover subdomains by resolving a wordlist of common "
                    "labels (with wildcard-DNS detection); optionally merge "
                    "certificate-transparency names from crt.sh.",
        kind="builtin",
        network=True,
        target_param="target",
        params=[
            ParamSpec("target", "string", required=True,
                      description="Domain name (must be in scope)"),
            ParamSpec("timeout", "integer", default=5,
                      description="Timeout in seconds (crt.sh fetch)"),
            ParamSpec("wordlist", "string", default="",
                      description="Comma-separated labels to try; empty uses "
                                  "the built-in list"),
            ParamSpec("use_crtsh", "boolean", default=False,
                      description="Also query crt.sh certificate transparency "
                                  "logs (external service, off by default)"),
            ParamSpec("concurrency", "integer", default=10,
                      description="Parallel DNS resolutions (max 25)"),
        ],
    )

    def run_local(self, ctx, params):
        domain = _clean_domain(get_str(params, "target"))
        timeout = _effective_timeout(ctx, params)
        concurrency = max(1, min(25, get_int(params, "concurrency", 10)))
        wordlist_param = get_str(params, "wordlist").strip()
        labels = ([w.strip().lower() for w in wordlist_param.split(",") if w.strip()]
                  if wordlist_param else list(_DEFAULT_SUBDOMAINS))
        findings = []

        # Wildcard detection: a random label should not resolve.
        wildcard_ips: set[str] = set()
        probe = f"sentinel-wildcard-{uuid.uuid4().hex[:12]}.{domain}"
        probe_ips = _resolve_host(probe)
        if probe_ips:
            wildcard_ips = set(probe_ips)
            findings.append(self.finding(
                domain, "Wildcard DNS detected", Severity.MEDIUM,
                "A random non-existent subdomain resolves, so every label "
                "appears to exist. Wordlist results matching the wildcard "
                "addresses are filtered out, but real subdomains pointing "
                "at the same addresses may be hidden.",
                evidence=f"{probe} -> {', '.join(sorted(wildcard_ips))}"))

        candidates = [f"{label}.{domain}" for label in labels]

        if get_bool(params, "use_crtsh", False):
            try:
                url = f"https://crt.sh/?q=%25.{domain}&output=json"
                request = urllib.request.Request(
                    url, headers={"User-Agent": "N0PERM-Sentinel/1.0"})
                with urllib.request.urlopen(request, timeout=max(timeout, 10)) as resp:
                    body = resp.read(2_000_000).decode("utf-8", "replace")
                ct_names = _parse_crtsh(body, domain)
                findings.append(self.finding(
                    domain, "Certificate transparency names", Severity.INFO,
                    f"crt.sh returned {len(ct_names)} name(s) for {domain}; "
                    "they are resolved below alongside the wordlist.",
                    evidence="\n".join(ct_names[:100])))
                for name in ct_names:
                    if name != domain and name not in candidates:
                        candidates.append(name)
            except Exception as exc:  # crt.sh is best-effort
                findings.append(self.finding(
                    domain, "crt.sh lookup failed", Severity.LOW,
                    "Certificate-transparency lookup did not complete; "
                    "wordlist results only.", evidence=str(exc)))

        def resolve(name):
            return name, _resolve_host(name)

        found: list[tuple[str, list[str]]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            for name, ips in pool.map(resolve, candidates):
                if not ips:
                    continue
                if wildcard_ips and set(ips) <= wildcard_ips:
                    continue
                found.append((name, ips))

        for name, ips in sorted(found):
            findings.append(self.finding(
                name, "Subdomain resolves", Severity.INFO,
                f"{name} resolves to {', '.join(ips)}.",
                evidence=f"{name} -> {', '.join(ips)}"))
        findings.append(self.finding(
            domain, "Subdomain enumeration summary", Severity.INFO,
            f"Checked {len(candidates)} candidate name(s); "
            f"{len(found)} subdomain(s) resolve"
            + (" (wildcard matches filtered)." if wildcard_ips else ".")))
        return findings


# --------------------------------------------------------------------------
# dns_zone_transfer_check
# --------------------------------------------------------------------------

class DnsZoneTransferCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="dns_zone_transfer_check",
        category="dns",
        description="Attempt an AXFR zone transfer against the domain's "
                    "nameservers; a successful transfer leaks the full zone. "
                    "Scope-gated.",
        kind="builtin",
        network=True,
        target_param="target",
        params=[
            ParamSpec("target", "string", required=True,
                      description="Domain name (must be in scope)"),
            ParamSpec("timeout", "integer", default=5,
                      description="Per-nameserver timeout in seconds"),
            ParamSpec("nameserver", "string", default="",
                      description="Nameserver host/IP to test; empty discovers "
                                  "NS records and tests each"),
            ParamSpec("port", "integer", default=53,
                      description="Nameserver TCP port"),
            ParamSpec("dns_server", "string", default="",
                      description="Resolver IP for NS discovery"),
            ParamSpec("dns_port", "integer", default=53,
                      description="Resolver port for NS discovery"),
        ],
    )

    def run_local(self, ctx, params):
        domain = _clean_domain(get_str(params, "target"))
        _require_scope(ctx, domain)  # defense in depth beyond the registry
        timeout = _effective_timeout(ctx, params)
        port = get_int(params, "port", 53)
        nameserver = get_str(params, "nameserver").strip()
        findings = []

        if nameserver:
            servers = [nameserver]
        else:
            try:
                servers = dns_query(
                    domain, "NS",
                    server=get_str(params, "dns_server") or None,
                    timeout=timeout, port=get_int(params, "dns_port", 53))
            except (DnsError, OSError) as exc:
                return [self.finding(domain, "NS discovery failed",
                                     Severity.LOW,
                                     "Could not discover nameservers to test.",
                                     evidence=str(exc))]
            if not servers:
                return [self.finding(domain, "No nameservers found",
                                     Severity.LOW,
                                     "No NS records returned; nothing to test "
                                     "for zone transfer.")]

        for server in servers[:10]:
            server_ip = server
            try:
                ipaddress.ip_address(server)
            except ValueError:
                resolved = _resolve_host(server)
                if not resolved:
                    findings.append(self.finding(
                        domain, f"Nameserver {server} does not resolve",
                        Severity.LOW, evidence=server))
                    continue
                server_ip = resolved[0]
            try:
                result = _axfr_attempt(server_ip, domain, timeout=timeout, port=port)
            except (OSError, DnsError) as exc:
                findings.append(self.finding(
                    domain, f"Zone transfer not possible via {server}",
                    Severity.INFO,
                    "The nameserver refused or dropped the AXFR attempt, "
                    "which is the expected behaviour.",
                    evidence=f"{server} ({server_ip}:{port}): {exc}"))
                continue
            records = result.get("records", [])
            rcode = result.get("rcode", 0)
            if records:
                findings.append(self.finding(
                    domain, f"DNS zone transfer allowed by {server}",
                    Severity.CRITICAL,
                    "The nameserver handed over the full zone via AXFR. "
                    "This exposes every hostname and record in the zone, "
                    "including internal naming. Restrict zone transfers to "
                    "authorised secondary servers (TSIG / ACL).",
                    evidence=f"{server} ({server_ip}:{port}) returned "
                             f"{len(records)} record(s):\n"
                             + "\n".join(records[:50])))
            elif rcode != 0:
                findings.append(self.finding(
                    domain, f"Zone transfer refused by {server}",
                    Severity.INFO,
                    "AXFR was refused "
                    f"({_RCODE_NAMES.get(rcode, rcode)}), as expected.",
                    evidence=f"{server} ({server_ip}:{port}) rcode={rcode}"))
            else:
                findings.append(self.finding(
                    domain, f"Zone transfer returned no records via {server}",
                    Severity.INFO,
                    "AXFR completed without records; no zone data leaked.",
                    evidence=f"{server} ({server_ip}:{port})"))
        return findings


# --------------------------------------------------------------------------
# reverse_dns
# --------------------------------------------------------------------------

def _ptr_lookup(ip: str) -> tuple[str, list[str]]:
    """Return (hostname, aliases) for an IP. Patchable."""
    hostname, aliases, _addrs = socket.gethostbyaddr(ip)
    return hostname, aliases


class ReverseDnsAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="reverse_dns",
        category="dns",
        description="Reverse-DNS (PTR) lookup for an IP address or hostname, "
                    "with forward-confirmation of the returned name.",
        kind="builtin",
        network=True,
        target_param="target",
        params=[
            ParamSpec("target", "string", required=True,
                      description="IP address or hostname (must be in scope)"),
            ParamSpec("timeout", "integer", default=5,
                      description="Timeout in seconds (advisory for resolver)"),
        ],
    )

    def run_local(self, ctx, params):
        target = _clean_domain(get_str(params, "target"))
        _effective_timeout(ctx, params)  # resolver timeout is OS-controlled
        ip = target
        try:
            ipaddress.ip_address(target)
        except ValueError:
            resolved = _resolve_host(target)
            if not resolved:
                return [self.finding(target, "Target does not resolve",
                                     Severity.LOW,
                                     "Hostname has no address records, so "
                                     "there is nothing to reverse-lookup.")]
            ip = resolved[0]
        try:
            hostname, aliases = _ptr_lookup(ip)
        except (socket.herror, socket.gaierror, OSError) as exc:
            return [self.finding(ip, "No PTR record", Severity.INFO,
                                 "No reverse-DNS name is published for this "
                                 "address.", evidence=str(exc))]
        findings = [self.finding(
            ip, "PTR record", Severity.INFO,
            f"{ip} reverse-resolves to {hostname}.",
            evidence=hostname + (f" (aliases: {', '.join(aliases)})" if aliases else ""))]
        forward = _resolve_host(hostname)
        if forward and ip in forward:
            findings.append(self.finding(
                ip, "Forward-confirmed reverse DNS", Severity.INFO,
                f"{hostname} resolves back to {ip} (FCrDNS)."))
        elif forward:
            findings.append(self.finding(
                ip, "PTR name does not resolve back to this IP", Severity.LOW,
                f"{hostname} resolves to {', '.join(forward)}, not {ip}. "
                "Mismatched reverse DNS can indicate a stale PTR or a "
                "spoofed identity (relevant for mail servers).",
                evidence=f"PTR={hostname} forward={', '.join(forward)}"))
        return findings


DNS_ADAPTER_CLASSES = [
    DnsRecordsAdapter,
    EmailAuthCheckAdapter,
    SubdomainEnumAdapter,
    DnsZoneTransferCheckAdapter,
    ReverseDnsAdapter,
]
