"""Built-in DNS / email-auth adapters, extended pack, for N0PERM SENTINEL.

Tools: dnssec_check, caa_check, mta_sts_check, tls_rpt_check,
bimi_check.

builtin_dns's wire client only knows A/NS/CNAME/SOA/PTR/MX/TXT/AAAA/
AXFR, so this module carries a small extension of the same wire
format for DS (43), DNSKEY (48) and CAA (257), reusing builtin_dns's
name codec, scope/domain helpers and error type. Queries run over one
connected UDP socket per tool invocation (connected UDP also works in
sandboxes that block sendto), with a TCP fallback on truncation or a
blocked UDP path, mirroring dns_query's behaviour.

Every tool is scope-gated by the registry (network=True,
target_param="target") and re-checks scope in run_local. The
dns_server/dns_port params choose the resolver, as in builtin_dns;
they are not scope targets. mta_sts_check fetches the policy from
https://mta-sts.<domain>/... by protocol definition (a subdomain of
the in-scope target); an explicitly supplied policy_url override is
scope-checked before use.
"""
from __future__ import annotations

import http.client
import random
import re
import socket
import struct
import urllib.parse

from sentinel.adapters.base import BuiltinAdapter, get_int, get_str
from sentinel.adapters.builtin_dns import (
    DnsError,
    _clean_domain,
    _decode_name,
    _dns_params,
    _effective_timeout,
    _encode_name,
    _require_scope,
    _system_nameserver,
)
from sentinel.adapters.builtin_web import _http_request
from sentinel.core.models import ParamSpec, Severity, ToolSpec

QTYPE_CODES2 = {"A": 1, "TXT": 16, "DS": 43, "DNSKEY": 48, "CAA": 257}
_CODE_TO_QTYPE2 = {v: k for k, v in QTYPE_CODES2.items()}
_RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                4: "NOTIMP", 5: "REFUSED"}

# DNSSEC algorithm numbers (RFC 8624 implementation guidance).
_DNSSEC_ALGORITHMS = {
    1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSANSEC3SHA1",
    7: "RSASHA1NSEC3SHA1", 8: "RSASHA256", 10: "RSASHA512",
    12: "ECCGOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
    15: "ED25519", 16: "ED448",
}
_WEAK_DNSSEC_ALGORITHMS = {1, 3, 5, 6, 7, 12}


def _build_query2(name: str, qtype: str, query_id: int,
                  dnssec_ok: bool = False) -> bytes:
    flags = 0x0100  # RD
    additional = 1 if dnssec_ok else 0
    header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, additional)
    question = _encode_name(name) + struct.pack(
        "!HH", QTYPE_CODES2[qtype], 1)
    packet = header + question
    if dnssec_ok:
        # EDNS0 OPT: root name, type 41, UDP size 1232, TTL carries the
        # extended rcode/version/flags; DO bit is 0x8000 in the low word.
        packet += b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    return packet


def _parse_response2(data: bytes) -> dict:
    """Parse header flags + answer RRs with raw rdata preserved."""
    if len(data) < 12:
        raise DnsError("DNS response too short")
    qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(
        "!HHHHHH", data[:12])
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            raise DnsError("truncated resource record")
        rtype, _rclass, ttl, rdlength = struct.unpack(
            "!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        if len(rdata) != rdlength:
            raise DnsError("truncated rdata")
        answers.append({
            "name": name,
            "type": _CODE_TO_QTYPE2.get(rtype, f"TYPE{rtype}"),
            "ttl": ttl,
            "rdata": rdata,
            "rdata_offset": offset,
            "packet": data,
        })
        offset += rdlength
    return {
        "id": qid,
        "rcode": flags & 0x000F,
        "truncated": bool(flags & 0x0200),
        "authentic_data": bool(flags & 0x0020),
        "answers": answers,
    }


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks, remaining = [], count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise DnsError("connection closed mid-message")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _DnsClient:
    """One resolver endpoint; reuses a single connected UDP socket."""

    def __init__(self, server: str | None, port: int, timeout: float):
        self.server = server or _system_nameserver() or "8.8.8.8"
        self.port = port
        self.timeout = timeout
        self._udp: socket.socket | None = None
        self._udp_blocked = False

    def close(self):
        if self._udp is not None:
            self._udp.close()
            self._udp = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _exchange_udp(self, packet: bytes) -> bytes:
        if self._udp is None:
            family = socket.AF_INET6 if ":" in self.server else socket.AF_INET
            self._udp = socket.socket(family, socket.SOCK_DGRAM)
            self._udp.settimeout(self.timeout)
            self._udp.connect((self.server, self.port))
        self._udp.send(packet)
        return self._udp.recv(4096)

    def _exchange_tcp(self, packet: bytes) -> bytes:
        with socket.create_connection((self.server, self.port),
                                      timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            (length,) = struct.unpack("!H", _recv_exact(sock, 2))
            return _recv_exact(sock, length)

    def query(self, name: str, qtype: str,
              dnssec_ok: bool = False) -> dict:
        """Return the parsed response dict. NXDOMAIN is not an error
        here (callers read rcode); SERVFAIL/REFUSED raise DnsError."""
        qtype = qtype.upper()
        query_id = random.randint(0, 0xFFFF)
        packet = _build_query2(name, qtype, query_id, dnssec_ok)
        data = None
        if not self._udp_blocked:
            try:
                data = self._exchange_udp(packet)
            except PermissionError:
                # UDP blocked by local policy: DNS over TCP is equivalent.
                self._udp_blocked = True
                self.close()
        if data is None:
            data = self._exchange_tcp(packet)
        parsed = _parse_response2(data)
        if parsed["id"] != query_id and not self._udp_blocked:
            # Stray/mismatched packet: one retry read on the same socket.
            try:
                parsed = _parse_response2(self._udp.recv(4096))
            except OSError:
                pass
        if parsed["truncated"]:
            parsed = _parse_response2(self._exchange_tcp(packet))
        rcode = parsed["rcode"]
        if rcode not in (0, 3):
            raise DnsError(
                f"DNS query {name} {qtype} failed: "
                f"{_RCODE_NAMES.get(rcode, rcode)}", rcode=rcode)
        parsed["records"] = [a for a in parsed["answers"]
                             if a["type"] == qtype]
        return parsed


def _txt_values(response: dict) -> list[str]:
    values = []
    for record in response["records"]:
        rdata, parts, pos = record["rdata"], [], 0
        while pos < len(rdata):
            length = rdata[pos]
            pos += 1
            parts.append(rdata[pos:pos + length].decode("utf-8", "replace"))
            pos += length
        values.append("".join(parts))
    return values


def _client_from_params(params, timeout: float) -> _DnsClient:
    return _DnsClient(get_str(params, "dns_server") or None,
                      get_int(params, "dns_port", 53), timeout)


def _prepare(ctx, params):
    domain = _clean_domain(get_str(params, "target"))
    _require_scope(ctx, domain)
    return domain, _effective_timeout(ctx, params)


def _lookup_failed(adapter, domain, what, exc):
    return adapter.finding(
        domain, f"{what} lookup failed", Severity.LOW,
        "The DNS query did not complete, so this check is inconclusive.",
        evidence=f"{type(exc).__name__}: {exc}")


# --------------------------------------------------------------------------
# dnssec_check
# --------------------------------------------------------------------------

class DnssecCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="dnssec_check",
        category="dns",
        description="Check DNSSEC signing: DS records at the parent, "
                    "DNSKEY records in the zone, algorithm strength, and "
                    "whether the resolver sets the AD (authenticated data) "
                    "flag. Flags unsigned zones and broken chains of trust.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params(),
    )

    def run_local(self, ctx, params):
        domain, timeout = _prepare(ctx, params)
        findings = []
        with _client_from_params(params, timeout) as client:
            try:
                ds_resp = client.query(domain, "DS", dnssec_ok=True)
                ds_records = ds_resp["records"]
            except (DnsError, OSError) as exc:
                return [_lookup_failed(self, domain, "DS", exc)]
            try:
                key_resp = client.query(domain, "DNSKEY", dnssec_ok=True)
                key_records = key_resp["records"]
            except (DnsError, OSError) as exc:
                return [_lookup_failed(self, domain, "DNSKEY", exc)]
            ad_flag = None
            try:
                a_resp = client.query(domain, "A", dnssec_ok=True)
                ad_flag = a_resp["authentic_data"]
            except (DnsError, OSError):
                pass

        ds_algorithms = []
        for record in ds_records:
            rdata = record["rdata"]
            if len(rdata) >= 4:
                key_tag, algorithm, digest_type = struct.unpack(
                    "!HBB", rdata[:4])
                ds_algorithms.append(algorithm)
                findings.append(self.finding(
                    domain, "DS record published at parent", Severity.INFO,
                    "The parent zone delegates trust to this zone's keys.",
                    evidence=f"key_tag={key_tag} algorithm="
                             f"{algorithm} ({_DNSSEC_ALGORITHMS.get(algorithm, '?')}) "
                             f"digest_type={digest_type}"))
        key_algorithms = []
        ksk_count = 0
        for record in key_records:
            rdata = record["rdata"]
            if len(rdata) >= 4:
                flags, protocol, algorithm = struct.unpack("!HBB", rdata[:4])
                key_algorithms.append(algorithm)
                is_ksk = bool(flags & 0x0001)
                ksk_count += 1 if is_ksk else 0
                findings.append(self.finding(
                    domain,
                    f"DNSKEY published ({'KSK' if is_ksk else 'ZSK'})",
                    Severity.INFO,
                    "Zone signing key present"
                    + (" with the Secure Entry Point (KSK) flag."
                       if is_ksk else "."),
                    evidence=f"flags={flags} protocol={protocol} algorithm="
                             f"{algorithm} ({_DNSSEC_ALGORITHMS.get(algorithm, '?')})"))
        weak = sorted({a for a in ds_algorithms + key_algorithms
                       if a in _WEAK_DNSSEC_ALGORITHMS})
        if weak:
            findings.append(self.finding(
                domain, "Weak/deprecated DNSSEC algorithm", Severity.MEDIUM,
                "Algorithm(s) "
                + ", ".join(f"{a} ({_DNSSEC_ALGORITHMS.get(a, '?')})"
                            for a in weak)
                + " are deprecated (RFC 8624: MUST NOT sign with "
                  "RSAMD5/DSA/RSASHA1). Migrate to ECDSAP256SHA256 (13) "
                  "or ED25519 (15)."))
        if ds_records and key_records:
            findings.append(self.finding(
                domain, "DNSSEC chain of trust present", Severity.INFO,
                "DS at the parent and DNSKEY in the zone: validating "
                "resolvers can authenticate this domain's answers, "
                "blunting cache-poisoning/spoofing."))
            if ksk_count == 0:
                findings.append(self.finding(
                    domain, "No KSK (SEP flag) among DNSKEYs", Severity.LOW,
                    "None of the DNSKEYs carries the Secure Entry Point "
                    "flag; check the DS record points at a real KSK."))
        elif ds_records and not key_records:
            findings.append(self.finding(
                domain, "Broken DNSSEC: DS without DNSKEY", Severity.HIGH,
                "The parent publishes a DS record but the zone serves no "
                "DNSKEY, so validating resolvers return SERVFAIL: the "
                "domain is effectively down for validating users. Fix "
                "signing or remove the DS record."))
        elif key_records and not ds_records:
            findings.append(self.finding(
                domain, "DNSKEY without DS (island of security)",
                Severity.MEDIUM,
                "The zone is signed but the parent has no DS record, so "
                "no validator can build a chain of trust to it. Publish "
                "the DS record via your registrar."))
        else:
            findings.append(self.finding(
                domain, "Domain is not DNSSEC-signed", Severity.LOW,
                "No DS or DNSKEY records: answers for this domain cannot "
                "be authenticated, leaving email/web routing exposed to "
                "DNS spoofing and cache poisoning. Enable DNSSEC at the "
                "registrar/DNS host."))
        if ad_flag:
            findings.append(self.finding(
                domain, "Resolver validates (AD flag set)", Severity.INFO,
                "The resolver set Authenticated Data on the A answer, "
                "meaning it validated the DNSSEC chain itself."))
        elif ds_records and key_records:
            findings.append(self.finding(
                domain, "AD flag not set by resolver", Severity.INFO,
                "The zone looks signed but this resolver did not set the "
                "AD flag; it may not validate, or validation failed. "
                "Check with a known validating resolver."))
        return findings


# --------------------------------------------------------------------------
# caa_check
# --------------------------------------------------------------------------

def _parse_caa(record: dict) -> tuple[int, str, str] | None:
    rdata = record["rdata"]
    if len(rdata) < 2:
        return None
    flags, tag_length = rdata[0], rdata[1]
    if len(rdata) < 2 + tag_length:
        return None
    tag = rdata[2:2 + tag_length].decode("ascii", "replace").lower()
    value = rdata[2 + tag_length:].decode("utf-8", "replace")
    return flags, tag, value


class CaaCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="caa_check",
        category="dns",
        description="Check Certification Authority Authorization (CAA) "
                    "records: which CAs may issue certificates for the "
                    "domain, wildcard policy, and iodef incident reporting.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params(),
    )

    def run_local(self, ctx, params):
        domain, timeout = _prepare(ctx, params)
        with _client_from_params(params, timeout) as client:
            try:
                response = client.query(domain, "CAA")
            except (DnsError, OSError) as exc:
                return [_lookup_failed(self, domain, "CAA", exc)]
        parsed = [p for p in (_parse_caa(r) for r in response["records"]) if p]
        if not parsed:
            return [self.finding(
                domain, "No CAA records", Severity.LOW,
                "Any publicly trusted CA may issue certificates for this "
                "domain. Publish CAA records naming only your CA(s) "
                "(e.g. 0 issue \"letsencrypt.org\") plus an iodef contact "
                "to shrink the mis-issuance surface.")]
        findings = []
        issue = [v for _f, t, v in parsed if t == "issue"]
        issuewild = [v for _f, t, v in parsed if t == "issuewild"]
        iodef = [v for _f, t, v in parsed if t == "iodef"]
        evidence = "; ".join(f"{f} {t} \"{v}\"" for f, t, v in parsed)
        findings.append(self.finding(
            domain, "CAA records published", Severity.INFO,
            f"{len(parsed)} CAA record(s) restrict certificate issuance.",
            evidence=evidence))
        if any(v.strip() == ";" for v in issue):
            findings.append(self.finding(
                domain, "CAA forbids all certificate issuance", Severity.INFO,
                "issue \";\" means no CA may issue for this domain. "
                "Correct for domains that never use TLS; a blocker if "
                "you do.", evidence=evidence))
        if issue and not issuewild:
            findings.append(self.finding(
                domain, "No separate issuewild policy", Severity.INFO,
                "Without issuewild, the issue policy also governs "
                "wildcard certificates (RFC 8659). Add issuewild if "
                "wildcards should be tighter (or forbidden: "
                "0 issuewild \";\").", evidence=evidence))
        if not issue and not issuewild:
            findings.append(self.finding(
                domain, "CAA present but no issue/issuewild", Severity.LOW,
                "The CAA set contains no issuance policy, so issuance is "
                "effectively unrestricted despite CAA existing.",
                evidence=evidence))
        if not iodef:
            findings.append(self.finding(
                domain, "No CAA iodef reporting contact", Severity.LOW,
                "iodef tells CAs where to report issuance requests that "
                "violate your policy; without it, attempted mis-issuance "
                "is silent. Add 0 iodef \"mailto:security@"
                + domain + "\".", evidence=evidence))
        critical_unknown = [(f, t, v) for f, t, v in parsed
                            if f & 0x80 and t not in
                            ("issue", "issuewild", "iodef")]
        if critical_unknown:
            findings.append(self.finding(
                domain, "Critical CAA tag may block issuance", Severity.LOW,
                "A CAA record with the critical flag and a tag CAs may "
                "not understand forces compliant CAs to refuse issuance.",
                evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# mta_sts_check
# --------------------------------------------------------------------------

class MtaStsCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="mta_sts_check",
        category="email",
        description="Check MTA-STS: the _mta-sts TXT record plus the HTTPS "
                    "policy file (mode enforce/testing/none, max_age, mx "
                    "patterns). Without enforce mode, SMTP TLS can be "
                    "downgraded by a network attacker.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params([
            ParamSpec("policy_url", "string", default="",
                      description="Policy URL override (default: "
                                  "https://mta-sts.<domain>/.well-known/"
                                  "mta-sts.txt); must be in scope if set"),
        ]),
    )

    def run_local(self, ctx, params):
        domain, timeout = _prepare(ctx, params)
        with _client_from_params(params, timeout) as client:
            try:
                response = client.query(f"_mta-sts.{domain}", "TXT")
            except (DnsError, OSError) as exc:
                return [_lookup_failed(self, domain, "MTA-STS TXT", exc)]
        records = [r for r in _txt_values(response)
                   if r.strip().lower().startswith("v=stsv1")]
        if not records:
            return [self.finding(
                domain, "No MTA-STS record", Severity.LOW,
                "No v=STSv1 TXT record at _mta-sts." + domain + ": sending "
                "MTAs cannot discover an enforce-TLS policy, so inbound "
                "mail TLS can be stripped by a network attacker. Publish "
                "MTA-STS with mode: enforce (after a testing period).")]
        record = records[0]
        findings = [self.finding(
            domain, "MTA-STS TXT record present", Severity.INFO,
            "Senders can discover the policy; the policy file decides "
            "whether it actually enforces TLS.", evidence=record)]
        if not re.search(r"\bid\s*=\s*[A-Za-z0-9]+", record):
            findings.append(self.finding(
                domain, "MTA-STS record missing id", Severity.LOW,
                "The id field versions the policy; without it senders "
                "cannot tell when the policy changed.",
                evidence=record))
        policy_url = get_str(params, "policy_url").strip()
        if policy_url:
            _require_scope(ctx, policy_url)
        else:
            policy_url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
        try:
            resp = _http_request(policy_url, timeout=timeout, ctx=ctx)
        except (OSError, http.client.HTTPException) as exc:
            findings.append(self.finding(
                domain, "MTA-STS policy file unreachable", Severity.MEDIUM,
                "The TXT record advertises a policy but fetching it "
                "failed; senders will ignore MTA-STS for this domain.",
                evidence=f"{policy_url} {type(exc).__name__}: {exc}"))
            return findings
        if resp["status"] != 200:
            findings.append(self.finding(
                domain, "MTA-STS policy file not served", Severity.MEDIUM,
                f"GET {policy_url} returned HTTP {resp['status']}; "
                "senders will ignore MTA-STS for this domain.",
                evidence=f"status={resp['status']}"))
            return findings
        policy = {}
        mx_patterns = []
        for line in resp["body"].decode("utf-8", "replace").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                key, value = key.strip().lower(), value.strip()
                if key == "mx":
                    mx_patterns.append(value)
                else:
                    policy[key] = value
        mode = policy.get("mode", "").lower()
        evidence = (f"policy version={policy.get('version', '?')} "
                    f"mode={mode or '(missing)'} "
                    f"max_age={policy.get('max_age', '(missing)')} "
                    f"mx={mx_patterns or '(none)'}")
        if policy.get("version", "").upper() != "STSV1":
            findings.append(self.finding(
                domain, "MTA-STS policy version invalid", Severity.MEDIUM,
                "The policy file must start with version: STSv1.",
                evidence=evidence))
        if mode == "enforce":
            findings.append(self.finding(
                domain, "MTA-STS mode: enforce", Severity.INFO,
                "Senders must use verified TLS to your MX hosts or defer "
                "delivery; downgrade attacks are blocked.",
                evidence=evidence))
        elif mode == "testing":
            findings.append(self.finding(
                domain, "MTA-STS mode: testing (not enforcing)",
                Severity.LOW,
                "Testing mode only reports failures (via TLS-RPT); mail "
                "still flows over cleartext when TLS fails. Move to "
                "enforce once reports are clean.", evidence=evidence))
        elif mode == "none":
            findings.append(self.finding(
                domain, "MTA-STS mode: none (policy disabled)",
                Severity.MEDIUM,
                "The published policy explicitly disables MTA-STS.",
                evidence=evidence))
        else:
            findings.append(self.finding(
                domain, "MTA-STS policy mode missing/invalid",
                Severity.MEDIUM,
                "The policy file has no valid mode (enforce/testing/none); "
                "senders will ignore it.", evidence=evidence))
        try:
            max_age = int(policy.get("max_age", ""))
        except ValueError:
            max_age = None
        if max_age is None:
            findings.append(self.finding(
                domain, "MTA-STS max_age missing/invalid", Severity.LOW,
                "max_age bounds how long senders cache the policy; it is "
                "required by RFC 8461.", evidence=evidence))
        elif max_age < 86400:
            findings.append(self.finding(
                domain, "MTA-STS max_age under one day", Severity.LOW,
                f"max_age={max_age}s makes the policy easy to wait out "
                "and forces frequent refetches; a week or more is "
                "typical once enforcing.", evidence=evidence))
        if not mx_patterns:
            findings.append(self.finding(
                domain, "MTA-STS policy lists no mx patterns",
                Severity.MEDIUM,
                "Without mx: lines, senders cannot validate which MX "
                "hosts the policy covers.", evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# tls_rpt_check
# --------------------------------------------------------------------------

class TlsRptCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="tls_rpt_check",
        category="email",
        description="Check SMTP TLS Reporting (TLS-RPT): the _smtp._tls "
                    "TXT record and its rua reporting destinations, which "
                    "surface TLS downgrade/failure reports from senders.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params(),
    )

    def run_local(self, ctx, params):
        domain, timeout = _prepare(ctx, params)
        with _client_from_params(params, timeout) as client:
            try:
                response = client.query(f"_smtp._tls.{domain}", "TXT")
            except (DnsError, OSError) as exc:
                return [_lookup_failed(self, domain, "TLS-RPT TXT", exc)]
        records = [r for r in _txt_values(response)
                   if r.strip().lower().startswith("v=tlsrptv1")]
        if not records:
            return [self.finding(
                domain, "No TLS-RPT record", Severity.LOW,
                "No v=TLSRPTv1 TXT record at _smtp._tls." + domain + ": "
                "senders have nowhere to report TLS failures/downgrade "
                "attempts against your MX hosts, so MTA-STS problems and "
                "attacks stay invisible. Publish "
                "v=TLSRPTv1; rua=mailto:tls-reports@" + domain)]
        record = records[0]
        rua_match = re.search(r"\brua\s*=\s*([^;]+)", record, re.IGNORECASE)
        findings = []
        if not rua_match:
            findings.append(self.finding(
                domain, "TLS-RPT record without rua", Severity.MEDIUM,
                "The record exists but names no reporting destination, "
                "so no reports can be delivered.", evidence=record))
            return findings
        destinations = [d.strip() for d in rua_match.group(1).split(",")
                        if d.strip()]
        valid = [d for d in destinations
                 if d.lower().startswith(("mailto:", "https://"))]
        findings.append(self.finding(
            domain, "TLS-RPT reporting configured", Severity.INFO,
            "Senders can report SMTP TLS failures to: "
            + ", ".join(destinations) + ".",
            evidence=record))
        if len(valid) != len(destinations):
            findings.append(self.finding(
                domain, "TLS-RPT rua has invalid destination(s)",
                Severity.LOW,
                "rua destinations must be mailto: or https: URIs; invalid "
                "entries are ignored by reporters.", evidence=record))
        if destinations and all(d.lower().startswith("mailto:")
                                for d in destinations):
            findings.append(self.finding(
                domain, "TLS-RPT reports go to a mailbox only",
                Severity.INFO,
                "Mailto reporting works, but an https: collector makes "
                "report volume analysable; make sure the mailbox is "
                "actually monitored.", evidence=record))
        return findings


# --------------------------------------------------------------------------
# bimi_check
# --------------------------------------------------------------------------

class BimiCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="bimi_check",
        category="email",
        description="Check Brand Indicators for Message Identification "
                    "(BIMI): the <selector>._bimi TXT record, logo URL "
                    "(l=) and Verified Mark Certificate URL (a=). BIMI "
                    "only displays with DMARC enforcement, which this "
                    "tool notes but does not re-check.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_dns_params([
            ParamSpec("selector", "string", default="default",
                      description="BIMI selector (default: 'default')"),
        ]),
    )

    def run_local(self, ctx, params):
        domain, timeout = _prepare(ctx, params)
        selector = get_str(params, "selector", "default").strip() or "default"
        if not re.fullmatch(r"[A-Za-z0-9_-]+", selector):
            raise ValueError(f"invalid BIMI selector: {selector!r}")
        with _client_from_params(params, timeout) as client:
            try:
                response = client.query(f"{selector}._bimi.{domain}", "TXT")
            except (DnsError, OSError) as exc:
                return [_lookup_failed(self, domain, "BIMI TXT", exc)]
        records = [r for r in _txt_values(response)
                   if r.strip().lower().startswith("v=bimi1")]
        if not records:
            return [self.finding(
                domain, "No BIMI record", Severity.INFO,
                f"No v=BIMI1 TXT record at {selector}._bimi.{domain}. "
                "BIMI is optional brand display in supporting inboxes; "
                "it requires DMARC at enforcement (p=quarantine/reject) "
                "and, for Gmail, a Verified Mark Certificate.")]
        record = records[0]
        fields = {}
        for chunk in record.split(";"):
            if "=" in chunk:
                key, value = chunk.split("=", 1)
                fields[key.strip().lower()] = value.strip()
        findings = [self.finding(
            domain, "BIMI record present", Severity.INFO,
            "A BIMI record is published; display still depends on DMARC "
            "enforcement and the receiving provider.",
            evidence=record)]
        logo = fields.get("l", "")
        if not logo:
            findings.append(self.finding(
                domain, "BIMI record has no logo (l=)", Severity.MEDIUM,
                "Without l= pointing at an SVG Tiny PS logo over HTTPS, "
                "there is nothing for inboxes to display.",
                evidence=record))
        elif not logo.lower().startswith("https://"):
            findings.append(self.finding(
                domain, "BIMI logo not served over HTTPS", Severity.LOW,
                "The l= logo URL must be https://; plain HTTP logos are "
                "rejected.", evidence=f"l={logo}"))
        elif not urllib.parse.urlparse(logo).path.lower().endswith(".svg"):
            findings.append(self.finding(
                domain, "BIMI logo is not an .svg URL", Severity.LOW,
                "BIMI logos must be SVG Tiny Portable/Secure; other "
                "formats are rejected by providers.",
                evidence=f"l={logo}"))
        authority = fields.get("a", "")
        if not authority:
            findings.append(self.finding(
                domain, "BIMI without Verified Mark Certificate (a=)",
                Severity.LOW,
                "No a= VMC/CMC URL: Gmail requires a Verified Mark "
                "Certificate before showing the logo, so display will "
                "be limited to providers that accept self-asserted BIMI.",
                evidence=record))
        elif not authority.lower().startswith("https://"):
            findings.append(self.finding(
                domain, "BIMI certificate URL not HTTPS", Severity.LOW,
                "The a= certificate URL must be https://.",
                evidence=f"a={authority}"))
        return findings


DNS_EMAIL_ADAPTER_CLASSES = [
    DnssecCheckAdapter,
    CaaCheckAdapter,
    MtaStsCheckAdapter,
    TlsRptCheckAdapter,
    BimiCheckAdapter,
]
