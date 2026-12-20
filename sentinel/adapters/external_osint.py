"""External OSINT / network-diagnostic adapters.

Domain/host tools are scope-gated via target_param. Username/email lookups
(sherlock, holehe) are network tools whose subject is not a host, so they
carry target_param=None: the registry scope check keys off host targets.
Parsers never raise on malformed output."""
from __future__ import annotations

import re
import sys

from sentinel.adapters.base import ExternalAdapter, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _capped(params, name, default, lo, hi):
    try:
        v = get_int(params, name, default)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    return max(lo, min(hi, v))


def _username(params, name="username"):
    v = get_str(params, name).strip()
    if not v or v.startswith("-"):
        raise ValueError(f"{name} is empty or must not start with '-'")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", v):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


class TheHarvesterAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="theharvester", category="osint", kind="external",
        binary="theHarvester",
        description="Gather emails, hosts and IPs for a domain from public sources.",
        network=True, target_param="domain",
        params=[
            ParamSpec("domain", required=True, description="Domain in scope"),
            ParamSpec("source", default="bing",
                      enum=["bing", "duckduckgo", "crtsh", "baidu", "yahoo",
                            "brave", "all"],
                      description="Public source to query"),
            ParamSpec("limit", type="integer", default=100,
                      description="Result limit (1-500)"),
        ])

    def build_argv(self, params):
        source = _enum(params, "source", "bing",
                       {"bing", "duckduckgo", "crtsh", "baidu", "yahoo",
                        "brave", "all"})
        limit = _capped(params, "limit", 100, 1, 500)
        return ["theHarvester", "-d", safe_target(get_str(params, "domain")),
                "-b", source, "-l", str(limit)]

    def parse(self, output, params):
        target = get_str(params, "domain")
        findings, seen = [], set()
        text = output or ""
        try:
            for email in _EMAIL_RE.findall(text):
                email = email.rstrip(".").lower()
                if email not in seen:
                    seen.add(email)
                    findings.append(self.finding(
                        target, f"Email found: {email}", Severity.INFO,
                        evidence=email))
            section = None
            for line in text.splitlines():
                s = line.strip().strip("-*[] ")
                low = s.lower()
                if "hosts found" in low or "hosts:" == low:
                    section = "host"
                    continue
                if "ips found" in low or "ips:" == low:
                    section = "ip"
                    continue
                if low.endswith("found:") or low.endswith("found"):
                    section = None
                    continue
                if section == "host" and re.fullmatch(
                        r"[\w-]+(\.[\w-]+)+(:\d{1,3}(\.\d{1,3}){3})?", s):
                    host = s.split(":")[0].lower()
                    if host not in seen:
                        seen.add(host)
                        findings.append(self.finding(
                            target, f"Host found: {s}", Severity.INFO,
                            evidence=s))
                elif section == "ip" and re.fullmatch(
                        r"\d{1,3}(\.\d{1,3}){3}", s) and s not in seen:
                    seen.add(s)
                    findings.append(self.finding(
                        target, f"IP found: {s}", Severity.INFO, evidence=s))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SherlockAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="sherlock", category="osint", kind="external", binary="sherlock",
        description="Check whether a username exists across social networks.",
        network=True, target_param=None,
        params=[ParamSpec("username", required=True,
                          description="Username to look up"),
                ParamSpec("timeout", type="integer", default=10,
                          description="Per-site timeout seconds (1-60)")])

    def build_argv(self, params):
        timeout = _capped(params, "timeout", 10, 1, 60)
        return ["sherlock", "--timeout", str(timeout), "--print-found",
                _username(params)]

    def parse(self, output, params):
        target = get_str(params, "username")
        findings = []
        try:
            for line in (output or "").splitlines():
                m = re.match(r"\s*\[\+\]\s+([^:]+):\s+(\S+)", line)
                if m:
                    findings.append(self.finding(
                        target, f"Account found on {m.group(1).strip()}",
                        Severity.INFO, evidence=m.group(2)[:500],
                        references=[m.group(2)] if m.group(2).startswith("http") else []))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HoleheAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="holehe", category="osint", kind="external", binary="holehe",
        description="Check whether an email address is registered on websites.",
        network=True, target_param=None,
        params=[ParamSpec("email", required=True,
                          description="Email address to look up")])

    def build_argv(self, params):
        email = get_str(params, "email").strip()
        if email.startswith("-") or not _EMAIL_RE.fullmatch(email):
            raise ValueError(f"email is not a valid address: {email!r}")
        return ["holehe", email]

    def parse(self, output, params):
        target = get_str(params, "email")
        findings = []
        try:
            for line in (output or "").splitlines():
                m = re.match(r"\s*\[\+\]\s+(\S+)", line)
                if m:
                    findings.append(self.finding(
                        target, f"Email registered on {m.group(1)}",
                        Severity.INFO, evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_WHOIS_FIELDS = [
    (r"registrar", Severity.INFO), (r"creation date|created", Severity.INFO),
    (r"registry expiry date|expiry date|expires", Severity.INFO),
    (r"updated date", Severity.INFO), (r"name server", Severity.INFO),
    (r"registrant (?:name|organization|org)", Severity.INFO),
    (r"registrant email", Severity.LOW), (r"domain status", Severity.INFO),
    (r"dnssec", Severity.INFO),
]


class WhoisAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="whois", category="osint", kind="external", binary="whois",
        description="Look up domain/IP registration details.",
        network=True, target_param="target",
        params=[ParamSpec("target", required=True,
                          description="Domain or IP in scope")])

    def build_argv(self, params):
        return ["whois", safe_target(get_str(params, "target"))]

    def parse(self, output, params):
        target, findings, seen = get_str(params, "target"), [], set()
        try:
            for line in (output or "").splitlines():
                if ":" not in line or line.strip().startswith(("%", "#", ">>>")):
                    continue
                key, _, value = line.partition(":")
                key, value = key.strip(), value.strip()
                if not value:
                    continue
                for pattern, sev in _WHOIS_FIELDS:
                    if re.fullmatch(pattern, key, re.I):
                        ident = (key.lower(), value.lower())
                        if ident not in seen:
                            seen.add(ident)
                            findings.append(self.finding(
                                target, f"{key}: {value[:120]}", sev,
                                evidence=line.strip()[:500]))
                        break
            if re.search(r"(?i)no match|not found|no entries found",
                         output or "") and not findings:
                findings.append(self.finding(
                    target, "No WHOIS record found", Severity.LOW,
                    evidence=(output or "").strip().splitlines()[0][:500]
                    if (output or "").strip() else ""))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class DigAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="dig", category="osint", kind="external", binary="dig",
        description="Query DNS records for a domain.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Domain in scope"),
            ParamSpec("record_type", default="A",
                      enum=["A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME",
                            "PTR", "SRV", "CAA"],
                      description="DNS record type"),
            ParamSpec("server", description="Resolver to query (optional)"),
        ])

    def build_argv(self, params):
        rtype = get_str(params, "record_type", "A").strip().upper() or "A"
        if rtype not in {"A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME",
                         "PTR", "SRV", "CAA"}:
            raise ValueError(f"record_type is not supported: {rtype!r}")
        argv = ["dig"]
        server = get_str(params, "server").strip()
        if server:
            argv.append("@" + safe_target(server))
        argv += [safe_target(get_str(params, "target")), rtype,
                 "+noall", "+answer"]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        in_answer, saw_section = False, "ANSWER SECTION" in (output or "")
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                if "ANSWER SECTION" in s:
                    in_answer = True
                    continue
                if s.startswith(";;") and in_answer:
                    in_answer = False
                    continue
                if not s or s.startswith(";"):
                    continue
                if saw_section and not in_answer:
                    continue
                m = re.match(r"(\S+)\s+(\d+)\s+IN\s+([A-Z]+)\s+(.+)", s)
                if m:
                    findings.append(self.finding(
                        target,
                        f"{m.group(3)} record: {m.group(1)} -> {m.group(4)[:120]}",
                        Severity.INFO, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TracerouteAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="traceroute", category="osint", kind="external",
        binary="traceroute",
        description="Trace the network path to a host in scope.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host in scope"),
            ParamSpec("max_hops", type="integer", default=30,
                      description="Maximum hops (1-64)"),
        ])

    def build_argv(self, params):
        hops = _capped(params, "max_hops", 30, 1, 64)
        return ["traceroute", "-m", str(hops), "-w", "2",
                safe_target(get_str(params, "target"))]

    def parse(self, output, params):
        target, findings, hops = get_str(params, "target"), [], []
        try:
            for line in (output or "").splitlines():
                m = re.match(r"\s*(\d+)\s+(.+)", line)
                if not m:
                    continue
                rest = m.group(2).strip()
                hops.append((int(m.group(1)), rest))
                if "*" not in rest[:3]:
                    findings.append(self.finding(
                        target, f"Hop {m.group(1)}: {rest[:120]}",
                        Severity.INFO, evidence=line.strip()[:500]))
            if hops:
                findings.append(self.finding(
                    target, f"Traceroute reached hop {hops[-1][0]}",
                    Severity.INFO, evidence=f"hops={len(hops)}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class PingAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="ping", category="osint", kind="external", binary="ping",
        description="Check host reachability and round-trip time (count capped).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host in scope"),
            ParamSpec("count", type="integer", default=4,
                      description="Echo requests to send (1-10)"),
        ])

    def build_argv(self, params):
        count = _capped(params, "count", 4, 1, 10)
        target = safe_target(get_str(params, "target"))
        if sys.platform.startswith("win"):
            # Windows ping.exe: -n count, -w timeout in milliseconds.
            return ["ping", "-n", str(count), "-w", "2000", target]
        return ["ping", "-c", str(count), "-W", "2", target]

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        text = output or ""
        try:
            m = re.search(r"(\d+) packets transmitted, (\d+)(?: packets)? received"
                          r"(?:, ([\d.]+)% packet loss)?", text)
            if m:
                sent, received = int(m.group(1)), int(m.group(2))
                if received:
                    findings.append(self.finding(
                        target, f"Host responding: {received}/{sent} replies",
                        Severity.INFO, evidence=m.group(0)[:500]))
                else:
                    findings.append(self.finding(
                        target, "Host not responding to ping", Severity.LOW,
                        evidence=m.group(0)[:500]))
            if not findings:
                # Windows: "Packets: Sent = 4, Received = 4, Lost = 0"
                mw = re.search(r"Packets:\s*Sent = (\d+), Received = (\d+)",
                               text)
                if mw:
                    sent, received = int(mw.group(1)), int(mw.group(2))
                    if received:
                        findings.append(self.finding(
                            target,
                            f"Host responding: {received}/{sent} replies",
                            Severity.INFO, evidence=mw.group(0)[:500]))
                    else:
                        findings.append(self.finding(
                            target, "Host not responding to ping",
                            Severity.LOW, evidence=mw.group(0)[:500]))
                ma = re.search(r"Average = ([\d.]+)ms", text)
                if ma:
                    findings.append(self.finding(
                        target, f"Ping RTT avg {ma.group(1)} ms",
                        Severity.INFO, evidence=ma.group(0)[:500]))
            m = re.search(r"(?:rtt|round-trip)[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)",
                          text)
            if m:
                findings.append(self.finding(
                    target, f"Ping RTT avg {m.group(2)} ms", Severity.INFO,
                    evidence=m.group(0)[:500]))
            if not findings and re.search(
                    r"(?i)unknown host|name or service not known|"
                    r"destination host unreachable", text):
                findings.append(self.finding(
                    target, "Ping failed: host unreachable/unresolvable",
                    Severity.LOW, evidence=text.strip().splitlines()[0][:500]
                    if text.strip() else ""))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


OSINT_ADAPTER_CLASSES = [
    TheHarvesterAdapter, SherlockAdapter, HoleheAdapter, WhoisAdapter,
    DigAdapter, TracerouteAdapter, PingAdapter,
]
