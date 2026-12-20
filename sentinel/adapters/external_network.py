"""External network / discovery adapters for N0PERM SENTINEL.

Each adapter only builds an argv list (never a shell string) and parses the
tool's stdout into Findings. Targets are validated with ``safe_target`` plus
a host/domain shape check so a value can never become an extra flag.
Safe defaults: modest rates, no destructive/exploitation flags.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 500
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)"
    r"(\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*\.?$"
)
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PORTS_RE = re.compile(r"^\d{1,5}([,-]\d{1,5})*$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._\\@-]{1,64}$")


def _host(value, *, allow_cidr=False, allow_port=False, domain_only=False):
    """Validate a host / IP / domain target; return cleaned value."""
    v = safe_target(value)
    if "://" in v or "/" in v and not allow_cidr:
        raise ValueError(f"target must be a host or IP, not a URL/path: {v!r}")
    host = v
    if allow_cidr and "/" in v:
        host, _, prefix = v.partition("/")
        if not prefix.isdigit() or not (0 <= int(prefix) <= 128):
            raise ValueError(f"invalid CIDR prefix: {v!r}")
    if allow_port and ":" in host and host.count(":") == 1:
        host, _, port = host.partition(":")
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError(f"invalid port: {v!r}")
    elif ":" in host and not re.fullmatch(r"[0-9a-fA-F:]+", host):
        raise ValueError(f"invalid host: {v!r}")
    if _IPV4_RE.match(host):
        if any(int(o) > 255 for o in host.split(".")):
            raise ValueError(f"invalid IPv4 address: {v!r}")
        if domain_only:
            raise ValueError(f"target must be a domain name: {v!r}")
        return v
    if ":" in host:  # bare IPv6 literal
        if domain_only:
            raise ValueError(f"target must be a domain name: {v!r}")
        return v
    if not _HOST_RE.match(host):
        raise ValueError(f"invalid host/domain target: {v!r}")
    if domain_only and "." not in host.rstrip("."):
        raise ValueError(f"target must be a domain name: {v!r}")
    return v


def _ports(value, default=""):
    v = str(value or "").strip() or default
    if not v:
        return ""
    if not _PORTS_RE.match(v):
        raise ValueError(f"invalid port list: {v!r}")
    for part in re.split(r"[,-]", v):
        if not (1 <= int(part) <= 65535):
            raise ValueError(f"port out of range: {part!r}")
    return v


def _clamp(value, lo, hi):
    return max(lo, min(hi, int(value)))


def _enum(value, allowed, name):
    v = str(value or "").strip()
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _username(value):
    v = str(value or "").strip()
    if v and not _USERNAME_RE.match(v):
        raise ValueError(f"invalid username: {v!r}")
    return v


def _password(value):
    v = "" if value is None else str(value)
    if any(c in v for c in "\x00\n\r"):
        raise ValueError("password contains illegal characters")
    return v


def _target(params, **kw):
    return _host(get_str(params, "target"), **kw)


def _lines(output):
    return str(output or "").splitlines()


class NmapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="nmap", category="network",
        description="Port scan with service/version detection and optional safe NSE scripts.",
        kind="external", binary="nmap", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host, IP or CIDR to scan"),
            ParamSpec("ports", "string", False, "", "Port list/range e.g. 22,80,443 or 1-1000"),
            ParamSpec("top_ports", "integer", False, 1000, "Top N ports when ports is empty"),
            ParamSpec("service_version", "boolean", False, True, "Enable -sV version detection"),
            ParamSpec("scripts", "string", False, "none", "NSE script set",
                      enum=["none", "default", "safe", "discovery", "http-enum", "smb-enum-shares"]),
            ParamSpec("timing", "integer", False, 3, "Timing template 0-4 (capped)"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, allow_cidr=True)
        argv = []
        if get_bool(params, "service_version", True):
            argv.append("-sV")
        argv.append(f"-T{_clamp(get_int(params, 'timing', 3), 0, 4)}")
        argv.append("--open")
        ports = _ports(get_str(params, "ports"))
        if ports:
            argv += ["-p", ports]
        else:
            argv += ["--top-ports", str(_clamp(get_int(params, "top_ports", 1000), 1, 10000))]
        scripts = _enum(get_str(params, "scripts", "none") or "none",
                        {"none", "default", "safe", "discovery", "http-enum", "smb-enum-shares"}, "scripts")
        if scripts != "none":
            argv += ["--script", scripts]
        argv.append(target)
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        risky = {21: Severity.LOW, 23: Severity.MEDIUM, 445: Severity.LOW,
                 3389: Severity.LOW, 6379: Severity.MEDIUM, 27017: Severity.MEDIUM}
        try:
            for line in _lines(output):
                m = re.match(r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", line.strip())
                if m:
                    port, proto, service, version = m.groups()
                    findings.append(self.finding(
                        target, f"Open port {port}/{proto} ({service})",
                        risky.get(int(port), Severity.INFO),
                        description=f"{service} service reachable on {port}/{proto}.",
                        evidence=line.strip()))
                    continue
                s = line.strip()
                if "VULNERABLE" in s.upper() and s.startswith("|"):
                    findings.append(self.finding(
                        target, "Nmap script reports a vulnerability", Severity.HIGH,
                        description=s.lstrip("|_ ").strip(), evidence=s))
                elif re.match(r"^\|_?\s*[a-z0-9-]+:", s):
                    findings.append(self.finding(
                        target, f"Nmap script output: {s.lstrip('|_ ').split(':', 1)[0]}",
                        Severity.INFO, description=s.lstrip("|_ ").strip(), evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class MasscanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="masscan", category="network",
        description="Fast asynchronous port scan (rate capped; usually needs privileges).",
        kind="external", binary="masscan", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "IP or CIDR to scan"),
            ParamSpec("ports", "string", False, "80,443", "Port list/range"),
            ParamSpec("rate", "integer", False, 1000, "Packets per second (capped at 10000)"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, allow_cidr=True)
        ports = _ports(get_str(params, "ports"), "80,443")
        rate = _clamp(get_int(params, "rate", 1000), 1, 10000)
        return ["-p", ports, "--rate", str(rate), "--open", target]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                m = re.search(r"Discovered open port (\d{1,5})/(tcp|udp) on (\S+)", line)
                if not m:
                    m2 = re.match(r"^open\s+(tcp|udp)\s+(\d{1,5})\s+(\S+)", line.strip())
                    if m2:
                        proto, port, host = m2.groups()
                        m = type("M", (), {"groups": lambda self: (port, proto, host)})()
                if m:
                    port, proto, host = m.groups()
                    findings.append(self.finding(
                        target, f"Open port {port}/{proto} on {host}", Severity.INFO,
                        description="Port reported open by masscan.", evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class RustscanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="rustscan", category="network",
        description="Fast port discovery handing open ports to nmap service detection.",
        kind="external", binary="rustscan", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host or IP to scan"),
            ParamSpec("ports", "string", False, "", "Port list; empty scans 1-1000"),
            ParamSpec("batch_size", "integer", False, 1000, "Batch size (capped at 4500)"),
            ParamSpec("timeout_ms", "integer", False, 1500, "Per-port timeout in ms"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, allow_cidr=True)
        argv = ["-a", target,
                "--batch-size", str(_clamp(get_int(params, "batch_size", 1000), 1, 4500)),
                "--timeout", str(_clamp(get_int(params, "timeout_ms", 1500), 100, 10000))]
        ports = _ports(get_str(params, "ports"))
        if ports:
            argv += ["-p", ports]
        else:
            argv += ["-r", "1-1000"]
        argv += ["--", "-sV"]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                m = re.search(r"\bOpen\s+(\S+):(\d{1,5})\b", line)
                if m:
                    host, port = m.groups()
                    if (host, port) not in seen:
                        seen.add((host, port))
                        findings.append(self.finding(
                            target, f"Open port {port} on {host}", Severity.INFO,
                            description="Port reported open by RustScan.", evidence=line.strip()))
                    continue
                m = re.match(r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)", line.strip())
                if m and (target, m.group(1)) not in seen:
                    seen.add((target, m.group(1)))
                    findings.append(self.finding(
                        target, f"Open port {m.group(1)}/{m.group(2)} ({m.group(3)})",
                        Severity.INFO, evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class SubfinderAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="subfinder", category="network",
        description="Passive subdomain enumeration from public sources.",
        kind="external", binary="subfinder", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Domain to enumerate"),
            ParamSpec("all_sources", "boolean", False, False, "Use all sources (-all)"),
            ParamSpec("recursive", "boolean", False, False, "Recursive enumeration"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, domain_only=True)
        argv = ["-d", target, "-silent"]
        if get_bool(params, "all_sources", False):
            argv.append("-all")
        if get_bool(params, "recursive", False):
            argv.append("-recursive")
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                host = line.strip().lower().rstrip(".")
                if host and host not in seen and _HOST_RE.match(host) and "." in host:
                    seen.add(host)
                    findings.append(self.finding(
                        target, f"Subdomain discovered: {host}", Severity.INFO,
                        description="Subdomain found in passive sources.", evidence=host))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class AmassAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="amass", category="network",
        description="Attack-surface / subdomain enumeration (passive by default).",
        kind="external", binary="amass", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Domain to enumerate"),
            ParamSpec("mode", "string", False, "passive", "Enumeration mode",
                      enum=["passive", "active"]),
            ParamSpec("timeout_minutes", "integer", False, 10, "Timeout in minutes (capped)"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, domain_only=True)
        mode = _enum(get_str(params, "mode", "passive") or "passive",
                     {"passive", "active"}, "mode")
        return ["enum", f"-{mode}", "-timeout",
                str(_clamp(get_int(params, "timeout_minutes", 10), 1, 60)),
                "-d", target]

    def parse(self, output, params):
        target = get_str(params, "target").lower()
        findings, seen = [], set()
        try:
            for line in _lines(output):
                for host in re.findall(r"\b([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+)\b", line):
                    host = host.lower().rstrip(".")
                    if target and not (host == target or host.endswith("." + target)):
                        continue
                    if host not in seen and _HOST_RE.match(host):
                        seen.add(host)
                        findings.append(self.finding(
                            target, f"Subdomain discovered: {host}", Severity.INFO,
                            description="Host found by amass enumeration.",
                            evidence=line.strip()[:500]))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class FierceAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="fierce", category="network",
        description="DNS reconnaissance: zone transfer attempt and subdomain brute force.",
        kind="external", binary="fierce", network=True, target_param="target",
        params=[ParamSpec("target", "string", True, None, "Domain to enumerate")],
    )

    def build_argv(self, params):
        return ["--domain", _target(params, domain_only=True)]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                m = re.search(r"Found:\s*([a-zA-Z0-9_.-]+)\.?\s*\(([^)]*)\)", line)
                if m and m.group(1).lower() not in seen:
                    seen.add(m.group(1).lower())
                    findings.append(self.finding(
                        target, f"Host discovered: {m.group(1).rstrip('.')}", Severity.INFO,
                        description=f"Resolved to {m.group(2)}.", evidence=line.strip()))
                elif "zone transfer" in line.lower() and "successful" in line.lower() and "unsuccessful" not in line.lower():
                    findings.append(self.finding(
                        target, "DNS zone transfer succeeded", Severity.HIGH,
                        description="Authoritative server allowed a full zone transfer.",
                        evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class DnsenumAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="dnsenum", category="network",
        description="DNS enumeration: records, zone transfer check, subdomain brute force.",
        kind="external", binary="dnsenum", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Domain to enumerate"),
            ParamSpec("threads", "integer", False, 5, "Threads (capped at 20)"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, domain_only=True)
        return ["--threads", str(_clamp(get_int(params, "threads", 5), 1, 20)),
                "--noreverse", target]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings, seen = [], set()
        try:
            for line in _lines(output):
                s = line.strip()
                if "zone transfer" in s.lower() and (("successful" in s.lower() and "unsuccessful" not in s.lower()) or "axfr" in s.lower()):
                    findings.append(self.finding(
                        target, "DNS zone transfer may be possible", Severity.HIGH,
                        evidence=s))
                    continue
                m = re.match(r"^([a-zA-Z0-9_.-]+\.[a-zA-Z]{2,})\.?\s+(?:\d+\s+IN\s+)?"
                             r"(A|AAAA|CNAME|MX|NS|TXT)?\s*(\S.*)?$", s)
                if m and ("." in m.group(1)) and s not in seen and (
                        m.group(2) or (m.group(3) and _IPV4_RE.match(m.group(3).strip()))):
                    seen.add(s)
                    findings.append(self.finding(
                        target, f"DNS record: {m.group(1).rstrip('.')}", Severity.INFO,
                        description=s, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class Enum4linuxNgAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="enum4linux-ng", category="network",
        description="SMB/NetBIOS enumeration: shares, users, groups, OS and signing info.",
        kind="external", binary="enum4linux-ng", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host or IP"),
            ParamSpec("username", "string", False, "", "Optional username"),
            ParamSpec("password", "string", False, "", "Optional password"),
        ],
    )

    def build_argv(self, params):
        target = _target(params)
        argv = ["-A"]
        user = _username(get_str(params, "username"))
        if user:
            argv += ["-u", user, "-p", _password(params.get("password", ""))]
        argv.append(target)
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                low = s.lower()
                if not s:
                    continue
                if "anonymous" in low and ("success" in low or "allowed" in low or "[+]" in s):
                    sev, title = Severity.MEDIUM, "Anonymous SMB access allowed"
                elif "signing" in low and ("not required" in low or "disabled" in low):
                    sev, title = Severity.MEDIUM, "SMB signing not required"
                elif re.search(r"\bshare\b", low) and ("[+]" in s or ":" in s):
                    sev, title = Severity.LOW, "SMB share enumerated"
                elif re.search(r"\buser\b", low) and ("[+]" in s or ":" in s):
                    sev, title = Severity.INFO, "SMB user enumerated"
                elif s.startswith("[+]") and len(s) > 4:
                    sev, title = Severity.INFO, "SMB enumeration result"
                else:
                    continue
                findings.append(self.finding(target, title, sev,
                                             description=s, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class SmbmapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="smbmap", category="network",
        description="Enumerate SMB shares and read/write permissions.",
        kind="external", binary="smbmap", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host or IP"),
            ParamSpec("username", "string", False, "", "Optional username"),
            ParamSpec("password", "string", False, "", "Optional password"),
            ParamSpec("domain", "string", False, "", "Optional domain/workgroup"),
        ],
    )

    def build_argv(self, params):
        target = _target(params)
        argv = ["-H", target]
        user = _username(get_str(params, "username"))
        if user:
            argv += ["-u", user, "-p", _password(params.get("password", ""))]
        domain = get_str(params, "domain").strip()
        if domain:
            argv += ["-d", _host(domain)]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                m = re.match(r"^\s*(\S+)\s+(NO ACCESS|READ ONLY|READ,\s*WRITE|WRITE ONLY)\s*(.*)$",
                             line)
                if m:
                    share, perm, comment = m.groups()
                    sev = (Severity.MEDIUM if "WRITE" in perm else
                           Severity.LOW if "READ" in perm else Severity.INFO)
                    findings.append(self.finding(
                        target, f"SMB share {share}: {perm}", sev,
                        description=comment.strip() or "Share permission enumerated.",
                        evidence=line.strip()))
                elif "authentication error" in line.lower():
                    findings.append(self.finding(
                        target, "SMB authentication failed", Severity.INFO,
                        evidence=line.strip()))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class RpcclientAdapter(ExternalAdapter):
    _COMMANDS = {"srvinfo", "enumdomusers", "enumdomgroups", "querydominfo",
                 "netshareenumall", "lsaquery"}
    spec = ToolSpec(
        name="rpcclient", category="network",
        description="Run a single read-only MS-RPC enumeration command (null session by default).",
        kind="external", binary="rpcclient", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host or IP"),
            ParamSpec("command", "string", False, "srvinfo", "Enumeration command",
                      enum=["srvinfo", "enumdomusers", "enumdomgroups", "querydominfo",
                            "netshareenumall", "lsaquery"]),
            ParamSpec("username", "string", False, "", "Optional username (empty = null session)"),
            ParamSpec("password", "string", False, "", "Optional password"),
        ],
    )

    def build_argv(self, params):
        target = _target(params)
        command = _enum(get_str(params, "command", "srvinfo") or "srvinfo",
                        self._COMMANDS, "command")
        user = _username(get_str(params, "username"))
        if user:
            cred = f"{user}%{_password(params.get('password', ''))}"
            return ["-U", cred, "-c", command, target]
        return ["-U", "", "-N", "-c", command, target]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"^(user|group):\[([^\]]+)\]\s*rid:\[([^\]]+)\]", s)
                if m:
                    findings.append(self.finding(
                        target, f"Domain {m.group(1)} enumerated: {m.group(2)}",
                        Severity.INFO, description=f"RID {m.group(3)}", evidence=s))
                    continue
                m = re.match(r"^(netname|remark|path|password):\s*(.+)$", s)
                if m and m.group(1) == "netname":
                    findings.append(self.finding(
                        target, f"Share enumerated: {m.group(2)}", Severity.LOW, evidence=s))
                    continue
                m = re.match(r"^([A-Za-z][\w ]{1,40}):\s+(\S.*)$", s)
                if m and m.group(1).strip().lower() in {
                        "platform id", "os version", "server type", "domain",
                        "domain sid", "server name", "workgroup"}:
                    findings.append(self.finding(
                        target, f"RPC info: {m.group(1).strip()}", Severity.INFO,
                        description=m.group(2).strip(), evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class NetexecAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="netexec", category="network",
        description="Network service enumeration/auth check (nxc); no module execution.",
        kind="external", binary="nxc", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "Host, IP or CIDR"),
            ParamSpec("protocol", "string", False, "smb", "Protocol",
                      enum=["smb", "ldap", "winrm", "ssh", "ftp", "mssql", "rdp"]),
            ParamSpec("username", "string", False, "", "Optional username"),
            ParamSpec("password", "string", False, "", "Optional password"),
            ParamSpec("shares", "boolean", False, False, "List shares (smb only)"),
        ],
    )

    def build_argv(self, params):
        target = _target(params, allow_cidr=True)
        protocol = _enum(get_str(params, "protocol", "smb") or "smb",
                         {"smb", "ldap", "winrm", "ssh", "ftp", "mssql", "rdp"}, "protocol")
        argv = [protocol, target]
        user = _username(get_str(params, "username"))
        if user:
            argv += ["-u", user, "-p", _password(params.get("password", ""))]
        if get_bool(params, "shares", False) and protocol == "smb":
            argv.append("--shares")
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if "Pwn3d!" in s:
                    findings.append(self.finding(
                        target, "Admin access confirmed (Pwn3d!)", Severity.CRITICAL,
                        description="Supplied credentials have administrative access.",
                        evidence=s))
                elif "[+]" in s:
                    findings.append(self.finding(
                        target, "Successful authentication / service check", Severity.MEDIUM,
                        description=s, evidence=s))
                elif re.search(r"\b(READ|WRITE)\b", s) and re.search(r"\b(SMB|share)\b", s, re.I):
                    sev = Severity.MEDIUM if "WRITE" in s else Severity.LOW
                    findings.append(self.finding(
                        target, "Share permission enumerated", sev, evidence=s))
                elif re.match(r"^(SMB|LDAP|WINRM|SSH|FTP|MSSQL|RDP)\s+\S+\s+\d+\s+\S+\s+\[\*\]", s):
                    findings.append(self.finding(
                        target, "Service banner / host info", Severity.INFO, evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


class HttpxAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="httpx", category="network",
        description="Probe an HTTP(S) service: status, title, server and technologies.",
        kind="external", binary="httpx", network=True, target_param="target",
        params=[
            ParamSpec("target", "string", True, None, "URL or host to probe"),
            ParamSpec("rate_limit", "integer", False, 50, "Requests/sec (capped at 100)"),
            ParamSpec("follow_redirects", "boolean", False, False, "Follow redirects"),
        ],
    )

    def build_argv(self, params):
        raw = get_str(params, "target")
        target = safe_target(raw, url=True) if "://" in raw else _host(raw, allow_port=True)
        argv = ["-u", target, "-json", "-title", "-status-code", "-tech-detect",
                "-web-server", "-silent", "-rate-limit",
                str(_clamp(get_int(params, "rate_limit", 50), 1, 100))]
        if get_bool(params, "follow_redirects", False):
            argv.append("-fr")
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("{"):
                    try:
                        d = json.loads(s)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(d, dict):
                        continue
                    url = str(d.get("url") or d.get("input") or target)
                    status = d.get("status_code", d.get("status-code", ""))
                    title = str(d.get("title") or "")
                    tech = d.get("tech") or d.get("technologies") or []
                    server = str(d.get("webserver") or d.get("web-server") or "")
                    desc = "; ".join(x for x in [
                        f"status {status}" if status != "" else "",
                        f"title: {title}" if title else "",
                        f"server: {server}" if server else "",
                        f"tech: {', '.join(map(str, tech))}" if tech else ""] if x)
                    findings.append(self.finding(
                        target, f"Live HTTP service: {url}", Severity.INFO,
                        description=desc, evidence=s[:1000]))
                    continue
                m = re.match(r"^(https?://\S+)\s+\[(\d{3})\](?:\s+\[([^\]]*)\])?", s)
                if m:
                    findings.append(self.finding(
                        target, f"Live HTTP service: {m.group(1)}", Severity.INFO,
                        description=f"status {m.group(2)}"
                                    + (f"; title: {m.group(3)}" if m.group(3) else ""),
                        evidence=s))
                if len(findings) >= _MAX_FINDINGS:
                    break
        except Exception:
            pass
        return findings


NETWORK_ADAPTER_CLASSES = [
    NmapAdapter, MasscanAdapter, RustscanAdapter, SubfinderAdapter, AmassAdapter,
    FierceAdapter, DnsenumAdapter, Enum4linuxNgAdapter, SmbmapAdapter,
    RpcclientAdapter, NetexecAdapter, HttpxAdapter,
]
