"""External network adapters, extended pack, for N0PERM SENTINEL .

Category ``network``: bettercap, tshark, tcpdump, hping3, zmap, zgrab2,
ike-scan. Authorised assessment only. Read-only / capture-bounded
defaults throughout: packet counts and durations are capped in argv
(tshark ``-c``/``-a duration:``, tcpdump ``-c``, hping3 ``-c`` <= 10,
bettercap probe window <= 30s, zmap bandwidth + ``--max-results`` caps,
ike-scan single target with ``--retry=1``).

Scope: hping3 / zmap / ike-scan are scope-gated (``network=True``,
``target_param="target"``). bettercap / tshark / tcpdump operate on a
local interface (``network=False``, ``target_param="interface"``) and
zgrab2 reads targets from a file (``network=False``,
``target_param="target_file"``) -- the host/domain scope system cannot
check interface names or file contents, so those rely on the
intrusive-approval gate (bettercap, hping3, zmap are
``risk_class="intrusive"``) plus operator authorisation. Flagged for the
coordinator.

Every value is a single argv element; targets/filters starting with ``-``
are rejected. Parsers summarise (counts, banners, handshake state) and
never raise on garbage; ike-scan aggressive-mode hash material is counted,
never stored.

Adapter metadata: ``os_support`` tuple, ``risk_class``
"passive"/"active"/"intrusive", ``auth_requirement``, ``timeout_seconds``,
``version_args``.
"""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,31}$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _host(value, name="target", allow_cidr=False):
    v = safe_target(value)
    if "://" in v:
        raise ValueError(f"{name} must be a host/IP, not a URL: {v!r}")
    host = v
    if allow_cidr and "/" in v:
        host, _, prefix = v.partition("/")
        if not prefix.isdigit() or not (0 <= int(prefix) <= 32):
            raise ValueError(f"invalid CIDR prefix in {name}: {v!r}")
    elif "/" in v:
        raise ValueError(f"{name} must be a host or IP, not a path: {v!r}")
    if _IPV4_RE.match(host):
        if any(int(o) > 255 for o in host.split(".")):
            raise ValueError(f"invalid IPv4 address: {v!r}")
        return v
    if ":" in host:
        if not re.fullmatch(r"[0-9a-fA-F:]+", host):
            raise ValueError(f"invalid {name}: {v!r}")
        return v
    if not _HOST_RE.match(host):
        raise ValueError(f"invalid {name}: {v!r}")
    return v


def _interface(params):
    v = get_str(params, "interface").strip()
    if not v or not _IFACE_RE.match(v):
        raise ValueError(f"invalid interface name: {v!r}")
    return v


def _path(params, name, required=False):
    v = get_str(params, name).strip()
    if not v:
        if required:
            raise ValueError(f"{name} is required")
        return ""
    if v.startswith("-") or any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError(f"{name} must not start with '-' or contain control characters: {v!r}")
    return v


def _capped(params, name, default, lo, hi):
    try:
        v = get_int(params, name, default)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer")
    return max(lo, min(hi, v))


def _port(params, default):
    raw = params.get("port")
    if raw in (None, "", 0):
        return default
    return _capped(params, "port", default, 1, 65535)


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


# ---------------------------------------------------------------------------
# Local interface: discovery / capture (bounded)
# ---------------------------------------------------------------------------

class BettercapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="bettercap", category="network", kind="external",
        binary="bettercap",
        description="Authorised assessment: bounded LAN host discovery "
                    "(net.probe + net.show) on a local interface. No "
                    "spoofing/MITM modules are exposed. Intrusive.",
        network=False, target_param="interface",
        params=[
            ParamSpec("interface", required=True, description="Local network interface"),
            ParamSpec("probe_seconds", type="integer", default=5,
                      description="Discovery window in seconds (capped 1-30)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "intrusive"
    auth_requirement = "root (raw sockets)"
    timeout_seconds = 90
    version_args = ["-version"]

    def build_argv(self, params):
        iface = _interface(params)
        seconds = _capped(params, "probe_seconds", 5, 1, 30)
        # Eval script is built only from the validated integer above; no
        # user string reaches it.
        script = f"net.probe on; sleep {seconds}; net.show; q"
        return [self.spec.binary, "-iface", iface, "-eval", script]

    def parse(self, output, params):
        target, findings = get_str(params, "interface"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                # Endpoint table row: IP  MAC  Name  Vendor ...
                m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+"
                             r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*(.*)$", s)
                if m:
                    findings.append(self.finding(
                        m.group(1), f"LAN host discovered: {m.group(1)}",
                        Severity.INFO,
                        evidence=f"{m.group(1)} {m.group(2).upper()} {m.group(3)[:120]}".strip()))
                    continue
                m = re.search(r"(\d+)\s+hosts?\s+(?:found|discovered)", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"Bettercap discovered {m.group(1)} hosts",
                        Severity.INFO, evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TsharkAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="tshark", category="network", kind="external", binary="tshark",
        description="Bounded packet capture summary on a local interface "
                    "(packet count and duration capped; optional display "
                    "filter). Passive; capture privileges required.",
        network=False, target_param="interface",
        params=[
            ParamSpec("interface", required=True, description="Capture interface"),
            ParamSpec("count", type="integer", default=100,
                      description="Packets to capture (capped 1-1000)"),
            ParamSpec("duration", type="integer", default=10,
                      description="Capture duration seconds (capped 1-60)"),
            ParamSpec("display_filter", description="Wireshark display filter (optional)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "passive"
    auth_requirement = "capture privileges (root / wireshark group)"
    timeout_seconds = 90
    version_args = ["-v"]

    def build_argv(self, params):
        argv = [self.spec.binary, "-i", _interface(params),
                "-c", str(_capped(params, "count", 100, 1, 1000)),
                "-a", f"duration:{_capped(params, 'duration', 10, 1, 60)}",
                "-n"]
        filt = get_str(params, "display_filter").strip()
        if filt:
            if filt.startswith("-") or len(filt) > 300 or \
                    any(ord(c) < 32 for c in filt):
                raise ValueError(f"invalid display_filter: {filt!r}")
            argv += ["-Y", filt]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "interface"), []
        protocols, packets, cleartext = {}, 0, []
        try:
            for line in (output or "").splitlines():
                # 12 1.234567 10.0.0.1 -> 10.0.0.2 TCP 60 443 -> 51000 [SYN]
                m = re.match(r"^\s*\d+\s+[\d.]+\s+(\S+)\s+→\s+(\S+)\s+(\S+)\s+\d+\s+(.*)$", line) \
                    or re.match(r"^\s*\d+\s+[\d.]+\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s+\d+\s+(.*)$", line)
                if not m:
                    continue
                packets += 1
                proto = m.group(3).upper()
                protocols[proto] = protocols.get(proto, 0) + 1
                if proto in ("HTTP", "FTP", "TELNET", "POP", "IMAP") and len(cleartext) < 20:
                    cleartext.append(f"{proto} {m.group(1)} -> {m.group(2)}: {m.group(4)[:100]}")
            if packets:
                summary = ", ".join(f"{k}={v}" for k, v in sorted(protocols.items()))
                findings.append(self.finding(
                    target, f"Captured {packets} packets ({summary})",
                    Severity.INFO, evidence=f"protocol counts: {summary}"))
            for item in cleartext:
                findings.append(self.finding(
                    target, "Cleartext protocol observed in capture",
                    Severity.MEDIUM, evidence=item))
            m = re.search(r"(\d+) packets captured", output or "")
            if m and not packets:
                findings.append(self.finding(
                    target, f"Captured {m.group(1)} packets", Severity.INFO,
                    evidence=f"{m.group(1)} packets captured"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TcpdumpAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="tcpdump", category="network", kind="external", binary="tcpdump",
        description="Bounded packet capture summary on a local interface "
                    "(packet count capped, numeric output, optional BPF "
                    "filter). Passive; capture privileges required.",
        network=False, target_param="interface",
        params=[
            ParamSpec("interface", required=True, description="Capture interface"),
            ParamSpec("count", type="integer", default=100,
                      description="Packets to capture (capped 1-1000)"),
            ParamSpec("filter", description="BPF filter expression (optional)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "passive"
    auth_requirement = "capture privileges (root)"
    timeout_seconds = 90
    version_args = ["--version"]

    def build_argv(self, params):
        argv = [self.spec.binary, "-i", _interface(params),
                "-c", str(_capped(params, "count", 100, 1, 1000)),
                "-nn", "-l"]
        filt = get_str(params, "filter").strip()
        if filt:
            if filt.startswith("-") or len(filt) > 200 or \
                    not re.fullmatch(r"[A-Za-z0-9 ._/\-()]+", filt):
                raise ValueError(f"invalid BPF filter: {filt!r}")
            argv.append(filt)
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "interface"), []
        kinds, packets = {}, 0
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.match(r"^\d{2}:\d{2}:\d{2}\.\d+\s+(IP6?|ARP|ICMP6?)\b(.*)$", s)
                if not m:
                    continue
                packets += 1
                kind = m.group(1)
                if "Flags [" in s:
                    kind = "TCP"
                elif ".53:" in s or "domain" in s:
                    kind = "DNS"
                kinds[kind] = kinds.get(kind, 0) + 1
            if packets:
                summary = ", ".join(f"{k}={v}" for k, v in sorted(kinds.items()))
                findings.append(self.finding(
                    target, f"Captured {packets} packets ({summary})",
                    Severity.INFO, evidence=f"packet kinds: {summary}"))
            m = re.search(r"(\d+) packets captured", output or "")
            if m and not packets:
                findings.append(self.finding(
                    target, f"Captured {m.group(1)} packets", Severity.INFO,
                    evidence=f"{m.group(1)} packets captured"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# ---------------------------------------------------------------------------
# Targeted network probes (scope-gated where a host target exists)
# ---------------------------------------------------------------------------

class Hping3Adapter(ExternalAdapter):
    spec = ToolSpec(
        name="hping3", category="network", kind="external", binary="hping3",
        description="Authorised assessment: crafted-packet probe of one "
                    "in-scope host (SYN/ICMP/UDP, count capped at 10; no "
                    "flood modes). Intrusive; root required.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host/IP in scope"),
            ParamSpec("mode", default="syn", enum=["syn", "icmp", "udp", "ack"],
                      description="Probe packet type"),
            ParamSpec("port", type="integer", default=443,
                      description="Destination port (syn/udp/ack)"),
            ParamSpec("count", type="integer", default=3,
                      description="Packets to send (capped 1-10)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "intrusive"
    auth_requirement = "root (raw sockets)"
    timeout_seconds = 60
    version_args = ["--version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        mode = _enum(params, "mode", "syn", {"syn", "icmp", "udp", "ack"})
        count = _capped(params, "count", 3, 1, 10)
        argv = [self.spec.binary, "-c", str(count), "-i", "u500000"]
        if mode == "icmp":
            argv.append("--icmp")
        else:
            argv.append({"syn": "-S", "udp": "--udp", "ack": "-A"}[mode])
            argv += ["-p", str(_port(params, 443))]
        argv.append(target)
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            text = output or ""
            replies = re.findall(r"len=\d+ ip=(\S+) ttl=(\d+).*?flags=(\S+)", text)
            for ip, ttl, flags in replies[:_MAX_FINDINGS]:
                sev = Severity.INFO
                note = flags
                if "SA" in flags:
                    note = f"{flags} (SYN-ACK: port open)"
                    sev = Severity.LOW
                elif flags.strip() == "RA" or "R" in flags:
                    note = f"{flags} (RST: port closed)"
                findings.append(self.finding(
                    target, f"hping3 reply from {ip} flags={note}", sev,
                    evidence=f"reply ip={ip} ttl={ttl} flags={flags}"))
            m = re.search(r"(\d+) packets transmitted, (\d+) packets received, "
                          r"(\d+)% packet loss", text)
            if m:
                findings.append(self.finding(
                    target, f"hping3: {m.group(2)}/{m.group(1)} replies "
                            f"({m.group(3)}% loss)",
                    Severity.INFO if int(m.group(2)) else Severity.MEDIUM,
                    evidence=m.group(0)))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ZmapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="zmap", category="network", kind="external", binary="zmap",
        description="Authorised assessment: fast single-port scan of an "
                    "in-scope CIDR/host (bandwidth and result count "
                    "capped). Intrusive; root required.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="CIDR or IP in scope"),
            ParamSpec("port", type="integer", default=443,
                      description="TCP port to scan"),
            ParamSpec("bandwidth", default="1M", enum=["100K", "1M", "10M"],
                      description="Send bandwidth cap"),
            ParamSpec("max_results", type="integer", default=1000,
                      description="Stop after N results (capped 1-10000)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "intrusive"
    auth_requirement = "root (raw sockets)"
    timeout_seconds = 600
    version_args = ["--version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"), allow_cidr=True)
        return [self.spec.binary, "-p", str(_port(params, 443)),
                "-B", _enum(params, "bandwidth", "1M", {"100K", "1M", "10M"}),
                "--max-results",
                str(_capped(params, "max_results", 1000, 1, 10000)),
                target]

    def parse(self, output, params):
        target, findings, hosts = get_str(params, "target"), [], []
        port = _port(params, 443)
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                if _IPV4_RE.match(s) and all(int(o) <= 255 for o in s.split(".")):
                    hosts.append(s)
            for ip in hosts[:_MAX_FINDINGS]:
                findings.append(self.finding(
                    ip, f"Host responding on TCP {port}: {ip}", Severity.LOW,
                    evidence=f"zmap SYN-ACK from {ip} port {port}"))
            if hosts:
                findings.append(self.finding(
                    target, f"zmap found {len(hosts)} hosts on TCP {port}",
                    Severity.INFO, evidence=f"{len(hosts)} responding hosts"))
            m = re.search(r"hitrate: ([\d.]+)%", output or "")
            if m and not hosts:
                findings.append(self.finding(
                    target, f"zmap completed, hitrate {m.group(1)}%",
                    Severity.INFO, evidence=f"hitrate {m.group(1)}%"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class Zgrab2Adapter(ExternalAdapter):
    spec = ToolSpec(
        name="zgrab2", category="network", kind="external", binary="zgrab2",
        description="Authorised assessment: application-layer banner grab "
                    "(HTTP/SSH/SMTP/FTP/TLS) for targets listed in a file. "
                    "Operator must ensure every listed target is in scope "
                    "(file contents cannot be scope-checked).",
        network=False, target_param="target_file",
        params=[
            ParamSpec("target_file", required=True,
                      description="File with one in-scope target per line"),
            ParamSpec("module", default="http",
                      enum=["http", "ssh", "smtp", "ftp", "tls", "telnet"],
                      description="zgrab2 protocol module"),
            ParamSpec("port", type="integer",
                      description="Port override (module default if empty)"),
            ParamSpec("timeout", type="integer", default=10,
                      description="Per-target timeout seconds (capped 1-30)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "active"
    auth_requirement = "none"
    timeout_seconds = 600
    version_args = ["--help"]

    def build_argv(self, params):
        module = _enum(params, "module", "http",
                       {"http", "ssh", "smtp", "ftp", "tls", "telnet"})
        argv = [self.spec.binary, module,
                "--input-file", _path(params, "target_file", required=True),
                "--timeout", f"{_capped(params, 'timeout', 10, 1, 30)}s"]
        if params.get("port") not in (None, "", 0):
            argv += ["--port", str(_port(params, 0))]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target_file"), []
        try:
            import json
            for line in (output or "").splitlines():
                s = line.strip()
                if not s.startswith("{"):
                    continue
                try:
                    rec = json.loads(s)
                except ValueError:
                    continue
                ip = str(rec.get("ip") or rec.get("domain") or target)
                data = rec.get("data") or {}
                for module, result in data.items():
                    if not isinstance(result, dict):
                        continue
                    status = result.get("status", "")
                    inner = result.get("result") or {}
                    banner = ""
                    if isinstance(inner, dict):
                        banner = str(inner.get("banner") or
                                     (inner.get("response") or {}).get("status_line") or
                                     inner.get("server_id") or "")[:200]
                    if status == "success" or banner:
                        findings.append(self.finding(
                            ip, f"zgrab2 {module} banner from {ip}",
                            Severity.INFO,
                            evidence=f"{module} status={status} {banner}".strip()))
                    elif status:
                        findings.append(self.finding(
                            ip, f"zgrab2 {module} {status} for {ip}",
                            Severity.INFO, evidence=f"{module} status={status}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class IkeScanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="ike-scan", category="network", kind="external",
        binary="ike-scan",
        description="Authorised assessment: IKE/IPsec VPN discovery and "
                    "transform enumeration against one in-scope host "
                    "(main mode by default; aggressive mode is intrusive "
                    "and hash material is never stored).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="VPN gateway host/IP in scope"),
            ParamSpec("aggressive", type="boolean", default=False,
                      description="Use IKE aggressive mode (intrusive)"),
            ParamSpec("id", description="Aggressive-mode group ID to test (optional)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "none"
    timeout_seconds = 120
    version_args = ["--version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        argv = [self.spec.binary, "-M", "--retry=1", "--timeout=2000"]
        if get_bool(params, "aggressive", False):
            argv.append("--aggressive")
            group_id = get_str(params, "id").strip()
            if group_id:
                if group_id.startswith("-") or len(group_id) > 64 or \
                        any(ord(c) < 32 for c in group_id):
                    raise ValueError(f"invalid id: {group_id!r}")
                argv.append(f"--id={group_id}")
        argv.append(target)
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            text = output or ""
            for line in text.splitlines():
                s = line.strip()
                m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+"
                             r"(Main Mode|Aggressive Mode) Handshake returned(.*)$", s)
                if m:
                    aggressive = m.group(2) == "Aggressive Mode"
                    findings.append(self.finding(
                        m.group(1),
                        f"IKE {m.group(2)} handshake from {m.group(1)}",
                        Severity.MEDIUM if aggressive else Severity.LOW,
                        description=("Aggressive mode exposes a crackable PSK "
                                     "hash (not stored)." if aggressive else
                                     "IPsec IKE service responding."),
                        evidence=f"{m.group(2)} handshake returned "
                                 f"(transform detail in raw output)"))
                    continue
                m = re.search(r"SA=\(Enc=(\S+) Hash=(\S+) Group=(\S+) Auth=(\S+)", s)
                if m:
                    weak = m.group(1).upper() in ("DES", "3DES") or \
                        m.group(2).upper() in ("MD5", "SHA1")
                    findings.append(self.finding(
                        target,
                        f"IKE transform: Enc={m.group(1)} Hash={m.group(2)} "
                        f"Group={m.group(3)} Auth={m.group(4)}",
                        Severity.MEDIUM if weak else Severity.INFO,
                        evidence=m.group(0)))
                if re.search(r"Hash\(.*\)=", s):
                    findings.append(self.finding(
                        target, "IKE aggressive-mode hash captured (not stored)",
                        Severity.HIGH,
                        description="Offline-crackable PSK hash obtained; "
                                    "value deliberately not stored.",
                        evidence="aggressive-mode hash present (redacted)"))
            if re.search(r"0 returned handshake", text) and not findings:
                findings.append(self.finding(
                    target, "No IKE handshake returned", Severity.INFO,
                    evidence="0 returned handshake"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


NETWORK_CAPTURE_ADAPTER_CLASSES = [
    BettercapAdapter, TsharkAdapter, TcpdumpAdapter, Hping3Adapter,
    ZmapAdapter, Zgrab2Adapter, IkeScanAdapter,
]
