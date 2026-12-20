"""Built-in network adapters for N0PERM SENTINEL (stdlib only).

Tools: tcp_port_scan, banner_grabber. Both are scope-gated twice: the
registry checks the target before dispatch, and run_local re-checks via
ctx.scope.require() before touching the network (defense in depth for
direct callers).
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket

from sentinel.adapters.base import BuiltinAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_PORTS = 4096
_DEFAULT_PORTS = ("21,22,23,25,53,80,110,143,443,445,993,995,1723,3306,"
                  "3389,5432,5900,6379,8080,8443,27017")

# port -> (service, severity if open, note)
_RISKY_PORTS = {
    21: ("FTP", Severity.MEDIUM,
         "FTP sends credentials in cleartext; prefer SFTP/FTPS."),
    23: ("Telnet", Severity.HIGH,
         "Telnet is fully cleartext, including passwords. Disable it."),
    25: ("SMTP", Severity.INFO, "Mail submission/relay; check open-relay."),
    53: ("DNS", Severity.INFO, "DNS service; check recursion/AXFR policy."),
    69: ("TFTP", Severity.MEDIUM, "TFTP has no authentication."),
    111: ("rpcbind", Severity.MEDIUM, "RPC portmapper can leak service info."),
    135: ("MS-RPC", Severity.MEDIUM, "Windows RPC endpoint mapper exposed."),
    139: ("NetBIOS", Severity.MEDIUM, "NetBIOS session service exposed."),
    445: ("SMB", Severity.MEDIUM,
          "SMB exposed; historically wormable (EternalBlue) and a "
          "ransomware entry point. Should not face untrusted networks."),
    1433: ("MSSQL", Severity.MEDIUM, "Database port exposed."),
    1723: ("PPTP", Severity.MEDIUM, "PPTP VPN uses broken MS-CHAPv2 crypto."),
    2049: ("NFS", Severity.MEDIUM, "NFS exports may be world-readable."),
    3306: ("MySQL", Severity.MEDIUM,
           "Database port exposed; restrict to application hosts."),
    3389: ("RDP", Severity.MEDIUM,
           "Remote Desktop exposed; a top ransomware entry point. Put it "
           "behind a VPN/jump host."),
    5432: ("PostgreSQL", Severity.MEDIUM,
           "Database port exposed; restrict to application hosts."),
    5900: ("VNC", Severity.HIGH,
           "VNC often has weak/no authentication and cleartext sessions."),
    6379: ("Redis", Severity.HIGH,
           "Redis is unauthenticated by default and can be abused for "
           "remote code execution / data theft."),
    9200: ("Elasticsearch", Severity.HIGH,
           "Elasticsearch HTTP API exposed; historically unauthenticated "
           "by default, leading to mass data leaks."),
    11211: ("Memcached", Severity.HIGH,
            "Memcached exposed; usable for cache poisoning and UDP "
            "amplification attacks."),
    27017: ("MongoDB", Severity.HIGH,
            "MongoDB exposed; historically unauthenticated by default, "
            "leading to mass data leaks/ransom."),
}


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


def _clean_host(value: str) -> str:
    v = safe_target(value)
    if "://" in v:
        from urllib.parse import urlparse
        v = urlparse(v).hostname or v
    elif v.count(":") == 1:
        v = v.split(":")[0]
    return v.strip("[]").rstrip(".").lower()


def _resolve_target(host: str) -> str:
    """Resolve host to a single IP (prefer IPv4). Patchable in tests."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for family, _t, _p, _c, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0]
    return infos[0][4][0]


def _parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8010' into a sorted unique port list."""
    ports: set[int] = set()
    for chunk in str(spec).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, _, end_s = chunk.partition("-")
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))
    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid:
        raise ValueError(f"ports out of range 1-65535: {sorted(invalid)[:5]}")
    if not ports:
        raise ValueError("no ports specified")
    if len(ports) > _MAX_PORTS:
        raise ValueError(
            f"too many ports ({len(ports)}); cap is {_MAX_PORTS} per scan")
    return sorted(ports)


def _service_name(port: int) -> str:
    if port in _RISKY_PORTS:
        return _RISKY_PORTS[port][0]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


class TcpPortScanAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="tcp_port_scan",
        category="network",
        description="TCP connect scan of selected ports (ranges allowed, "
                    "capped), flagging risky exposed services. Scope-gated.",
        kind="builtin",
        network=True,
        target_param="target",
        params=[
            ParamSpec("target", "string", required=True,
                      description="Host or IP (must be in scope)"),
            ParamSpec("timeout", "integer", default=5,
                      description="Per-connection timeout in seconds"),
            ParamSpec("ports", "string", default=_DEFAULT_PORTS,
                      description="Comma-separated ports/ranges, "
                                  "e.g. '22,80,443,8000-8010'"),
            ParamSpec("concurrency", "integer", default=50,
                      description="Parallel connections (max 100)"),
        ],
    )

    def run_local(self, ctx, params):
        host = _clean_host(get_str(params, "target"))
        _require_scope(ctx, host)  # defense in depth beyond the registry
        timeout = _effective_timeout(ctx, params)
        ports = _parse_ports(get_str(params, "ports", _DEFAULT_PORTS)
                             or _DEFAULT_PORTS)
        concurrency = max(1, min(100, get_int(params, "concurrency", 50)))
        try:
            ip = _resolve_target(host)
        except (socket.gaierror, IndexError) as exc:
            return [self.finding(host, "Target does not resolve",
                                 Severity.LOW,
                                 "Hostname could not be resolved, so no "
                                 "ports were scanned.", evidence=str(exc))]
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET

        def probe(port: int) -> int | None:
            try:
                with socket.socket(family, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    if sock.connect_ex((ip, port)) == 0:
                        return port
            except OSError:
                pass
            return None

        open_ports: list[int] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            for result in pool.map(probe, ports):
                if result is not None:
                    open_ports.append(result)
        open_ports.sort()

        findings = []
        for port in open_ports:
            service = _service_name(port)
            if port in _RISKY_PORTS:
                _svc, severity, note = _RISKY_PORTS[port]
                findings.append(self.finding(
                    host, f"Open port {port}/tcp ({service})", severity,
                    note, evidence=f"{ip}:{port} open"))
            else:
                findings.append(self.finding(
                    host, f"Open port {port}/tcp ({service})", Severity.INFO,
                    f"TCP port {port} ({service}) accepts connections.",
                    evidence=f"{ip}:{port} open"))
        findings.append(self.finding(
            host, "Port scan summary", Severity.INFO,
            f"Scanned {len(ports)} port(s) on {host} ({ip}); "
            f"{len(open_ports)} open"
            + (f": {', '.join(str(p) for p in open_ports)}." if open_ports
               else ".")
            + " Closed and filtered ports are indistinguishable in a "
              "connect scan."))
        return findings


_BANNER_SERVICES = [
    (r"^SSH-", "SSH"),
    (r"^220[ -].*(FTP|FileZilla|vsftpd|ProFTPD)", "FTP"),
    (r"^220[ -].*(SMTP|Postfix|Exim|Sendmail|Microsoft ESMTP)", "SMTP"),
    (r"^\+OK", "POP3"),
    (r"^\* OK.*IMAP", "IMAP"),
    (r"^HTTP/", "HTTP"),
    (r"MySQL|MariaDB", "MySQL"),
    (r"PostgreSQL", "PostgreSQL"),
    (r"Redis", "Redis"),
    (r"MongoDB", "MongoDB"),
    (r"^RFB ", "VNC"),
    (r"login:|Username:|Password:", "login prompt (Telnet/serial)"),
]


class BannerGrabberAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="banner_grabber",
        category="network",
        description="Connect to a TCP port and capture the service banner; "
                    "identify the service and flag version disclosure. "
                    "Scope-gated.",
        kind="builtin",
        network=True,
        target_param="target",
        params=[
            ParamSpec("target", "string", required=True,
                      description="Host or IP (must be in scope)"),
            ParamSpec("timeout", "integer", default=5,
                      description="Connection/read timeout in seconds"),
            ParamSpec("port", "integer", default=80,
                      description="TCP port to connect to"),
            ParamSpec("send_probe", "boolean", default=False,
                      description="Send an HTTP HEAD probe if the service "
                                  "does not speak first"),
        ],
    )

    def run_local(self, ctx, params):
        host = _clean_host(get_str(params, "target"))
        _require_scope(ctx, host)
        timeout = _effective_timeout(ctx, params)
        port = get_int(params, "port", 80)
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        label = f"{host}:{port}"
        try:
            ip = _resolve_target(host)
        except (socket.gaierror, IndexError) as exc:
            return [self.finding(host, "Target does not resolve",
                                 Severity.LOW, evidence=str(exc))]
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET

        banner = b""
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((ip, port))
                # Give chatty services a brief chance to speak first.
                sock.settimeout(min(timeout, 2.0))
                try:
                    banner = sock.recv(1024)
                except (socket.timeout, TimeoutError):
                    banner = b""
                if not banner and get_bool(params, "send_probe", False):
                    sock.settimeout(timeout)
                    sock.sendall(
                        f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                        f"User-Agent: N0PERM-Sentinel/1.0\r\n\r\n".encode())
                    try:
                        while len(banner) < 4096:
                            chunk = sock.recv(1024)
                            if not chunk:
                                break
                            banner += chunk
                    except (socket.timeout, TimeoutError):
                        pass
        except OSError as exc:
            return [self.finding(
                label, "Connection failed", Severity.INFO,
                "Could not connect; the port is closed, filtered, or the "
                "host is down.", evidence=f"{type(exc).__name__}: {exc}")]

        if not banner:
            return [self.finding(
                label, "No banner received", Severity.INFO,
                "The port accepts connections but sent no banner"
                + ("" if get_bool(params, "send_probe", False)
                   else "; retry with send_probe=true for HTTP-like "
                        "services.")
                + f" Expected service for this port: {_service_name(port)}.",
                evidence=f"{ip}:{port} open, 0 bytes received")]

        text = banner.decode("utf-8", "replace")
        printable = "".join(c if c.isprintable() or c in "\r\n\t" else "."
                            for c in text).strip()
        service = None
        for pattern, name in _BANNER_SERVICES:
            if re.search(pattern, printable, re.IGNORECASE | re.MULTILINE):
                service = name
                break
        service = service or _service_name(port)
        findings = [self.finding(
            label, f"Service banner ({service})", Severity.INFO,
            f"Port {port} identifies as {service}.",
            evidence=printable[:1000])]
        version = re.search(
            r"(OpenSSH|Apache|nginx|Microsoft-IIS|Postfix|Exim|vsftpd|"
            r"ProFTPD|FileZilla|MySQL|MariaDB|PostgreSQL|Redis|MongoDB|"
            r"OpenSSL|PHP|Tomcat|Jetty)[ /_-]?v?(\d+\.\d+(?:\.\d+)?)",
            printable, re.IGNORECASE)
        if version:
            findings.append(self.finding(
                label, "Service version disclosed in banner", Severity.LOW,
                f"Banner reveals {version.group(1)} {version.group(2)}, "
                "which lets attackers match known CVEs without probing. "
                "Suppress version strings where the service allows it.",
                evidence=printable[:300]))
        if service.startswith("login prompt") or port == 23:
            findings.append(self.finding(
                label, "Cleartext login service", Severity.HIGH,
                "A Telnet-style login prompt means credentials cross the "
                "network in cleartext. Replace with SSH."))
        return findings


NETWORK_ADAPTER_CLASSES = [
    TcpPortScanAdapter,
    BannerGrabberAdapter,
]
