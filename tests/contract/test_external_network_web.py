"""Contract tests for external adapter core pack (network + web).

Every adapter: exact argv construction, flag-injection rejection, parser on a
realistic fixture, parser on garbage. Plus fake-binary integration for
nmap / nuclei / gobuster through Executor + adapter.execute with a stub ctx.
"""
import json
import os
import stat
import subprocess
import sys
import types
from dataclasses import dataclass

import pytest

from sentinel.adapters.external_network import NETWORK_ADAPTER_CLASSES
from sentinel.adapters.external_web import WEB_ADAPTER_CLASSES
from sentinel.adapters.external_network import (
    AmassAdapter, DnsenumAdapter, Enum4linuxNgAdapter, FierceAdapter,
    HttpxAdapter, MasscanAdapter, NetexecAdapter, NmapAdapter, RpcclientAdapter,
    RustscanAdapter, SmbmapAdapter, SubfinderAdapter,
)
from sentinel.adapters.external_web import (
    ArjunAdapter, DalfoxAdapter, DirsearchAdapter, FeroxbusterAdapter,
    FfufAdapter, GauAdapter, GobusterAdapter, KatanaAdapter, NiktoAdapter,
    NucleiAdapter, SqlmapAdapter, SslyzeAdapter, TestsslAdapter, Wafw00fAdapter,
    WaybackurlsAdapter, WpscanAdapter,
)
from sentinel.core.models import Finding, Severity

WL = "/usr/share/wordlists/dirb/common.txt"

# (adapter class, params, expected argv (binary omitted; base prepends it),
#  expected single target element, fixture output, expected title substring)
CASES = [
    (NmapAdapter, {"target": "example.com", "ports": "22,80,443", "scripts": "default"},
     ["-sV", "-T3", "--open", "-p", "22,80,443", "--script", "default", "example.com"],
     "example.com",
     "Starting Nmap 7.94 ( https://nmap.org )\n"
     "Nmap scan report for example.com (93.184.216.34)\n"
     "Host is up (0.010s latency).\n"
     "PORT    STATE SERVICE VERSION\n"
     "22/tcp  open  ssh     OpenSSH 9.6p1 Ubuntu\n"
     "80/tcp  open  http    nginx 1.24.0\n"
     "443/tcp open  https   nginx 1.24.0\n"
     "| http-title: Example Domain\n"
     "Nmap done: 1 IP address (1 host up) scanned in 2.31 seconds\n",
     "Open port 22/tcp (ssh)"),
    (MasscanAdapter, {"target": "93.184.216.34", "ports": "80,443", "rate": 500},
     ["-p", "80,443", "--rate", "500", "--open", "93.184.216.34"],
     "93.184.216.34",
     "Starting masscan 1.3.2 (http://bit.ly/14GZzcT)\n"
     "Discovered open port 80/tcp on 93.184.216.34\n"
     "Discovered open port 443/tcp on 93.184.216.34\n",
     "Open port 80/tcp on 93.184.216.34"),
    (RustscanAdapter, {"target": "example.com", "ports": "22,80"},
     ["-a", "example.com", "--batch-size", "1000", "--timeout", "1500",
      "-p", "22,80", "--", "-sV"],
     "example.com",
     "Open 93.184.216.34:22\nOpen 93.184.216.34:80\n"
     "22/tcp open ssh OpenSSH 9.6p1\n",
     "Open port 22 on 93.184.216.34"),
    (SubfinderAdapter, {"target": "example.com"},
     ["-d", "example.com", "-silent"], "example.com",
     "www.example.com\napi.example.com\nmail.example.com\n",
     "Subdomain discovered: www.example.com"),
    (AmassAdapter, {"target": "example.com"},
     ["enum", "-passive", "-timeout", "10", "-d", "example.com"], "example.com",
     "www.example.com (FQDN) --> a_record --> 93.184.216.34 (IPAddress)\n"
     "api.example.com (FQDN) --> cname_record --> example.com (FQDN)\n",
     "Subdomain discovered: www.example.com"),
    (FierceAdapter, {"target": "example.com"},
     ["--domain", "example.com"], "example.com",
     "NS: a.iana-servers.net\n"
     "Trying zone transfer first...\n"
     "Unsuccessful in zone transfer (it was worth a shot)\n"
     "Found: www.example.com. (93.184.216.34)\n"
     "Found: mail.example.com. (93.184.216.35)\n",
     "Host discovered: www.example.com"),
    (DnsenumAdapter, {"target": "example.com"},
     ["--threads", "5", "--noreverse", "example.com"], "example.com",
     "example.com.                    300     IN      A       93.184.216.34\n"
     "www.example.com.                300     IN      A       93.184.216.34\n"
     "mail.example.com.               300     IN      MX      10 mail.example.com.\n",
     "DNS record: example.com"),
    (Enum4linuxNgAdapter, {"target": "10.0.0.5"},
     ["-A", "10.0.0.5"], "10.0.0.5",
     "[+] SMB signing is not required\n"
     "[+] Share: IPC$ - Remote IPC\n"
     "[+] User: administrator\n"
     "[+] Anonymous login successful\n",
     "SMB signing not required"),
    (SmbmapAdapter, {"target": "10.0.0.5", "username": "guest", "password": "guest"},
     ["-H", "10.0.0.5", "-u", "guest", "-p", "guest"], "10.0.0.5",
     "[+] IP: 10.0.0.5:445 Name: fileserver\n"
     "\tDisk                                                    Permissions\tComment\n"
     "\t----                                                    -----------\t-------\n"
     "\tADMIN$                                                  NO ACCESS\tRemote Admin\n"
     "\tpublic                                                  READ ONLY\tPublic share\n"
     "\tdata                                                    READ, WRITE\tTeam data\n",
     "SMB share public: READ ONLY"),
    (RpcclientAdapter, {"target": "10.0.0.5", "command": "enumdomusers"},
     ["-U", "", "-N", "-c", "enumdomusers", "10.0.0.5"], "10.0.0.5",
     "user:[Administrator] rid:[0x1f4]\n"
     "user:[Guest] rid:[0x1f5]\n"
     "user:[jdoe] rid:[0x3e8]\n",
     "Domain user enumerated: Administrator"),
    (NetexecAdapter, {"target": "10.0.0.5", "protocol": "smb",
                      "username": "jdoe", "password": "Password1", "shares": True},
     ["smb", "10.0.0.5", "-u", "jdoe", "-p", "Password1", "--shares"], "10.0.0.5",
     "SMB  10.0.0.5  445  FILESERVER  [*] Windows Server 2022 (name:FILESERVER)\n"
     "SMB  10.0.0.5  445  FILESERVER  [+] CORP\\jdoe:Password1 (Pwn3d!)\n",
     "Admin access confirmed"),
    (HttpxAdapter, {"target": "https://example.com"},
     ["-u", "https://example.com", "-json", "-title", "-status-code",
      "-tech-detect", "-web-server", "-silent", "-rate-limit", "50"],
     "https://example.com",
     json.dumps({"url": "https://example.com", "status_code": 200,
                 "title": "Example Domain", "webserver": "nginx",
                 "tech": ["Nginx"]}) + "\n",
     "Live HTTP service: https://example.com"),
    (NucleiAdapter, {"target": "https://example.com", "tags": "cve,exposure"},
     ["-u", "https://example.com", "-jsonl", "-silent", "-rate-limit", "50",
      "-severity", "medium,high,critical", "-tags", "cve,exposure"],
     "https://example.com",
     json.dumps({"template-id": "CVE-2021-44228", "type": "http",
                 "host": "https://example.com",
                 "matched-at": "https://example.com/login",
                 "info": {"name": "Apache Log4j RCE", "severity": "critical",
                          "description": "Log4Shell",
                          "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]}}) + "\n"
     "[git-config] [http] [medium] https://example.com/.git/config\n",
     "Apache Log4j RCE"),
    (NiktoAdapter, {"target": "https://example.com"},
     ["-h", "https://example.com", "-nointeractive", "-Tuning", "x6",
      "-maxtime", "300s"],
     "https://example.com",
     "- Nikto v2.5.0\n"
     "+ Target IP:          93.184.216.34\n"
     "+ Target Hostname:    example.com\n"
     "+ Server: Apache/2.4.49 (Unix)\n"
     "+ /admin/: Admin login page found.\n"
     "+ Apache/2.4.49 appears to be outdated.\n"
     "+ The anti-clickjacking X-Frame-Options header is not present.\n",
     "Server banner disclosed"),
    (GobusterAdapter, {"target": "https://example.com"},
     ["dir", "-u", "https://example.com", "-w", WL, "-t", "10",
      "-q", "--no-error", "-x", "php,html,txt"],
     "https://example.com",
     "/admin                (Status: 301) [Size: 169] [--> https://example.com/admin/]\n"
     "/index.html           (Status: 200) [Size: 1256]\n"
     "/.git                 (Status: 403) [Size: 277]\n",
     "Discovered path: /admin"),
    (FfufAdapter, {"target": "https://example.com"},
     ["-u", "https://example.com/FUZZ", "-w", WL, "-rate", "50",
      "-mc", "200,204,301,302,307,401,403", "-of", "json", "-o", "/dev/stdout", "-s"],
     "https://example.com/FUZZ",
     json.dumps({"commandline": "ffuf -u https://example.com/FUZZ",
                 "results": [
                     {"input": {"FUZZ": "admin"}, "status": 301, "length": 169,
                      "url": "https://example.com/admin"},
                     {"input": {"FUZZ": "backup.zip"}, "status": 200, "length": 4096,
                      "url": "https://example.com/backup.zip"}]}),
     "Discovered path: https://example.com/admin"),
    (FeroxbusterAdapter, {"target": "https://example.com"},
     ["-u", "https://example.com", "-w", WL, "--depth", "2", "-t", "10",
      "--rate-limit", "50", "--silent", "--json"],
     "https://example.com",
     json.dumps({"type": "response", "url": "https://example.com/admin",
                 "status": 301, "content_length": 169}) + "\n"
     + json.dumps({"type": "response", "url": "https://example.com/login",
                   "status": 200, "content_length": 2048}) + "\n",
     "Discovered path: https://example.com/admin"),
    (DirsearchAdapter, {"target": "https://example.com"},
     ["-u", "https://example.com", "-e", "php,html,js", "-t", "10", "-q"],
     "https://example.com",
     "[12:01:02] 200 -    1KB - https://example.com/admin/\n"
     "[12:01:03] 403 -  277B  - https://example.com/.git/\n",
     "Discovered path: https://example.com/admin/"),
    (SqlmapAdapter, {"target": "https://example.com/item?id=1", "level": 99, "risk": 99},
     ["-u", "https://example.com/item?id=1", "--batch", "--level=3", "--risk=2",
      "--threads=1", "--technique=BEUST", "--disable-coloring"],
     "https://example.com/item?id=1",
     "[INFO] testing connection to the target URL\n"
     "sqlmap identified the following injection point(s) with a total of 42 HTTP(s) requests:\n"
     "---\n"
     "Parameter: id (GET)\n"
     "    Type: boolean-based blind\n"
     "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
     "    Payload: id=1 AND 4321=4321\n"
     "---\n"
     "[INFO] the back-end DBMS is MySQL\n"
     "back-end DBMS: MySQL >= 5.0\n",
     "SQL injection in parameter 'id'"),
    (DalfoxAdapter, {"target": "https://example.com/search?q=test"},
     ["url", "https://example.com/search?q=test", "--silence", "--no-color",
      "--worker", "10"],
     "https://example.com/search?q=test",
     "[I] Target: https://example.com/search?q=test\n"
     "[V] Reflected XSS on q parameter\n"
     "[POC][V][GET] https://example.com/search?q=%22%3E%3Csvg%20onload=alert(1)%3E\n",
     "Cross-site scripting (XSS) found"),
    (WpscanAdapter, {"target": "https://example.com"},
     ["--url", "https://example.com", "--enumerate", "vp,vt,u", "--format", "json",
      "--no-banner", "--throttle", "500", "--random-user-agent"],
     "https://example.com",
     json.dumps({
         "version": {"number": "6.4.2", "status": "insecure",
                     "vulnerabilities": [{"title": "WordPress < 6.4.3 - Authenticated RCE",
                                          "fixed_in": "6.4.3",
                                          "references": {"cve": ["2024-1234"]}}]},
         "main_theme": {"slug": "twentytwentyfour", "vulnerabilities": []},
         "plugins": {"akismet": {"vulnerabilities": [
             {"title": "Akismet < 5.3 - Stored XSS", "fixed_in": "5.3"}]}},
         "interesting_findings": [{"to_s": "WordPress readme found: https://example.com/readme.html"}]}),
     "WordPress version 6.4.2"),
    (ArjunAdapter, {"target": "https://example.com/api"},
     ["-u", "https://example.com/api", "-m", "GET", "-t", "5"],
     "https://example.com/api",
     "[*] Probing the target for stability\n"
     "[+] Parameters found: debug, admin, id\n",
     "Hidden parameter discovered: debug"),
    (KatanaAdapter, {"target": "https://example.com"},
     ["-u", "https://example.com", "-d", "2", "-rate-limit", "50",
      "-silent", "-jsonl"],
     "https://example.com",
     json.dumps({"request": {"method": "GET", "endpoint": "https://example.com/admin"}}) + "\n"
     + json.dumps({"request": {"method": "GET", "endpoint": "https://example.com/api/users"}}) + "\n",
     "Endpoint discovered: https://example.com/admin"),
    (GauAdapter, {"target": "example.com"},
     ["example.com", "--providers", "wayback", "--threads", "5",
      "--blacklist", "png,jpg,jpeg,gif,css,woff,woff2,svg,ico"],
     "example.com",
     "https://example.com/index.html\nhttps://example.com/admin/login.php\n",
     "Archived URL: https://example.com/index.html"),
    (WaybackurlsAdapter, {"target": "example.com"},
     ["example.com"], "example.com",
     "https://example.com/old-page\nhttps://example.com/backup.sql\n",
     "Archived URL: https://example.com/old-page"),
    (Wafw00fAdapter, {"target": "https://example.com"},
     ["https://example.com"], "https://example.com",
     "[*] Checking https://example.com\n"
     "[+] The site https://example.com is behind Cloudflare (Cloudflare Inc.) WAF.\n",
     "WAF detected: Cloudflare (Cloudflare Inc.)"),
    (TestsslAdapter, {"target": "example.com"},
     ["--color=0", "--quiet", "--severity=LOW", "example.com:443"],
     "example.com:443",
     " Testing protocols via sockets except NPN+ALPN\n"
     " SSLv2      not offered (OK)\n"
     " TLS 1      offered (deprecated)\n"
     " TLS 1.2    offered (OK)\n"
     " Heartbleed (CVE-2014-0160)                not vulnerable (OK)\n"
     " HSTS              not offered (NOT ok)\n"
     " Certificate Expiration   expired (NOT ok)\n",
     "Deprecated protocol offered: TLS 1"),
    (SslyzeAdapter, {"target": "example.com"},
     ["example.com:443"], "example.com:443",
     " SCAN RESULTS FOR EXAMPLE.COM:443 - 93.184.216.34\n"
     " * TLS 1.0 Cipher Suites:\n"
     "     The server accepted the following 1 cipher suites:\n"
     "       TLS_RSA_WITH_RC4_128_SHA                 128\n"
     " * TLS 1.2 Cipher Suites:\n"
     "     The server accepted the following 1 cipher suites:\n"
     "       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256    256\n"
     " * Heartbleed: OK - Not vulnerable to Heartbleed\n"
     " * ROBOT Attack: VULNERABLE - Strong oracle\n",
     "Deprecated protocol accepted"),
]

ALL_CLASSES = NETWORK_ADAPTER_CLASSES + WEB_ADAPTER_CLASSES
IDS = [c.spec.name for c in CASES and [case[0] for case in CASES]]


def test_pack_size_and_unique_names():
    assert len(ALL_CLASSES) >= 22
    assert len(CASES) == len(ALL_CLASSES)
    names = [c.spec.name for c in ALL_CLASSES]
    assert len(names) == len(set(names))
    assert {c for c, *_ in CASES} == set(ALL_CLASSES)


@pytest.mark.parametrize("cls,params,expected,target_el,fixture,title", CASES, ids=IDS)
def test_spec_contract(cls, params, expected, target_el, fixture, title):
    spec = cls.spec
    assert spec.kind == "external"
    assert spec.binary
    assert spec.network is True
    assert spec.target_param == "target"
    assert spec.category in ("network", "web")
    target_params = [p for p in spec.params if p.name == "target"]
    assert target_params and target_params[0].required
    for p in spec.params:
        assert p.type in ("string", "integer", "boolean")
        if p.enum:
            assert p.default in p.enum


@pytest.mark.parametrize("cls,params,expected,target_el,fixture,title", CASES, ids=IDS)
def test_argv_construction(cls, params, expected, target_el, fixture, title):
    argv = cls().build_argv(dict(params))
    assert argv == expected
    assert all(isinstance(a, str) for a in argv)
    # target is exactly one argv element, never split or shell-joined
    assert argv.count(target_el) == 1
    assert not any(" " in a or ";" in a or "|" in a for a in argv)


@pytest.mark.parametrize("cls,params,expected,target_el,fixture,title", CASES, ids=IDS)
def test_flag_injection_rejected(cls, params, expected, target_el, fixture, title):
    for evil in ("--help", "-oProxyCommand=id", "-rf", "example.com;id",
                 "example.com|id", "example.com id", ""):
        bad = dict(params, target=evil)
        with pytest.raises(ValueError):
            cls().build_argv(bad)


@pytest.mark.parametrize("cls,params,expected,target_el,fixture,title", CASES, ids=IDS)
def test_parser_fixture(cls, params, expected, target_el, fixture, title):
    findings = cls().parse(fixture, dict(params))
    assert findings, f"{cls.spec.name} parser found nothing in its fixture"
    assert all(isinstance(f, Finding) for f in findings)
    assert all(f.tool == cls.spec.name for f in findings)
    assert all(f.target == params["target"] for f in findings)
    assert all(isinstance(f.severity, Severity) for f in findings)
    assert any(title in f.title for f in findings), [f.title for f in findings]


@pytest.mark.parametrize("cls,params,expected,target_el,fixture,title", CASES, ids=IDS)
def test_parser_garbage_never_crashes(cls, params, expected, target_el, fixture, title):
    for garbage in ("", "\x00\x01\x02 binary junk", "{not json", "[]",
                    "????\n" * 50, "a" * 10000, None):
        findings = cls().parse(garbage, dict(params))
        assert isinstance(findings, list)
        assert all(isinstance(f, Finding) for f in findings)


def test_sqlmap_level_risk_capped():
    argv = SqlmapAdapter().build_argv(
        {"target": "https://example.com/?id=1", "level": 5, "risk": 3})
    assert "--level=3" in argv and "--risk=2" in argv and "--batch" in argv
    assert not any(a.startswith(("--dump", "--os-shell", "--file-write")) for a in argv)


def test_nuclei_severity_and_tags_validated():
    with pytest.raises(ValueError):
        NucleiAdapter().build_argv(
            {"target": "https://example.com", "severity": "critical;id"})
    with pytest.raises(ValueError):
        NucleiAdapter().build_argv(
            {"target": "https://example.com", "tags": "-oProxyCommand=id"})


def test_rate_caps():
    assert MasscanAdapter().build_argv(
        {"target": "10.0.0.1", "rate": 10**9})[3] == "10000"
    assert NucleiAdapter().build_argv(
        {"target": "https://example.com", "rate_limit": 10**9})[5] == "150"
    assert GobusterAdapter().build_argv(
        {"target": "https://example.com", "threads": 10**9})[6] == "20"


def test_url_targets_require_http_scheme():
    for cls in (NucleiAdapter, GobusterAdapter, SqlmapAdapter, NiktoAdapter):
        with pytest.raises(ValueError):
            cls().build_argv({"target": "ftp://example.com"})
        with pytest.raises(ValueError):
            cls().build_argv({"target": "example.com"})


# --------------------------------------------------------------------------
# Fake-binary integration: stub executables on PATH, run via Executor +
# adapter.execute with a stub ctx. Uses the real core Executor when present;
# otherwise injects a minimal contract-faithful fallback module (base.execute
# imports CapabilityError from sentinel.core.executor).
# --------------------------------------------------------------------------

@dataclass
class _FallbackExecResult:
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    duration: float = 0.0
    truncated: bool = False
    timed_out: bool = False
    argv: list = None


def _load_executor():
    try:
        from sentinel.core.executor import Executor
        return Executor
    except Exception:
        pass
    module = types.ModuleType("sentinel.core.executor")

    class CapabilityError(Exception):
        pass

    class Executor:
        def __init__(self, default_timeout=120, max_output=2_000_000):
            self.default_timeout = default_timeout
            self.max_output = max_output

        def which(self, binary):
            import shutil
            return shutil.which(binary)

        def available(self, binary):
            return self.which(binary) is not None

        def run(self, argv, timeout=None, env_extra=None):
            if not argv or not all(isinstance(a, str) for a in argv):
                raise ValueError("argv must be a non-empty list of str")
            env = {k: os.environ[k] for k in
                   ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER")
                   if k in os.environ}
            if env_extra:
                env.update(env_extra)
            try:
                proc = subprocess.run(argv, capture_output=True, text=True,
                                      timeout=timeout or self.default_timeout,
                                      env=env)
            except FileNotFoundError:
                raise CapabilityError(argv[0])
            except subprocess.TimeoutExpired as exc:
                return _FallbackExecResult(stdout=exc.stdout or "",
                                           stderr=exc.stderr or "",
                                           returncode=-1, timed_out=True, argv=argv)
            return _FallbackExecResult(stdout=proc.stdout[:self.max_output],
                                       stderr=proc.stderr,
                                       returncode=proc.returncode, argv=argv)

    module.Executor = Executor
    module.CapabilityError = CapabilityError
    module.ExecResult = _FallbackExecResult
    sys.modules["sentinel.core.executor"] = module
    return Executor


class _StubScope:
    def allows(self, target):
        return True

    def require(self, target):
        return None


class _StubCtx:
    def __init__(self, executor, timeout=30):
        self.executor = executor
        self.scope = _StubScope()
        self.timeout = timeout
        self.store = None


def _write_stub(tmp_path, binary, fixture):
    script = tmp_path / binary
    script.write_text("#!/bin/sh\ncat <<'SENTINEL_EOF'\n" + fixture + "SENTINEL_EOF\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


@pytest.mark.parametrize("cls_name", ["nmap", "nuclei", "gobuster"])
def test_fake_binary_integration(cls_name, tmp_path, monkeypatch):
    cls, params, _expected, _target_el, fixture, title = next(
        c for c in CASES if c[0].spec.name == cls_name)
    _write_stub(tmp_path, cls.spec.binary, fixture)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")
    executor = _load_executor()()
    result = cls().execute(_StubCtx(executor), dict(params))
    assert result.ok, result.error
    assert result.tool == cls_name
    assert result.metadata["argv"][0] == cls.spec.binary
    assert result.findings
    assert any(title in f.title for f in result.findings)
