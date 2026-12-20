"""Contract tests for SAST + compliance + web-audit adapters.

Per adapter: exact argv, flag-injection rejection, parser on a realistic
fixture, parser on garbage. Plus fake-binary end-to-end runs (stub scripts
on PATH) for semgrep/gitleaks/lynis/nc/wapiti and Burp against a local
mock HTTP server. Localhost/fixtures only, no external network.
"""
import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentinel.adapters.external_compliance import (
    COMPLIANCE_ADAPTER_CLASSES, AideAdapter, ClairAdapter, DockleAdapter,
    HashdeepAdapter, InspecAdapter, LynisAdapter, OpenscapAdapter,
    TripwireAdapter,
)
from sentinel.adapters.external_sast import (
    SAST_ADAPTER_CLASSES, BanditAdapter, GitleaksAdapter, OsvScannerAdapter,
    SemgrepAdapter,
)
from sentinel.adapters.external_web_audit import (
    WEB_AUDIT_ADAPTER_CLASSES, BurpAdapter, NetcatAdapter, SshAuditAdapter,
    SslscanAdapter, WapitiAdapter,
)
from sentinel.core.context import ExecutionContext
from sentinel.core.registry import default_registry
from sentinel.core.scope import Scope
from sentinel.core.models import Severity

ALL_CLASSES = SAST_ADAPTER_CLASSES + COMPLIANCE_ADAPTER_CLASSES + WEB_AUDIT_ADAPTER_CLASSES

SEMGREP_JSON = json.dumps({"results": [{
    "check_id": "python.lang.security.audit.subprocess-shell-true",
    "path": "app/run.py", "start": {"line": 12, "col": 5},
    "extra": {"message": "subprocess called with shell=True",
              "severity": "ERROR",
              "metadata": {"cwe": ["CWE-78: OS Command Injection"],
                           "references": ["https://cwe.mitre.org/data/definitions/78.html"]}},
}], "errors": []})

BANDIT_JSON = json.dumps({"results": [{
    "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
    "issue_severity": "HIGH", "issue_confidence": "HIGH",
    "issue_text": "subprocess call with shell=True identified",
    "filename": "app/run.py", "line_number": 12,
    "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
    "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b602.html",
}]})

GITLEAKS_JSON = json.dumps([{
    "Description": "AWS Access Token", "RuleID": "aws-access-token",
    "File": "config.py", "StartLine": 3, "Secret": "AKIAEXAMPLESECRET",
    "Match": "key = AKIAEXAMPLESECRET", "Entropy": 3.5,
    "Fingerprint": "config.py:aws-access-token:3",
}])

OSV_JSON = json.dumps({"results": [{
    "source": {"path": "package-lock.json", "type": "lockfile"},
    "packages": [{
        "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        "vulnerabilities": [{
            "id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"],
            "summary": "Command injection in lodash",
            "database_specific": {"severity": "CRITICAL"},
            "references": [{"url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}],
        }],
        "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "max_severity": "9.8"}],
    }],
}]})

LYNIS_TEXT = (
    "[+] Authentication\n"
    "  - Checking password strength tools [ FOUND ]\n"
    "[ WARNING ] SSH PermitRootLogin is enabled\n"
    "[ SUGGESTION ] Consider hardening SSH configuration\n"
    "Hardening index : 62\n"
)

OSCAP_TEXT = (
    "Title   Ensure password expiration is 365 days or less\n"
    "Rule    xccdf_org.ssgproject.content_rule_accounts_password_set_max_life\n"
    "Ident   CCE-80790-3\n"
    "Result  fail\n"
    "Title   Ensure /tmp is mounted with nodev\n"
    "Rule    xccdf_org.ssgproject.content_rule_mount_option_tmp_nodev\n"
    "Result  pass\n"
)

INSPEC_JSON = json.dumps({"profiles": [{"name": "linux-baseline", "controls": [{
    "id": "os-01", "title": "Trusted hosts login", "desc": "No .rhosts files",
    "impact": 0.7,
    "results": [{"status": "failed", "code_desc": "File /etc/hosts.equiv should not exist",
                 "message": "expected File /etc/hosts.equiv not to exist"}],
}]}]})

AIDE_TEXT = (
    "AIDE found differences between database and filesystem!!\n"
    "Summary:\n  Total number of files:\t1000\n  Changed files:\t1\n"
    "Changed entries:\n"
    "f >.... mc..C .  : /etc/passwd\n"
)

TRIPWIRE_TEXT = (
    "Rule Name: Tripwire Binaries\n"
    "Severity Level: 100\n"
    "Modified:\n"
    '"/usr/sbin/tripwire"\n'
    "Total violations found: 1\n"
)

HASHDEEP_TEXT = (
    "%%%% HASHDEEP-1.0\n"
    "/srv/app/config.py: No match\n"
    "hashdeep: Audit failed\n"
)

DOCKLE_JSON = json.dumps({
    "summary": {"fatal": 1, "warn": 1, "info": 0, "pass": 5},
    "details": [
        {"code": "CIS-DI-0001", "title": "Create a user for the container",
         "level": "FATAL", "alerts": ["Last user should not be root"]},
        {"code": "CIS-DI-0005", "title": "Enable Content trust for Docker",
         "level": "PASS", "alerts": []},
    ],
})

CLAIR_JSON = json.dumps({"vulnerabilities": {
    "CVE-2024-0001": {
        "name": "CVE-2024-0001", "severity": "High",
        "normalized_severity": "high",
        "description": "Buffer overflow in example package",
        "links": ["https://example.invalid/CVE-2024-0001"],
        "fixed_in_version": "1.2.3",
    },
}})

NC_TEXT = "Connection to 127.0.0.1 8080 port [tcp/http-proxy] succeeded!\n"

WAPITI_JSON = json.dumps({"vulnerabilities": {
    "SQL Injection": [{
        "info": "SQL Injection in parameter id", "path": "/item",
        "parameter": "id", "method": "GET", "level": 2, "cwe": 89,
    }],
    "Cross Site Scripting": [{
        "info": "Reflected XSS", "path": "/search", "parameter": "q",
        "method": "GET", "level": 2, "cwe": 79,
    }],
}})

SSH_AUDIT_JSON = json.dumps({
    "banner": {"software": "OpenSSH_9.6", "protocol": "2.0"},
    "kex": [{"algorithm": "diffie-hellman-group1-sha1",
             "notes": {"fail": ["using weak elliptic curves"],
                       "warn": ["using small 1024-bit modulus"]}}],
    "encryption": [{"algorithm": "aes256-ctr", "notes": {}}],
})

SSLSCAN_TEXT = (
    "  SSLv2     disabled\n"
    "  SSLv3     disabled\n"
    "  TLSv1.0   enabled\n"
    "  TLSv1.2   enabled\n"
    "  Accepted  TLSv1.2  128 bits  ECDHE-RSA-AES128-GCM-SHA256\n"
    "  Accepted  TLSv1.0  168 bits  DES-CBC3-SHA\n"
)

BURP_JSON = json.dumps({"issues": [{
    "issue_type": 1048576, "name": "SQL injection",
    "origin": "http://127.0.0.1:8080", "path": "/item?id=1",
    "severity": "high", "confidence": "certain",
    "issue_detail": "The id parameter is injectable.",
    "remediation": "Use parameterised queries.",
}]})

# (class, params, expected argv without binary, fixture, title substring)
CASES = [
    (SemgrepAdapter, {"path": "/srv/app"},
     ["--json", "--quiet", "--config", "auto", "/srv/app"],
     SEMGREP_JSON, "Semgrep: python.lang.security"),
    (BanditAdapter, {"path": "/srv/app"},
     ["-r", "-f", "json", "-q", "/srv/app"],
     BANDIT_JSON, "Bandit B602"),
    (GitleaksAdapter, {"path": "/srv/app"},
     ["detect", "--source", "/srv/app", "--report-format", "json",
      "--report-path", "/dev/stdout", "--redact", "--no-banner"],
     GITLEAKS_JSON, "Secret detected: aws-access-token"),
    (OsvScannerAdapter, {"path": "/srv/app"},
     ["--format", "json", "-r", "/srv/app"],
     OSV_JSON, "GHSA-35jh-r3h4-6jhm in lodash@4.17.20"),
    (LynisAdapter, {"target": "system"},
     ["audit", "system", "--quick", "--no-colors"],
     LYNIS_TEXT, "Lynis warning: SSH PermitRootLogin"),
    (OpenscapAdapter, {"path": "/srv/ssg-ds.xml", "profile": "xccdf_org.ssgproject.content_profile_cis"},
     ["xccdf", "eval", "--profile", "xccdf_org.ssgproject.content_profile_cis",
      "--results", "/dev/stdout", "/srv/ssg-ds.xml"],
     OSCAP_TEXT, "OpenSCAP rule failed: Ensure password expiration"),
    (InspecAdapter, {"path": "/srv/profile"},
     ["exec", "/srv/profile", "-t", "local://", "--reporter", "json"],
     INSPEC_JSON, "InSpec control failed: Trusted hosts login"),
    (AideAdapter, {"config": "/etc/aide/aide.conf"},
     ["--check", "--config", "/etc/aide/aide.conf"],
     AIDE_TEXT, "AIDE changed entry: /etc/passwd"),
    (TripwireAdapter, {},
     ["--check"],
     TRIPWIRE_TEXT, "Tripwire modified object: /usr/sbin/tripwire"),
    (HashdeepAdapter, {"path": "/srv/app", "known_hashes": "/srv/known.txt"},
     ["-r", "-a", "-k", "/srv/known.txt", "/srv/app"],
     HASHDEEP_TEXT, "Hashdeep audit mismatch: /srv/app/config.py"),
    (DockleAdapter, {"image": "example/app:1.0"},
     ["--format", "json", "--exit-code", "0", "example/app:1.0"],
     DOCKLE_JSON, "Dockle CIS-DI-0001"),
    (ClairAdapter, {"image": "example/app:1.0"},
     ["report", "--host", "http://127.0.0.1:6060", "example/app:1.0"],
     CLAIR_JSON, "Clair: CVE-2024-0001"),
    (NetcatAdapter, {"target": "127.0.0.1", "port": 8080},
     ["-z", "-v", "-w", "5", "127.0.0.1", "8080"],
     NC_TEXT, "TCP port 8080 open"),
    (WapitiAdapter, {"target": "http://127.0.0.1:8080/"},
     ["-u", "http://127.0.0.1:8080/", "--scope", "folder", "--level", "1",
      "-f", "json", "-o", "/dev/stdout", "--flush-session", "-v", "0"],
     WAPITI_JSON, "Wapiti: SQL Injection"),
    (SshAuditAdapter, {"target": "127.0.0.1", "port": 22},
     ["--json", "-p", "22", "127.0.0.1"],
     SSH_AUDIT_JSON, "SSH kex diffie-hellman-group1-sha1"),
    (SslscanAdapter, {"target": "127.0.0.1:8443"},
     ["--no-colour", "127.0.0.1:8443"],
     SSLSCAN_TEXT, "Deprecated protocol enabled: TLSv1.0"),
    (BurpAdapter, {"api_base": "http://127.0.0.1:1337", "api_key": "SECRETKEY"},
     ["burp-rest-api", "GET", "http://127.0.0.1:1337/***/v0.1/issues"],
     BURP_JSON, "Burp: SQL injection"),
]

# Injection params per adapter class name.
INJECTIONS = {
    "semgrep": {"path": "--config=/etc/passwd"},
    "bandit": {"path": "-o/tmp/pwn"},
    "gitleaks": {"path": "--source=/etc"},
    "osv-scanner": {"path": "--experimental-allow-no-lockfiles"},
    "lynis": {"target": "system", "profile": "--pentest"},
    "openscap": {"path": "--remediate"},
    "inspec": {"path": "-t"},
    "aide": {"config": "--init"},
    "tripwire": {"config": "--init"},
    "hashdeep": {"path": "-w"},
    "dockle": {"image": "--exit-code"},
    "clair": {"image": "-h"},
    "netcat": {"target": "-e/bin/sh", "port": 80},
    "wapiti": {"target": "--flush-session"},
    "ssh-audit": {"target": "-oProxyCommand=id"},
    "sslscan": {"target": "--xml=/tmp/x"},
    "burp": {"api_base": "http://example.com:1337", "api_key": "k"},
}


@pytest.mark.parametrize("cls,params,argv,fixture,title", CASES,
                         ids=[c[0].spec.name for c in CASES])
def test_argv_exact(cls, params, argv, fixture, title):
    assert cls().build_argv(dict(params)) == argv


@pytest.mark.parametrize("cls,params,argv,fixture,title", CASES,
                         ids=[c[0].spec.name for c in CASES])
def test_parser_fixture(cls, params, argv, fixture, title):
    findings = cls().parse(fixture, dict(params))
    assert findings, f"{cls.spec.name} produced no findings"
    assert any(title in f.title for f in findings), [f.title for f in findings]
    assert all(f.tool == cls.spec.name for f in findings)


@pytest.mark.parametrize("cls,params,argv,fixture,title", CASES,
                         ids=[c[0].spec.name for c in CASES])
def test_parser_garbage_safe(cls, params, argv, fixture, title):
    adapter = cls()
    assert adapter.parse("}{ not json \x00\xff garbage", dict(params)) == []
    assert adapter.parse("", dict(params)) == []
    assert adapter.parse(None, dict(params)) == []


@pytest.mark.parametrize("cls", ALL_CLASSES, ids=[c.spec.name for c in ALL_CLASSES])
def test_flag_injection_rejected(cls):
    with pytest.raises(ValueError):
        cls().build_argv(dict(INJECTIONS[cls.spec.name]))


def test_metadata_and_no_duplicates():
    names = [c.spec.name for c in ALL_CLASSES]
    assert len(names) == len(set(names)) == 17
    # integration: sast/compliance/web pack is registered in the default registry.
    existing = set(default_registry().names())
    assert set(names) <= existing
    # dalfox already registered upstream; must not be redefined here.
    assert "dalfox" in existing and "dalfox" not in names
    for cls in ALL_CLASSES:
        for attr in ("os_support", "risk_class", "auth_requirement",
                     "timeout_seconds", "version_args"):
            assert attr in cls.__dict__, f"{cls.spec.name} missing {attr}"
        assert cls.risk_class in ("passive", "active", "intrusive")
        assert cls.os_support and cls.timeout_seconds > 0
        assert isinstance(cls.version_args, list)
    assert {c.spec.category for c in SAST_ADAPTER_CLASSES} == {"sast"}
    assert {c.spec.category for c in COMPLIANCE_ADAPTER_CLASSES} == {"compliance"}
    assert all(not c.spec.network and c.spec.target_param == "path"
               for c in SAST_ADAPTER_CLASSES)


def test_severity_and_redaction_details():
    semgrep = SemgrepAdapter().parse(SEMGREP_JSON, {"path": "/srv/app"})[0]
    assert semgrep.severity == Severity.HIGH and "CWE-78" in semgrep.references
    gitleaks = GitleaksAdapter().parse(GITLEAKS_JSON, {"path": "/srv/app"})[0]
    assert gitleaks.severity == Severity.CRITICAL
    assert "AKIAEXAMPLESECRET" not in gitleaks.evidence
    assert "AKIAEXAMPLESECRET" not in gitleaks.description
    osv = OsvScannerAdapter().parse(OSV_JSON, {"path": "/srv/app"})[0]
    assert osv.severity == Severity.CRITICAL
    dockle = DockleAdapter().parse(DOCKLE_JSON, {"image": "example/app:1.0"})
    assert len(dockle) == 1 and dockle[0].severity == Severity.HIGH  # PASS skipped
    burp = BurpAdapter().parse(BURP_JSON, {"api_base": "http://127.0.0.1:1337"})[0]
    assert burp.severity == Severity.HIGH and burp.target == "http://127.0.0.1:8080"


def _stub_binary(tmp_path, monkeypatch, name, stdout, exit_code=0):
    script = tmp_path / name
    script.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.write({stdout!r})\nsys.exit({exit_code})\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")


@pytest.mark.parametrize("cls,params,binary,fixture,exit_code,title", [
    (SemgrepAdapter, {"path": "/srv/app"}, "semgrep", SEMGREP_JSON, 0, "Semgrep:"),
    # gitleaks exit 1 = leaks found; must still parse and report ok.
    (GitleaksAdapter, {"path": "/srv/app"}, "gitleaks", GITLEAKS_JSON, 1,
     "Secret detected:"),
    (LynisAdapter, {"target": "system"}, "lynis", LYNIS_TEXT, 0, "Lynis warning:"),
    (NetcatAdapter, {"target": "127.0.0.1", "port": 8080}, "nc", NC_TEXT, 0,
     "TCP port 8080 open"),
    (WapitiAdapter, {"target": "http://127.0.0.1:8080/"}, "wapiti", WAPITI_JSON, 0,
     "Wapiti: SQL Injection"),
], ids=["semgrep", "gitleaks-exit1", "lynis", "nc", "wapiti"])
def test_fake_binary_end_to_end(tmp_path, monkeypatch, cls, params, binary,
                                fixture, exit_code, title):
    _stub_binary(tmp_path, monkeypatch, binary, fixture, exit_code)
    ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=30)
    result = cls().execute(ctx, dict(params))
    assert result.ok, result.error
    assert result.metadata["returncode"] == exit_code
    assert any(title in f.title for f in result.findings)


class _BurpHandler(BaseHTTPRequestHandler):
    seen_paths = []

    def do_GET(self):
        type(self).seen_paths.append(self.path)
        if self.path != "/SECRETKEY/v0.1/issues":
            self.send_response(404)
            self.end_headers()
            return
        body = BURP_JSON.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_burp_against_local_mock_server():
    _BurpHandler.seen_paths = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BurpHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)
        result = BurpAdapter().execute(
            ctx, {"api_base": base, "api_key": "SECRETKEY"})
        assert result.ok, result.error
        assert _BurpHandler.seen_paths == ["/SECRETKEY/v0.1/issues"]
        assert any("Burp: SQL injection" in f.title for f in result.findings)
        # API key must not leak into any stored output.
        blob = json.dumps(result.to_dict())
        assert "SECRETKEY" not in blob
    finally:
        server.shutdown()
        server.server_close()


def test_burp_rejects_remote_base_and_bad_key():
    ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=5)
    result = BurpAdapter().execute(
        ctx, {"api_base": "http://example.com:1337", "api_key": "k"})
    assert not result.ok and "loopback" in result.error
    with pytest.raises(ValueError):
        BurpAdapter().build_argv(
            {"api_base": "http://127.0.0.1:1337", "api_key": "../etc/passwd"})
