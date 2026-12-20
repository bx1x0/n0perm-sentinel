"""Contract tests for external adapters extended pack (cloud+binary+osint+password).

Every adapter: argv construction, flag-injection rejection, parser against a
realistic fixture, parser survival on garbage. Plus fake-binary integration
for trivy / hydra / exiftool through the real Executor when available.
"""
from __future__ import annotations

import json
import os
import stat

import pytest

from sentinel.adapters.external_binary import BINARY_ADAPTER_CLASSES
from sentinel.adapters.external_cloud import CLOUD_ADAPTER_CLASSES
from sentinel.adapters.external_osint import OSINT_ADAPTER_CLASSES
from sentinel.adapters.external_password import PASSWORD_ADAPTER_CLASSES
from sentinel.core.models import Severity

ALL_CLASSES = (CLOUD_ADAPTER_CLASSES + BINARY_ADAPTER_CLASSES +
               OSINT_ADAPTER_CLASSES + PASSWORD_ADAPTER_CLASSES)
BY_NAME = {cls.spec.name: cls for cls in ALL_CLASSES}

# name -> (params, expected argv, fixture output, min findings, needle)
CASES = {
    "trivy": (
        {"path": "/srv/app", "mode": "fs"},
        ["trivy", "fs", "--format", "json", "--quiet", "/srv/app"],
        json.dumps({"Results": [{"Target": "package-lock.json",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-1234",
                "PkgName": "lodash", "InstalledVersion": "4.17.20",
                "FixedVersion": "4.17.21", "Severity": "HIGH",
                "Title": "Prototype pollution",
                "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-1234"}],
            "Secrets": [{"RuleID": "aws-access-key-id", "Title": "AWS Access Key",
                         "Severity": "CRITICAL", "StartLine": 3}]}]}),
        2, "CVE-2024-1234"),
    "prowler": (
        {"provider": "aws", "services": "s3,iam"},
        ["prowler", "aws", "--services", "s3", "iam"],
        "\n".join([
            json.dumps({"check_id": "s3_bucket_public_access", "status_code": "FAIL",
                        "severity": "high", "resource_id": "arn:aws:s3:::data",
                        "status_extended": "Bucket is public"}),
            json.dumps({"check_id": "iam_password_policy", "status_code": "PASS",
                        "severity": "medium", "resource_id": "account"})]),
        1, "s3_bucket_public_access"),
    "kube-bench": (
        {"targets": "master,node"},
        ["kube-bench", "run", "--targets", "master,node"],
        "[INFO] 1 Master Node Security Configuration\n"
        "[PASS] 1.1.1 Ensure that the API server pod specification file "
        "permissions are set to 600 or more restrictive (Automated)\n"
        "[FAIL] 1.2.1 Ensure that the --anonymous-auth argument is set to "
        "false (Automated)\n"
        "[WARN] 1.2.2 Ensure that the --basic-auth-file argument is not set\n",
        3, "anonymous-auth"),
    "kube-hunter": (
        {"target": "10.0.0.5"},
        ["kube-hunter", "--remote", "10.0.0.5"],
        "| 10.0.0.5:6443 | Kubernetes API server exposed |\n"
        "Vulnerability: CVE-2020-8555 unauthenticated access to kubelet\n",
        1, "CVE-2020-8555"),
    "docker-bench-security": (
        {}, ["docker-bench-security"],
        "[INFO] 1 - Host Configuration\n"
        "[PASS] 1.1 - Ensure a separate partition for containers has been created\n"
        "[WARN] 2.1 - Ensure network traffic is restricted between containers\n"
        "[WARN] 4.1 - Ensure that a user for the container has been created\n",
        3, "network traffic"),
    "scoutsuite": (
        {"provider": "aws"},
        ["scout", "aws", "--no-browser"],
        "Fetching resources...\n"
        "s3: 3 danger, 5 warning, 12 good\n"
        "iam: 0 danger, 2 warning, 20 good\n",
        3, "ScoutSuite"),
    "checkov": (
        {"path": "infra/", "framework": "terraform"},
        ["checkov", "-d", "infra/", "-o", "json", "--compact",
         "--framework", "terraform"],
        json.dumps({"check_type": "terraform", "results": {"failed_checks": [
            {"check_id": "CKV_AWS_20", "check_name": "S3 Bucket has an ACL "
             "defined which allows public READ access",
             "file_path": "/main.tf", "resource": "aws_s3_bucket.data",
             "file_line_range": [1, 5]}]},
            "summary": {"passed": 9, "failed": 1}}),
        2, "CKV_AWS_20"),
    "terrascan": (
        {"path": "infra/", "iac_type": "terraform"},
        ["terrascan", "scan", "-i", "terraform", "-d", "infra/", "-o", "json"],
        json.dumps({"results": {"violations": [
            {"rule_name": "s3BucketPublic", "severity": "HIGH",
             "description": "S3 bucket is public", "file": "main.tf",
             "resource_name": "aws_s3_bucket.data", "line": 3,
             "category": "S3"}],
            "scan_summary": {"violated_policies": 1, "low": 0, "medium": 0,
                             "high": 1}}}),
        2, "s3BucketPublic"),
    "binwalk": (
        {"file": "firmware.bin"}, ["binwalk", "firmware.bin"],
        "DECIMAL       HEXADECIMAL     DESCRIPTION\n"
        "--------------------------------------------------------------------------------\n"
        "0             0x0             uImage header, header size: 64 bytes\n"
        "131072        0x20000         Squashfs filesystem, little endian\n"
        "262144        0x40000         XZ compressed data\n",
        3, "Squashfs"),
    "exiftool": (
        {"file": "photo.jpg"}, ["exiftool", "photo.jpg"],
        "ExifTool Version Number         : 12.70\n"
        "File Name                       : photo.jpg\n"
        "File Type                       : JPEG\n"
        "Make                            : Canon\n"
        "Camera Model Name               : Canon EOS R5\n"
        "GPS Position                    : 33 deg 43' 12.00\" N, 73 deg 3' 0.00\" E\n"
        "Software                        : Adobe Photoshop 25.0\n",
        4, "GPS Position"),
    "strings": (
        {"file": "app.bin", "min_length": 6},
        ["strings", "-n", "6", "app.bin"],
        "hello world\nhttps://api.example.com/v1/login\n"
        "admin@example.com\n/usr/local/lib/app/config\nrandomjunk\n",
        4, "api.example.com"),
    "checksec": (
        {"file": "./vuln"},
        ["checksec", "--format=json", "--file=./vuln"],
        json.dumps({"./vuln": {"relro": "partial", "canary": "no",
                               "nx": "yes", "pie": "no", "fortify_source": "no"}}),
        4, "canary"),
    "radare2": (
        {"file": "./vuln", "command": "info"},
        ["r2", "-q", "-c", "i", "./vuln"],
        "file     ./vuln\nformat   elf64\narch     x86\nbits     64\n"
        "canary   false\nnx       true\npic      false\n",
        5, "canary"),
    "volatility3": (
        {"file": "mem.raw", "plugin": "windows.pslist"},
        ["vol", "-f", "mem.raw", "windows.pslist"],
        "Volatility 3 Framework 2.5.0\n"
        "PID     PPID    ImageFileName   Offset(V)\n"
        "4       0       System          0xfa800000\n"
        "1234    4       svchost.exe     0xfa801000\n"
        "5678    1234    malware.exe     0xfa802000\n",
        3, "malware.exe"),
    "foremost": (
        {"file": "disk.img"},
        ["foremost", "-i", "disk.img", "-o", "foremost-output"],
        "Processing: disk.img\n|*|\n"
        "Num     Name (bs=512)           Size    File Offset     Comment\n"
        "0:      00000000.jpg            45 KB   0\n"
        "1:      00000123.pdf            120 KB  62976\n",
        2, "00000000.jpg"),
    "steghide": (
        {"file": "cover.jpg"}, ["steghide", "info", "cover.jpg"],
        '"cover.jpg":\n  format: jpeg\n  capacity: 5.2 KB\n'
        '  embedded file "secret.txt":\n    size: 1.2 KB\n',
        2, "secret.txt"),
    "objdump": (
        {"file": "./vuln", "mode": "disassemble"},
        ["objdump", "-d", "./vuln"],
        "./vuln:     file format elf64-x86-64\n\n"
        "Disassembly of section .text:\n"
        "0000000000401136 <main>:\n"
        "  401145:\te8 e6 fe ff ff       \tcall   401030 <strcpy@plt>\n",
        2, "strcpy"),
    "gdb": (
        {"file": "./vuln", "command": "info-functions"},
        ["gdb", "-batch", "-ex", "info functions", "./vuln"],
        "All defined functions:\n\nNon-debugging symbols:\n"
        "0x0000000000401030  strcpy@plt\n"
        "0x0000000000401136  main\n",
        2, "main"),
    "yara": (
        {"file": "sample.bin", "rules": "rules.yar"},
        ["yara", "rules.yar", "sample.bin"],
        "Suspicious_Powershell sample.bin\nAPT_Dropper sample.bin\n",
        2, "Suspicious_Powershell"),
    "theharvester": (
        {"domain": "example.com", "source": "bing", "limit": 50},
        ["theHarvester", "-d", "example.com", "-b", "bing", "-l", "50"],
        "[*] Emails found: 2\n--------------------\n"
        "admin@example.com\nsupport@example.com\n\n"
        "[*] Hosts found: 2\n--------------------\n"
        "www.example.com:93.184.216.34\nmail.example.com\n",
        4, "admin@example.com"),
    "sherlock": (
        {"username": "berlin7b", "timeout": 5},
        ["sherlock", "--timeout", "5", "--print-found", "berlin7b"],
        "[*] Checking username berlin7b on:\n"
        "[+] GitHub: https://github.com/berlin7b\n"
        "[+] Twitter: https://twitter.com/berlin7b\n"
        "[-] Reddit: Not Found!\n",
        2, "GitHub"),
    "holehe": (
        {"email": "user@example.com"}, ["holehe", "user@example.com"],
        "[+] github.com\n[+] twitter.com\n[-] instagram.com\n"
        "[x] linkedin.com\n",
        2, "github.com"),
    "whois": (
        {"target": "example.com"}, ["whois", "example.com"],
        "Domain Name: EXAMPLE.COM\nRegistrar: RESERVED-Internet Assigned "
        "Numbers Authority\nCreation Date: 1995-08-14T04:00:00Z\n"
        "Registry Expiry Date: 2025-08-13T04:00:00Z\n"
        "Name Server: A.IANA-SERVERS.NET\nName Server: B.IANA-SERVERS.NET\n"
        "DNSSEC: signedDelegation\n",
        5, "Registrar"),
    "dig": (
        {"target": "example.com", "record_type": "MX"},
        ["dig", "example.com", "MX", "+noall", "+answer"],
        "example.com.\t\t3600\tIN\tMX\t10 mail.example.com.\n",
        1, "mail.example.com"),
    "traceroute": (
        {"target": "example.com", "max_hops": 10},
        ["traceroute", "-m", "10", "-w", "2", "example.com"],
        "traceroute to example.com (93.184.216.34), 10 hops max\n"
        " 1  gateway (192.168.1.1)  1.123 ms\n"
        " 2  10.0.0.1  5.456 ms\n"
        " 3  * * *\n"
        " 4  93.184.216.34  20.789 ms\n",
        3, "93.184.216.34"),
    "ping": (
        {"target": "example.com", "count": 3},
        ["ping", "-c", "3", "-W", "2", "example.com"],
        "PING example.com (93.184.216.34) 56(84) bytes of data.\n"
        "64 bytes from 93.184.216.34: icmp_seq=1 ttl=56 time=20.1 ms\n\n"
        "--- example.com ping statistics ---\n"
        "3 packets transmitted, 3 received, 0% packet loss, time 2003ms\n"
        "rtt min/avg/max/mdev = 19.900/20.100/20.300/0.163 ms\n",
        2, "responding"),
    "hydra": (
        {"target": "10.0.0.5", "service": "ssh", "username": "admin",
         "passlist": "words.txt", "threads": 4},
        ["hydra", "-l", "admin", "-P", "words.txt", "-t", "4", "-f",
         "10.0.0.5", "ssh"],
        "Hydra v9.5 starting\n"
        "[22][ssh] host: 10.0.0.5   login: admin   password: letmein123\n"
        "1 of 1 target successfully completed, 1 valid password found\n",
        1, "admin"),
    "medusa": (
        {"target": "10.0.0.5", "service": "ssh", "username": "admin",
         "password": "letmein123", "threads": 2},
        ["medusa", "-h", "10.0.0.5", "-u", "admin", "-p", "letmein123",
         "-M", "ssh", "-t", "2", "-f"],
        "ACCOUNT FOUND: [ssh] Host: 10.0.0.5 User: admin "
        "Password: letmein123 [SUCCESS]\n",
        1, "admin"),
    "john": (
        {"file": "hashes.txt", "wordlist": "rockyou.txt",
         "format": "raw-md5"},
        ["john", "--format=raw-md5", "--wordlist=rockyou.txt", "hashes.txt"],
        "Loaded 2 password hashes with no different salts (Raw-MD5)\n"
        "letmein          (admin)\n"
        "password123      (bob)\n"
        "2 password hashes cracked, 0 left\n",
        3, "admin"),
    "hashcat": (
        {"file": "hashes.txt", "mode": 0, "attack": "0",
         "wordlist": "rockyou.txt"},
        ["hashcat", "-m", "0", "-a", "0", "hashes.txt", "rockyou.txt"],
        "5f4dcc3b5aa765d61d8327deb882cf99:password\n"
        "Status...........: Cracked\n"
        "Recovered........: 1/1 (100.00%) Digests\n",
        3, "cracked"),
    "hash-identifier": (
        {"hash": "5f4dcc3b5aa765d61d8327deb882cf99"},
        ["hash-identifier", "5f4dcc3b5aa765d61d8327deb882cf99"],
        "Possible Hashs:\n[+] MD5\n[+] Domain Cached Credentials\n\n"
        "Least Possible Hashs:\n[+] RAdmin v2.x\n",
        3, "MD5"),
    "evil-winrm": (
        {"target": "10.0.0.5", "username": "administrator",
         "password": "P@ssw0rd", "command": "whoami"},
        ["evil-winrm", "-i", "10.0.0.5", "-u", "administrator",
         "-p", "P@ssw0rd", "-c", "whoami"],
        "Evil-WinRM shell v3.5\nInfo: Establishing connection to remote endpoint\n"
        "*Evil-WinRM* PS C:\\Users\\Administrator> whoami\n"
        "corp\\administrator\n",
        1, "shell"),
}

# name -> list of param dicts that must raise ValueError (flag injection etc.)
INJECTIONS = {
    "trivy": [{"path": "--output=/tmp/x"}, {"path": "app", "mode": "repo"},
              {"path": "img", "mode": "image"} | {"path": "-oProxy"}],
    "prowler": [{"provider": "oracle"}, {"provider": "aws", "profile": "-x"},
                {"provider": "aws", "services": "s3;rm"}],
    "kube-bench": [{"targets": "master,--json"}, {"targets": "bogus"}],
    "kube-hunter": [{"target": "--pod"}, {"target": "a b"}],
    "docker-bench-security": [],
    "scoutsuite": [{"provider": "oracle"}, {"provider": "aws", "profile": "--x"}],
    "checkov": [{"path": "-d"}, {"path": "infra", "framework": "bogus"}],
    "terrascan": [{"path": "--config"}, {"path": "infra", "iac_type": "bogus"}],
    "binwalk": [{"file": "-e"}, {"file": ""}],
    "exiftool": [{"file": "-overwrite_original"}],
    "strings": [{"file": "--all"}],
    "checksec": [{"file": "--format=xml"}],
    "radare2": [{"file": "-w"}, {"file": "x", "command": "!id"}],
    "volatility3": [{"file": "-f"}, {"file": "m", "plugin": "windows.evil"}],
    "foremost": [{"file": "-i"}, {"file": "d", "output_dir": "-o"}],
    "steghide": [{"file": "-sf"}],
    "objdump": [{"file": "-D"}, {"file": "x", "mode": "bogus"}],
    "gdb": [{"file": "-ex"}, {"file": "x", "command": "run"}],
    "yara": [{"file": "s", "rules": "-r"}, {"file": "-s", "rules": "r.yar"}],
    "theharvester": [{"domain": "-d"}, {"domain": "x.com", "source": "bogus"}],
    "sherlock": [{"username": "--site"}, {"username": "a b"}],
    "holehe": [{"email": "--only-used"}, {"email": "not-an-email"}],
    "whois": [{"target": "-h"}, {"target": "a;b"}],
    "dig": [{"target": "-x"}, {"target": "x.com", "record_type": "ANY"},
            {"target": "x.com", "server": "-o"}],
    "traceroute": [{"target": "-I"}],
    "ping": [{"target": "-f"}, {"target": "a|b"}],
    "hydra": [{"target": "-o", "username": "a", "password": "p"},
              {"target": "h", "username": "-L", "password": "p"},
              {"target": "h", "username": "a", "service": "bogus",
               "password": "p"},
              {"target": "h", "username": "a"},
              {"target": "h", "username": "a", "password": "p",
               "passlist": "w.txt"}],
    "medusa": [{"target": "-h", "username": "a", "password": "p"},
               {"target": "h", "username": "a", "service": "bogus",
                "password": "p"}],
    "john": [{"file": "--show"}, {"file": "h", "wordlist": "-w"},
             {"file": "h", "format": "--fork=4"}],
    "hashcat": [{"file": "-m"}, {"file": "h", "mode": -1, "wordlist": "w"},
                {"file": "h", "mode": "abc", "wordlist": "w"},
                {"file": "h", "attack": "9", "wordlist": "w"},
                {"file": "h", "attack": "0"}],
    "hash-identifier": [{"hash": "-h"}, {"hash": "abc;rm"}],
    "evil-winrm": [{"target": "-i", "username": "a"},
                   {"target": "h", "username": "-u"},
                   {"target": "h", "username": "a", "command": "whoami\nid"}],
}

EXPECTED_NETWORK = {
    "trivy": False, "prowler": True, "kube-bench": False, "kube-hunter": True,
    "docker-bench-security": False, "scoutsuite": True, "checkov": False,
    "terrascan": False,
    "binwalk": False, "exiftool": False, "strings": False, "checksec": False,
    "radare2": False, "volatility3": False, "foremost": False,
    "steghide": False, "objdump": False, "gdb": False, "yara": False,
    "theharvester": True, "sherlock": True, "holehe": True, "whois": True,
    "dig": True, "traceroute": True, "ping": True,
    "hydra": True, "medusa": True, "john": False, "hashcat": False,
    "hash-identifier": False, "evil-winrm": True,
}

GARBAGE = "\x00\xff {{{ ]]] not json at all\n-*- ???\n" + "x" * 5000


def test_cloud_binary_osint_password_pack_size():
    assert len(ALL_CLASSES) >= 20
    assert len(BY_NAME) == len(ALL_CLASSES), "duplicate tool names"
    assert set(CASES) == set(BY_NAME), "every adapter needs a contract case"
    assert set(INJECTIONS) == set(BY_NAME)


@pytest.mark.parametrize("cls", ALL_CLASSES, ids=lambda c: c.spec.name)
def test_spec_sanity(cls):
    spec = cls.spec
    assert spec.kind == "external"
    assert spec.binary
    assert spec.category in {"cloud", "binary", "osint", "password"}
    assert spec.network is EXPECTED_NETWORK[spec.name]
    param_names = [p.name for p in spec.params]
    assert len(param_names) == len(set(param_names))
    if spec.target_param:
        assert spec.target_param in param_names
    # Network host tools must be scope-gatable; username/email/cloud-account
    # tools have no host target_param by design.
    if spec.network and spec.name not in {
            "prowler", "scoutsuite", "sherlock", "holehe"}:
        assert spec.target_param
    spec.input_schema()  # must not raise


@pytest.mark.parametrize("name", sorted(CASES))
def test_argv_and_parser(name):
    params, expected_argv, fixture, min_findings, needle = CASES[name]
    adapter = BY_NAME[name]()
    argv = adapter.build_argv(dict(params))
    assert argv == expected_argv
    assert argv[0] == adapter.spec.binary
    assert all(isinstance(a, str) for a in argv)
    findings = adapter.parse(fixture, dict(params))
    assert len(findings) >= min_findings, [f.title for f in findings]
    assert all(f.tool == name for f in findings)
    assert all(isinstance(f.severity, Severity) for f in findings)
    haystack = " ".join(f.title + " " + f.evidence for f in findings)
    assert needle.lower() in haystack.lower()


@pytest.mark.parametrize("name", sorted(INJECTIONS))
def test_flag_injection_rejected(name):
    adapter = BY_NAME[name]()
    for bad in INJECTIONS[name]:
        with pytest.raises(ValueError):
            adapter.build_argv(dict(bad))


@pytest.mark.parametrize("cls", ALL_CLASSES, ids=lambda c: c.spec.name)
def test_parser_never_crashes_on_garbage(cls):
    params = CASES[cls.spec.name][0]
    for junk in (GARBAGE, "", "   \n\n", "{broken json", "[]", "{}", None):
        result = cls().parse(junk, dict(params))
        assert isinstance(result, list)


def test_caps_are_enforced():
    hydra = BY_NAME["hydra"]()
    argv = hydra.build_argv({"target": "h", "username": "a", "password": "p",
                             "threads": 9999})
    assert argv[argv.index("-t") + 1] == "16"
    ping = BY_NAME["ping"]()
    argv = ping.build_argv({"target": "h", "count": 100000})
    assert argv[argv.index("-c") + 1] == "10"
    strings = BY_NAME["strings"]()
    argv = strings.build_argv({"file": "x", "min_length": 0})
    assert argv[argv.index("-n") + 1] == "1"


def test_evil_winrm_command_is_single_argv_element():
    adapter = BY_NAME["evil-winrm"]()
    argv = adapter.build_argv({"target": "h", "username": "a",
                               "command": "whoami; hostname"})
    assert argv[-2:] == ["-c", "whoami; hostname"]


def test_prowler_csv_and_checksec_text_fallbacks():
    prowler = BY_NAME["prowler"]()
    csv_out = ("PROVIDER,CHECK_ID,STATUS,SEVERITY,RESOURCE_ID\n"
               "aws,s3_bucket_public_access,FAIL,high,arn:aws:s3:::data\n"
               "aws,iam_policy,PASS,low,account\n")
    findings = prowler.parse(csv_out, {"provider": "aws"})
    assert len(findings) == 1 and findings[0].severity is Severity.HIGH

    checksec = BY_NAME["checksec"]()
    text = ("RELRO           STACK CANARY      NX            PIE\n"
            "Partial RELRO   No canary found   NX enabled    No PIE\n")
    findings = checksec.parse(text, {"file": "./vuln"})
    titles = " ".join(f.title for f in findings)
    assert "canary" in titles.lower() and "PIE" in titles


def test_dig_answer_section_and_john_show_mode():
    dig = BY_NAME["dig"]()
    out = ("; <<>> DiG 9.18 <<>> example.com A\n"
           ";; ANSWER SECTION:\n"
           "example.com.\t\t300\tIN\tA\t93.184.216.34\n\n"
           ";; Query time: 12 msec\n")
    findings = dig.parse(out, {"target": "example.com"})
    assert len(findings) == 1 and "93.184.216.34" in findings[0].title

    john = BY_NAME["john"]()
    assert john.build_argv({"file": "h.txt", "mode": "show"}) == \
        ["john", "--show", "h.txt"]
    findings = john.parse("admin:letmein:1000:1000::/home/admin:/bin/bash\n"
                          "1 password hash cracked, 0 left\n",
                          {"file": "h.txt", "mode": "show"})
    assert any(f.severity is Severity.CRITICAL for f in findings)


# --- fake-binary integration through the real Executor ---------------------

def _fake_binary(tmp_path, name, fixture):
    script = tmp_path / name
    script.write_text("#!/bin/sh\ncat <<'SENTINEL_EOF'\n" + fixture +
                      "\nSENTINEL_EOF\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    return script


@pytest.mark.parametrize("name", ["trivy", "hydra", "exiftool"])
def test_fake_binary_integration(name, tmp_path, monkeypatch):
    executor_mod = pytest.importorskip("sentinel.core.executor")
    params, _, fixture, min_findings, needle = CASES[name]
    adapter = BY_NAME[name]()
    _fake_binary(tmp_path, adapter.spec.binary, fixture)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])

    class Ctx:
        executor = executor_mod.Executor(default_timeout=10)
        timeout = 10

    result = adapter.execute(Ctx(), dict(params))
    assert result.ok, result.error
    assert result.metadata["argv"][0] == adapter.spec.binary
    assert len(result.findings) >= min_findings
    haystack = " ".join(f.title + " " + f.evidence for f in result.findings)
    assert needle.lower() in haystack.lower()
