"""Contract tests for SENTINEL adapters: cloud-native + api + db + osint-identity + password-auth.

Every adapter: argv construction, flag-injection rejection, parser against
a realistic fixture, parser survival on garbage. Plus read-only allowlist
rejection tests (destructive verbs/operations/queries must raise), scope
gating through the real Registry, credential redaction in metadata, and
fake-binary end-to-end runs through the real Executor (localhost only; the
stub binaries just print fixtures, no network).
"""
from __future__ import annotations

import json
import os
import stat

import pytest

from sentinel.adapters.external_api import API_ADAPTER_CLASSES
from sentinel.adapters.external_cloud_native import CLOUD_NATIVE_ADAPTER_CLASSES
from sentinel.adapters.external_db import DB_ADAPTER_CLASSES
from sentinel.adapters.external_osint_identity import OSINT_IDENTITY_ADAPTER_CLASSES
from sentinel.adapters.external_password_auth import PASSWORD_AUTH_ADAPTER_CLASSES
from sentinel.core.models import Severity

ALL_CLASSES = (CLOUD_NATIVE_ADAPTER_CLASSES + API_ADAPTER_CLASSES +
               DB_ADAPTER_CLASSES + OSINT_IDENTITY_ADAPTER_CLASSES +
               PASSWORD_AUTH_ADAPTER_CLASSES)
BY_NAME = {cls.spec.name: cls for cls in ALL_CLASSES}

# name -> (params, expected argv, fixture output, min findings, needle)
CASES = {
    # ---- cloud2 ----
    "kubectl": (
        {"verb": "get", "resource": "pods", "namespace": "prod"},
        ["kubectl", "get", "pods", "-n", "prod", "-o", "json"],
        json.dumps({"kind": "PodList", "items": [
            {"kind": "Pod", "metadata": {"name": "web-abc", "namespace": "prod"},
             "status": {"phase": "Running"}},
            {"kind": "Pod", "metadata": {"name": "job-x", "namespace": "prod"},
             "status": {"phase": "Failed"}}]}),
        2, "web-abc"),
    "kubeaudit": (
        {"path": "k8s/"},
        ["kubeaudit", "all", "-f", "k8s/"],
        "ERROR[0000] Privileged container found auditor=privileged "
        "resource=Deployment/web message=container is privileged\n"
        "WARN[0000] Resource limits not set auditor=limits "
        "resource=Deployment/web message=no cpu limit\n",
        2, "Privileged"),
    "kubescape": (
        {"path": "k8s/", "framework": "nsa"},
        ["kubescape", "scan", "framework", "nsa", "k8s/",
         "--format", "json", "--format-version", "v2"],
        json.dumps({"summaryDetails": {"controls": {
            "C-0017": {"name": "Immutable container filesystem",
                       "severity": "medium",
                       "statusInfo": {"status": "failed"}},
            "C-0001": {"name": "Forbidden Container Registries",
                       "statusInfo": {"status": "passed"}}}}}),
        1, "Immutable container filesystem"),
    "polaris": (
        {"path": "k8s/"},
        ["polaris", "audit", "--audit-path", "k8s/", "--format", "json"],
        json.dumps({"Score": 72, "Results": [
            {"Name": "web", "Kind": "Deployment", "PodResult": {
                "Results": {"hostNetworkSet": {
                    "Success": False, "Severity": "danger",
                    "Message": "Host network is set"}},
                "ContainerResults": [{"Results": {
                    "runAsRootAllowed": {"Success": False,
                                         "Severity": "warning",
                                         "Message": "Running as root"}}}]}}]}),
        3, "hostNetworkSet"),
    "falco": (
        {"path": "rules.yaml"},
        ["falco", "-V", "rules.yaml"],
        "Wed Dec 20 10:00:00 2026: Falco version 0.38.0\n"
        "Rules is valid\n"
        "Warning: rule 'Terminal shell in container' has no tags\n",
        2, "valid"),
    "syft": (
        {"source": "alpine:3.19"},
        ["syft", "alpine:3.19", "-o", "json", "-q"],
        json.dumps({"artifacts": [
            {"name": "musl", "version": "1.2.4", "type": "apk"},
            {"name": "busybox", "version": "1.36.1", "type": "apk"}]}),
        3, "musl"),
    "grype": (
        {"source": "alpine:3.19"},
        ["grype", "alpine:3.19", "-o", "json", "-q"],
        json.dumps({"matches": [{"vulnerability": {
            "id": "CVE-2024-2222", "severity": "High",
            "description": "Buffer overflow",
            "fix": {"versions": ["1.2.5"]},
            "dataSource": "https://example.invalid/cve"},
            "artifact": {"name": "musl", "version": "1.2.4"}}]}),
        1, "CVE-2024-2222"),
    "cosign": (
        {"image": "ghcr.io/acme/app:v1", "key": "cosign.pub"},
        ["cosign", "verify", "--key", "cosign.pub", "ghcr.io/acme/app:v1"],
        "Verification for ghcr.io/acme/app:v1 --\n"
        "The following checks were performed on each of these signatures:\n"
        "- The cosign claims were validated\n",
        1, "verified"),
    "dive": (
        {"image": "acme/app:v1"},
        ["dive", "acme/app:v1", "--ci"],
        "Analyzing image...\n  efficiency: 87.5 %\n"
        "  wastedBytes: 12345678 bytes\n  inefficientFiles: 12\n"
        "Result:FAIL [Total:3] [Passed:2] [Failed:1] [Warn:0]\n",
        3, "87.5"),
    "hadolint": (
        {"path": "Dockerfile"},
        ["hadolint", "--format", "json", "Dockerfile"],
        json.dumps([{"code": "DL3007", "level": "warning",
                     "message": "Using latest is prone to errors",
                     "file": "Dockerfile", "line": 1},
                    {"code": "DL3002", "level": "error",
                     "message": "Last USER should not be root",
                     "file": "Dockerfile", "line": 9}]),
        2, "DL3002"),
    "tfsec": (
        {"path": "infra/"},
        ["tfsec", "infra/", "--format", "json", "--no-colour"],
        json.dumps({"results": [{
            "long_id": "aws-s3-enable-bucket-encryption",
            "rule_description": "S3 bucket should have encryption enabled",
            "severity": "HIGH", "impact": "Data at rest unencrypted",
            "resource": "aws_s3_bucket.data",
            "location": {"filename": "main.tf", "start_line": 3},
            "links": ["https://example.invalid/tfsec"]}]}),
        1, "aws-s3-enable-bucket-encryption"),
    "cloudsploit": (
        {"cloud": "aws"},
        ["cloudsploit", "scan", "--cloud", "aws"],
        "FAIL: S3 bucket policy allows public access\n"
        "WARN: IAM user without MFA\n"
        "PASS: CloudTrail enabled\n",
        2, "S3 bucket"),
    "pacu": (
        {"module": "iam__enum_users", "session": "sentinel"},
        ["pacu", "--session", "sentinel", "--exec",
         "--module", "iam__enum_users", "--module-args", ""],
        "[iam__enum_users] Enumerating users...\n"
        "Found 3 users in the account\n"
        "User admin has AdministratorAccess full access\n",
        2, "Found 3 users"),
    "aws": (
        {"service": "ec2", "operation": "describe-security-groups",
         "region": "us-east-1"},
        ["aws", "ec2", "describe-security-groups", "--output", "json",
         "--no-cli-pager", "--region", "us-east-1"],
        json.dumps({"SecurityGroups": [{
            "GroupId": "sg-123", "GroupName": "web",
            "IpPermissions": [{"FromPort": 22, "IpRanges": [
                {"CidrIp": "0.0.0.0/0"}]}]}]}),
        2, "0.0.0.0/0"),
    "gcloud": (
        {"command": "compute instances list", "project": "acme-prod-1"},
        ["gcloud", "compute", "instances", "list", "--format=json",
         "--project=acme-prod-1"],
        json.dumps([{"name": "web-1", "zone": "us-central1-a"},
                    {"name": "db-1", "zone": "us-central1-b"}]),
        3, "web-1"),
    "az": (
        {"command": "vm list"},
        ["az", "vm", "list", "--output", "json"],
        json.dumps([{"name": "web-vm", "location": "eastus"},
                    {"name": "db-vm", "location": "eastus"}]),
        3, "web-vm"),
    # ---- api ----
    "kiterunner": (
        {"target": "https://api.example.com", "wordlist": "routes.kite"},
        ["kr", "scan", "https://api.example.com", "-w", "routes.kite",
         "-x", "10",
         "--fail-status-codes", "400,401,403,404,405,429,500,502,503"],
        "GET 200 [  1234,   12,   3] https://api.example.com/api/v1/users\n"
        "POST 201 [   512,    4,   1] https://api.example.com/api/v1/login\n",
        2, "/api/v1/users"),
    "graphql-cop": (
        {"target": "https://api.example.com/graphql"},
        ["graphql-cop", "-t", "https://api.example.com/graphql"],
        "[HIGH] Introspection Enabled\n"
        "[MEDIUM] Field Suggestions Enabled\n"
        "[LOW] GraphQL IDE (GraphiQL) Enabled\n",
        3, "Introspection"),
    "clairvoyance": (
        {"target": "https://api.example.com/graphql",
         "output": "schema.json"},
        ["clairvoyance", "https://api.example.com/graphql",
         "-o", "schema.json"],
        "Starting clairvoyance...\n"
        "Recovered 42 types from field suggestions\n"
        "Schema written to schema.json\n",
        2, "42 types"),
    "jwt_tool": (
        {"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"},
        ["jwt_tool", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"],
        'Token header values:\n{"alg": "HS256", "typ": "JWT"}\n'
        'Token payload values:\n{"sub": "1", "admin": true, "exp": 1893456000}\n',
        3, "HS256"),
    "newman": (
        {"target": "https://api.example.com", "collection": "api.postman.json"},
        ["newman", "run", "api.postman.json",
         "--env-var", "baseUrl=https://api.example.com",
         "--reporters", "cli", "--color", "off"],
        "  Health check | GET https://api.example.com/health [200 OK, 1.2kB]\n"
        "  Create user | POST https://api.example.com/users [500 Error]\n"
        "  assertions: 10 assertions, 2 failed\n",
        3, "/health"),
    "zap": (
        {"target": "https://example.com"},
        ["zaproxy", "-cmd", "-quickurl", "https://example.com",
         "-quickprogress"],
        "FAIL-NEW: SQL Injection [40018] x 1\n"
        "    https://example.com/search?q=1\n"
        "WARN-NEW: Missing Anti-clickjacking Header [10020] x 3\n"
        "PASS: Session Management Response Identified [10112]\n",
        2, "SQL Injection"),
    # ---- db ----
    "nosqlmap": (
        {"target": "127.0.0.1", "port": 8080, "uri": "/login",
         "parameter": "user"},
        ["nosqlmap", "--attack", "1", "--victim", "127.0.0.1",
         "--port", "8080", "--uri", "/login", "--httpMethod", "GET",
         "--injectionParameter", "user"],
        "Testing injection on parameter user...\n"
        "Injection successful: authentication bypassed\n",
        1, "Injection successful"),
    "odat": (
        {"target": "127.0.0.1"},
        ["odat", "sidguesser", "-s", "127.0.0.1", "-p", "1521"],
        "Searching valid SIDs...\n[+] SID found: ORCL\n"
        "TNS listener version 19.0.0.0.0\n",
        2, "ORCL"),
    "redis-cli": (
        {"target": "127.0.0.1", "command": "info"},
        ["redis-cli", "-h", "127.0.0.1", "-p", "6379",
         "--no-auth-warning", "INFO"],
        "# Server\nredis_version:7.2.4\nos:Linux 6.5.0\ntcp_port:6379\n"
        "# Clients\nconnected_clients:3\nrole:master\n",
        4, "7.2.4"),
    "mysql": (
        {"target": "127.0.0.1", "username": "auditor", "query": "databases"},
        ["mysql", "-h", "127.0.0.1", "--port=3306", "-u", "auditor",
         "--batch", "--skip-column-names", "-e", "SHOW DATABASES"],
        "information_schema\nappdb\nmysql\n",
        3, "appdb"),
    "psql": (
        {"target": "127.0.0.1", "username": "auditor", "query": "version"},
        ["psql", "-h", "127.0.0.1", "-p", "5432", "-U", "auditor",
         "-d", "postgres", "-t", "-A", "-v", "ON_ERROR_STOP=1",
         "--command=SELECT version()"],
        "PostgreSQL 16.2 on x86_64-pc-linux-gnu\n",
        1, "PostgreSQL 16.2"),
    "mongosh": (
        {"target": "127.0.0.1", "query": "databases"},
        ["mongosh", "--host", "127.0.0.1", "--port", "27017", "--quiet",
         "admin", "--eval",
         "JSON.stringify(db.adminCommand('listDatabases')"
         ".databases.map(d => d.name))"],
        '["admin","config","appdb"]\n',
        1, "appdb"),
    # ---- osint2 ----
    "maigret": (
        {"username": "berlin7b"},
        ["maigret", "berlin7b", "--timeout", "10",
         "--no-color", "--no-recursion"],
        "[+] GitHub: https://github.com/berlin7b\n"
        "[+] Twitter: https://twitter.com/berlin7b\n"
        "[-] Reddit: not found\n",
        2, "GitHub"),
    "socialscan": (
        {"target": "berlin7b"},
        ["socialscan", "berlin7b", "--show-urls"],
        "GitHub: Taken - https://github.com/berlin7b\n"
        "GitLab: Available\n"
        "Twitter: Taken - https://twitter.com/berlin7b\n",
        2, "GitHub"),
    "h8mail": (
        {"email": "user@example.com"},
        ["h8mail", "-t", "user@example.com"],
        "[!] user@example.com found in breach: Collection1 (2019)\n"
        "Password hash found for user@example.com\n",
        2, "breach"),
    "spiderfoot": (
        {"target": "example.com", "modules": "sfp_dnsresolve,sfp_crt"},
        ["sf.py", "-s", "example.com", "-m", "sfp_dnsresolve,sfp_crt",
         "-o", "json", "-q"],
        json.dumps([
            {"type": "INTERNET_NAME", "data": "www.example.com"},
            {"type": "IP_ADDRESS", "data": "93.184.216.34"},
            {"type": "EMAILADDR", "data": "admin@example.com"}]),
        3, "www.example.com"),
    "recon-ng": (
        {"target": "example.com"},
        ["recon-ng", "-w", "sentinel", "-C",
         "modules load recon/domains-hosts/hackertarget; "
         "options set SOURCE example.com; run; exit"],
        "[*] Module loaded\n"
        "[*] www.example.com => 93.184.216.34\n"
        "[*] mail.example.com => 93.184.216.35\n",
        2, "www.example.com"),
    "shodan": (
        {"target": "93.184.216.34"},
        ["shodan", "host", "93.184.216.34"],
        "IP: 93.184.216.34\nOrganization: Edgecast\nCountry: United States\n"
        "Ports:\n80/tcp nginx\n443/tcp nginx\n"
        "Vulnerabilities:\nCVE-2021-44228\n",
        5, "CVE-2021-44228"),
    "censys": (
        {"target": "93.184.216.34"},
        ["censys", "view", "93.184.216.34"],
        json.dumps({"result": {
            "services": [{"port": 443, "transport_protocol": "TCP",
                          "service_name": "HTTPS"},
                         {"port": 22, "transport_protocol": "TCP",
                          "service_name": "SSH"}],
            "location": {"country": "United States", "city": "Los Angeles"},
            "labels": []}}),
        3, "443"),
    # ---- password2 ----
    "ncrack": (
        {"target": "127.0.0.1", "service": "ssh", "username": "admin",
         "passlist": "pass.txt"},
        ["ncrack", "-v", "-T", "3", "--user", "admin", "-P", "pass.txt",
         "ssh://127.0.0.1:22"],
        "Starting Ncrack 0.7\n"
        "Discovered credentials on ssh 127.0.0.1:22 'admin' 'letmein'\n",
        1, "admin"),
    "patator": (
        {"target": "127.0.0.1", "module": "ssh_login", "username": "admin",
         "passlist": "pass.txt"},
        ["patator", "ssh_login", "host=127.0.0.1", "port=22", "user=admin",
         "password=FILE0", "0=pass.txt", "-t", "4",
         "-x", "ignore:fgrep='Authentication failed'"],
        "127.0.0.1 | admin | password=letmein | success welcome\n",
        1, "Valid credential"),
    "crowbar": (
        {"target": "127.0.0.1", "service": "rdp", "username": "admin",
         "passlist": "pass.txt"},
        ["crowbar", "-b", "rdp", "-s", "127.0.0.1", "-u", "admin",
         "-C", "pass.txt", "-n", "4"],
        "2026-12-20 10:00:00 RDP: 127.0.0.1:3389 - admin:letmein SUCCESS\n",
        1, "Valid credential"),
    "cupp": (
        {"wordlist": "words.txt"},
        ["cupp", "-w", "words.txt"],
        "[*] Improving wordlist...\n"
        "[+] 15234 words generated and saved to words.txt.cupp.txt\n",
        1, "15234"),
    "mentalist": (
        {"config": "profile.mentalist"},
        ["mentalist", "profile.mentalist"],
        "Loaded config profile.mentalist\nGenerated wordlist with 4096 words\n",
        2, "Loaded"),
}


# Flag-injection attempts: each must raise ValueError in build_argv.
INJECTIONS = {
    "kubectl": [{"verb": "get", "resource": "pods", "namespace": "-A"},
                {"verb": "get", "resource": "--all-namespaces"},
                {"verb": "get", "context": "--kubeconfig=/etc/passwd"}],
    "kubeaudit": [{"path": "--help"}, {"path": "-f"}],
    "kubescape": [{"path": "--format"}, {"path": "k8s/", "framework": "bogus"}],
    "polaris": [{"path": "--dashboard"}],
    "falco": [{"path": "-c"}],
    "syft": [{"source": "--scope"}, {"source": "img; rm -rf /"}],
    "grype": [{"source": "--fail-on"}, {"source": "img|cat"}],
    "cosign": [{"image": "--key", "key": "k.pub"},
               {"image": "img:v1", "key": "--upload"}],
    "dive": [{"image": "--ci"}, {"image": "img;id"}],
    "hadolint": [{"path": "--ignore"}],
    "tfsec": [{"path": "--tfvars-file"}],
    "cloudsploit": [{"cloud": "aws", "profile": "--json"}],
    "pacu": [{"module": "iam__enum_users", "session": "--exec"}],
    "aws": [{"service": "sts", "operation": "get-caller-identity",
             "profile": "--endpoint-url"},
            {"service": "s3", "operation": "ls", "bucket": "--recursive"}],
    "gcloud": [{"command": "projects list", "project": "--format=yaml"}],
    "az": [{"command": "vm list", "subscription": "--query"}],
    "kiterunner": [{"target": "--wordlist"},
                   {"target": "ftp://example.com"},
                   {"target": "https://example.com", "wordlist": "-x"}],
    "graphql-cop": [{"target": "-t"}, {"target": "example.com/graphql"}],
    "clairvoyance": [{"target": "https://example.com/gql", "output": "-o"}],
    "jwt_tool": [{"token": "--scan"}, {"token": "not-a-jwt"},
                 {"token": "a.b.c", "wordlist": "-d"}],
    "newman": [{"target": "https://example.com", "collection": "--env-var"},
               {"target": "-x", "collection": "c.json"}],
    "zap": [{"target": "-quickurl"}, {"target": "https://example.com",
                                      "report": "-quickout"}],
    "nosqlmap": [{"target": "--victim"},
                 {"target": "127.0.0.1", "uri": "login;id"},
                 {"target": "127.0.0.1", "parameter": "--attack"}],
    "odat": [{"target": "-s"}, {"target": "127.0.0.1", "module": "utlfile"}],
    "redis-cli": [{"target": "-h"}, {"target": "127.0.0.1",
                                     "username": "--pass"}],
    "mysql": [{"target": "127.0.0.1", "username": "--password=x"},
              {"target": "-h", "username": "auditor"}],
    "psql": [{"target": "127.0.0.1", "username": "-U"},
             {"target": "127.0.0.1", "username": "auditor",
              "database": "--command=DROP"}],
    "mongosh": [{"target": "127.0.0.1", "username": "--eval"},
                {"target": "-h"}],
    "maigret": [{"username": "--timeout"}, {"username": "a b"}],
    "socialscan": [{"target": "--show-urls"}, {"target": "a@b"}],
    "h8mail": [{"email": "-t"}, {"email": "not-an-email"}],
    "spiderfoot": [{"target": "-s"},
                   {"target": "example.com", "modules": "sfp__stor_db"}],
    "recon-ng": [{"target": "example.com; modules load x"},
                 {"target": "-w"}],
    "shodan": [{"target": "--help"}, {"target": "example.com/x"}],
    "censys": [{"target": "--help"}, {"target": "a@b.com"}],
    "ncrack": [{"target": "-U", "username": "admin", "passlist": "p.txt"},
               {"target": "127.0.0.1", "username": "--pass",
                "passlist": "p.txt"}],
    "patator": [{"target": "127.0.0.1", "username": "admin",
                 "passlist": "-t"},
                {"target": "--module", "username": "admin",
                 "passlist": "p.txt"}],
    "crowbar": [{"target": "127.0.0.1", "username": "-C",
                 "passlist": "p.txt"},
                {"target": "-b", "username": "admin", "passlist": "p.txt"}],
    "cupp": [{"wordlist": "-i"}],
    "mentalist": [{"config": "--help"}, {"config": "evil.sh"}],
}

EXPECTED_NETWORK = {
    "kubectl": True, "kubeaudit": False, "kubescape": False,
    "polaris": False, "falco": False, "syft": False, "grype": False,
    "cosign": False, "dive": False, "hadolint": False, "tfsec": False,
    "cloudsploit": True, "pacu": True, "aws": True, "gcloud": True,
    "az": True,
    "kiterunner": True, "graphql-cop": True, "clairvoyance": True,
    "jwt_tool": False, "newman": True, "zap": True,
    "nosqlmap": True, "odat": True, "redis-cli": True, "mysql": True,
    "psql": True, "mongosh": True,
    "maigret": True, "socialscan": True, "h8mail": True,
    "spiderfoot": True, "recon-ng": True, "shodan": True, "censys": True,
    "ncrack": True, "patator": True, "crowbar": True, "cupp": False,
    "mentalist": False,
}

# Network tools with no host target_param by design: cloud-account/cluster
# tools (operator's own credentials) and username/email subject tools.
_NO_HOST_TARGET = {"kubectl", "cloudsploit", "pacu", "aws", "gcloud", "az",
                   "maigret", "socialscan", "h8mail"}

GARBAGE = "\x00\xff {{{ ]]] not json at all\n-*- ???\n" + "x" * 5000


def test_pack_counts_and_coverage():
    assert len(CLOUD_NATIVE_ADAPTER_CLASSES) == 16
    assert len(API_ADAPTER_CLASSES) == 6
    assert len(DB_ADAPTER_CLASSES) == 6
    assert len(OSINT_IDENTITY_ADAPTER_CLASSES) == 7
    assert len(PASSWORD_AUTH_ADAPTER_CLASSES) == 5
    assert len(ALL_CLASSES) == 40
    assert len(BY_NAME) == len(ALL_CLASSES), "duplicate tool names"
    assert set(CASES) == set(BY_NAME), "every adapter needs a contract case"
    assert set(INJECTIONS) == set(BY_NAME)
    assert set(EXPECTED_NETWORK) == set(BY_NAME)


@pytest.mark.parametrize("cls", ALL_CLASSES, ids=lambda c: c.spec.name)
def test_spec_sanity(cls):
    spec = cls.spec
    assert spec.kind == "external"
    assert spec.binary
    assert spec.category in {"cloud", "api", "database", "osint", "password"}
    assert spec.network is EXPECTED_NETWORK[spec.name]
    param_names = [p.name for p in spec.params]
    assert len(param_names) == len(set(param_names))
    if spec.target_param:
        assert spec.target_param in param_names
    if spec.network and spec.name not in _NO_HOST_TARGET:
        assert spec.target_param, "network host tools must be scope-gatable"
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


# ---- read-only allowlist enforcement (destructive verbs rejected) ----

@pytest.mark.parametrize("verb", ["delete", "apply", "exec", "edit",
                                  "patch", "create", "scale", "rollout",
                                  "port-forward", "cp", "drain", "cordon",
                                  "replace", "run", "expose", "annotate",
                                  "label", "taint", "proxy", "attach"])
def test_kubectl_destructive_verbs_rejected(verb):
    with pytest.raises(ValueError):
        BY_NAME["kubectl"]().build_argv({"verb": verb, "resource": "pods"})


@pytest.mark.parametrize("resource", ["secrets", "configmaps", "--all",
                                      "pods/exec"])
def test_kubectl_sensitive_resources_rejected(resource):
    with pytest.raises(ValueError):
        BY_NAME["kubectl"]().build_argv({"verb": "get", "resource": resource})


def test_kubectl_read_only_forms():
    k = BY_NAME["kubectl"]()
    assert k.build_argv({"verb": "version"}) == ["kubectl", "version",
                                                 "-o", "json"]
    assert k.build_argv({"verb": "auth-can-i", "action": "list",
                         "resource": "pods", "namespace": "prod"}) == \
        ["kubectl", "auth", "can-i", "list", "pods", "-n", "prod"]
    with pytest.raises(ValueError):  # can-i delete is not read-only
        k.build_argv({"verb": "auth-can-i", "action": "delete",
                      "resource": "pods"})
    assert k.build_argv({"verb": "describe", "resource": "deployments",
                         "name": "web"}) == \
        ["kubectl", "describe", "deployments/web"]


@pytest.mark.parametrize("service,operation", [
    ("ec2", "terminate-instances"), ("ec2", "run-instances"),
    ("s3", "rm"), ("s3", "cp"), ("s3", "mb"), ("iam", "create-user"),
    ("iam", "attach-user-policy"), ("lambda", "delete-function"),
    ("rds", "delete-db-instance"), ("sts", "assume-role"),
    ("secretsmanager", "get-secret-value"), ("kms", "schedule-key-deletion"),
    ("cloudformation", "delete-stack"), ("ec2", "describe-instances;id"),
])
def test_aws_destructive_operations_rejected(service, operation):
    with pytest.raises(ValueError):
        BY_NAME["aws"]().build_argv({"service": service,
                                    "operation": operation})


@pytest.mark.parametrize("command", [
    "compute instances delete", "projects delete", "iam roles create",
    "storage buckets delete", "sql instances delete", "auth revoke",
    "container clusters delete", "compute instances list --format=yaml",
])
def test_gcloud_destructive_commands_rejected(command):
    with pytest.raises(ValueError):
        BY_NAME["gcloud"]().build_argv({"command": command})


@pytest.mark.parametrize("command", [
    "vm delete", "group delete", "aks delete", "role assignment create",
    "storage account delete", "account set", "keyvault secret show",
])
def test_az_destructive_commands_rejected(command):
    with pytest.raises(ValueError):
        BY_NAME["az"]().build_argv({"command": command})


@pytest.mark.parametrize("module", [
    "iam__privesc_scan", "ec2__startup_shell_script", "s3__download_bucket",
    "lambda__backdoor_new_users", "iam__backdoor_users_keys",
    "organizations__leave", "detection__enum_services",
])
def test_pacu_non_read_modules_rejected(module):
    with pytest.raises(ValueError):
        BY_NAME["pacu"]().build_argv({"module": module})


@pytest.mark.parametrize("name,params", [
    ("redis-cli", {"target": "127.0.0.1", "command": "flushall"}),
    ("redis-cli", {"target": "127.0.0.1", "command": "set"}),
    ("redis-cli", {"target": "127.0.0.1", "command": "config-set"}),
    ("redis-cli", {"target": "127.0.0.1", "command": "config-get",
                   "config_key": "dir"}),
    ("mysql", {"target": "127.0.0.1", "username": "a",
               "query": "drop-table"}),
    ("mysql", {"target": "127.0.0.1", "username": "a",
               "query": "SELECT * FROM users; DROP TABLE users"}),
    ("psql", {"target": "127.0.0.1", "username": "a", "query": "copy"}),
    ("psql", {"target": "127.0.0.1", "username": "a",
              "query": "DELETE FROM users"}),
    ("mongosh", {"target": "127.0.0.1", "query": "drop-database"}),
    ("mongosh", {"target": "127.0.0.1",
                 "query": "db.dropDatabase()"}),
    ("odat", {"target": "127.0.0.1", "module": "passwordguesser"}),
    ("spiderfoot", {"target": "example.com", "modules": "sfp_portscan_tcp"}),
    ("recon-ng", {"target": "example.com",
                  "module": "exploitation/injection/xpath"}),
    ("cosign", {"image": "img:v1"}),  # no key/identity: refuse to guess
    ("cosign", {"image": "img:v1", "certificate_identity": "a@b.com"}),
])
def test_other_allowlists_rejected(name, params):
    with pytest.raises(ValueError):
        BY_NAME[name]().build_argv(dict(params))


def test_caps_are_enforced():
    kr = BY_NAME["kiterunner"]()
    argv = kr.build_argv({"target": "https://127.0.0.1",
                          "concurrency": 9999})
    assert argv[argv.index("-x") + 1] == "50"
    patator = BY_NAME["patator"]()
    argv = patator.build_argv({"target": "127.0.0.1", "username": "a",
                               "passlist": "p.txt", "threads": 9999})
    assert argv[argv.index("-t") + 1] == "16"
    maigret = BY_NAME["maigret"]()
    argv = maigret.build_argv({"username": "x", "timeout": 9999})
    assert argv[argv.index("--timeout") + 1] == "60"


# ---- scope gating + fake-binary end-to-end (localhost only) ----

def _fake_binary(tmp_path, name, fixture):
    script = tmp_path / name
    script.write_text("#!/bin/sh\ncat <<'SENTINEL_EOF'\n" + fixture +
                      "\nSENTINEL_EOF\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    return script


@pytest.mark.parametrize("name", ["kubectl", "zap", "redis-cli", "maigret"])
def test_fake_binary_e2e(name, tmp_path, monkeypatch):
    from sentinel.core.context import ExecutionContext
    from sentinel.core.scope import Scope

    params, _, fixture, min_findings, needle = CASES[name]
    adapter = BY_NAME[name]()
    _fake_binary(tmp_path, adapter.spec.binary, fixture)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    ctx = ExecutionContext(scope=Scope(allow_localhost=True,
                                       domains=["example.com",
                                                "*.example.com"]),
                           timeout=10)
    result = adapter.execute(ctx, dict(params))
    assert result.ok, result.error
    assert result.metadata["argv"][0] == adapter.spec.binary
    assert len(result.findings) >= min_findings
    haystack = " ".join(f.title + " " + f.evidence for f in result.findings)
    assert needle.lower() in haystack.lower()


def test_scope_gate_refuses_out_of_scope_and_allows_localhost(
        tmp_path, monkeypatch):
    from sentinel.core.context import ExecutionContext
    from sentinel.core.registry import Registry
    from sentinel.core.scope import Scope

    # zap target is out of scope: registry must refuse before executing,
    # even though a (fake) zaproxy binary exists on PATH.
    _fake_binary(tmp_path, "zaproxy", CASES["zap"][2])
    _fake_binary(tmp_path, "redis-cli", CASES["redis-cli"][2])
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    registry = Registry()
    registry.register(BY_NAME["zap"]())
    registry.register(BY_NAME["redis-cli"]())
    ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)

    refused = registry.run_tool("zap", ctx,
                                {"target": "https://not-in-scope.example.org"})
    assert not refused.ok
    assert "out of scope" in (refused.error or "")

    allowed = registry.run_tool("redis-cli", ctx,
                                {"target": "127.0.0.1", "command": "info"})
    assert allowed.ok, allowed.error
    assert len(allowed.findings) >= CASES["redis-cli"][3]


def test_db_credentials_redacted_in_metadata(tmp_path, monkeypatch):
    from sentinel.core.context import ExecutionContext
    from sentinel.core.scope import Scope

    secret = "s3cr3t-value-123"
    checks = [
        ("redis-cli", {"target": "127.0.0.1", "command": "ping",
                       "password": secret}, "PONG\n"),
        ("mysql", {"target": "127.0.0.1", "username": "auditor",
                   "password": secret, "query": "version"}, "8.0.36\n"),
        ("mongosh", {"target": "127.0.0.1", "username": "auditor",
                     "password": secret, "query": "ping"}, '{"ok":1}\n'),
    ]
    for name, params, fixture in checks:
        adapter = BY_NAME[name]()
        _fake_binary(tmp_path, adapter.spec.binary, fixture)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    ctx = ExecutionContext(scope=Scope(allow_localhost=True), timeout=10)
    for name, params, _ in checks:
        result = BY_NAME[name]().execute(ctx, dict(params))
        assert result.ok, (name, result.error)
        assert secret not in json.dumps(result.metadata), name
        assert "***" in json.dumps(result.metadata), name
