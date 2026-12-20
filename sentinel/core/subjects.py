"""Generalized authorization subjects.

Every tool declares the authorization subject(s) it acts on -- a domain,
IP, CIDR, URL, cloud account/project, organization, username, email,
repository, API endpoint, interface, or local artifact -- and the
policy gate checks the concrete subject value from the call parameters
against the engagement scope before execution. There is no unscoped
external execution and no silent fallback: a tool whose subject cannot
be identified, or whose subject is not declared in the engagement, is
denied.

Assignments for the 222 bundled tools live in
:data:`SUBJECT_ASSIGNMENTS` (tool name -> tuple of
``(params, types, inline)`` bindings; see
:class:`sentinel.core.models.SubjectBinding`). ``Registry.register``
copies the assignment onto the tool spec, so ``spec.subjects`` /
``spec.subject_types`` is the metadata every pathway reads. Plugin and
custom tools may declare ``subjects=`` on their ``ToolSpec`` directly;
when they do not, the only derivation is from explicit spec fields --
a network tool with a ``target_param`` acts on that host subject, an
offline builtin analyzes an inline artifact -- and anything else
(external/network with no identifiable subject) fails closed.

``inline`` bindings are operator-supplied artifact values analyzed
offline (a hash, a JWT, password, headers): the value itself is the
artifact, no engagement declaration is required, and the value is
redacted from decisions/audit. Every non-inline subject -- including
local files and interfaces -- must be declared in the engagement.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from sentinel.core.models import SUBJECT_TYPES, SubjectBinding
from sentinel.core.scope import SUBJECT_FIELDS

__all__ = [
    "SUBJECT_TYPES",
    "SUBJECT_ASSIGNMENTS",
    "AuthorizationSubject",
    "SubjectCheck",
    "resolve_subject_bindings",
    "extract_subjects",
    "check_subjects",
    "apply_subject_assignments",
    "tools_missing_subjects",
    "subject_report",
    "render_subject_report",
]

_HOST_TYPES = ("domain", "ip", "cidr", "url")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Parameter names whose values must never reach audit/decision output.
_SENSITIVE_PARAMS = frozenset({
    "token", "password", "passwd", "hash", "secret", "headers",
    "api_key", "passphrase",
})

# tool -> ((params, types, inline), ...) for every bundled tool.
# Generated from the registry and reviewed per tool; the report in
# docs/AUTHORIZATION-SUBJECTS.md is rendered from this table.
SUBJECT_ASSIGNMENTS: dict[str, tuple] = {
    'adb': ((('local_artifact',), ('local_artifact',), False),),
    'aide': ((('config',), ('local_artifact',), False),),
    'aircrack-ng': ((('capture_file',), ('local_artifact',), False),),
    'aireplay-ng': ((('interface',), ('interface',), False),),
    'airodump-ng': ((('interface',), ('interface',), False),),
    'amass': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'api_endpoint_discovery': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'apkleaks': ((('file',), ('local_artifact',), False),),
    'apktool': ((('file',), ('local_artifact',), False),),
    'arjun': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'autopsy': ((('local_artifact',), ('local_artifact',), False),),
    'aws': ((('cloud_account', 'profile'), ('cloud_account',), False),),
    'az': ((('subscription', 'cloud_account'), ('cloud_account', 'organization'), False),),
    'bandit': ((('path',), ('local_artifact',), False),),
    'banner_grabber': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'bettercap': ((('interface',), ('interface',), False),),
    'bimi_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'binwalk': ((('file',), ('local_artifact',), False),),
    'bloodhound-python': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'bulk-extractor': ((('file',), ('local_artifact',), False),),
    'burp': ((('api_base',), ('api_endpoint', 'url', 'ip'), False),),
    'caa_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'cache_poisoning_probe': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'censys': ((('target',), ('ip', 'domain', 'cidr'), False),),
    'certipy': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'chainsaw': ((('file',), ('local_artifact',), False),),
    'checkov': ((('path',), ('local_artifact',), False),),
    'checksec': ((('file',), ('local_artifact',), False),),
    'ciphey': ((('file',), ('local_artifact',), False),),
    'clair': ((('image',), ('repository',), False),),
    'clairvoyance': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'clickjacking_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'cloudsploit': ((('cloud_account', 'profile'), ('cloud_account', 'organization'), False),),
    'cookie_audit': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'cors_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'cosign': ((('image',), ('repository',), False),),
    'crowbar': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'csp_evaluator': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'cupp': ((('wordlist',), ('local_artifact',), False),),
    'dalfox': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'ddrescue': ((('file',), ('local_artifact',), False),),
    'dig': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'directory_discovery': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'directory_listing_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'dirsearch': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'dive': ((('image',), ('repository',), False),),
    'dns_records': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'dns_zone_transfer_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'dnsenum': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'dnssec_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'docker-bench-security': ((('local_artifact',), ('local_artifact',), False),),
    'dockle': ((('image',), ('repository',), False),),
    'email_auth_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'email_header_analyzer': ((('headers',), ('local_artifact',), True),),
    'enum4linux-ng': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'evil-winrm': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'exiftool': ((('file',), ('local_artifact',), False),),
    'exposed_files_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'falco': ((('path',), ('local_artifact',), False),),
    'featherduster': ((('file',), ('local_artifact',), False),),
    'feroxbuster': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'ffuf': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'fierce': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'fls': ((('file',), ('local_artifact',), False),),
    'foremost': ((('file',), ('local_artifact',), False),),
    'frida': ((('device',), ('interface',), False),),
    'gau': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'gcloud': ((('project', 'cloud_project'), ('cloud_project', 'organization'), False),),
    'gdb': ((('file',), ('local_artifact',), False),),
    'gitleaks': ((('path',), ('local_artifact',), False),),
    'gobuster': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'graphql-cop': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'graphql_introspection_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'grpc_reflection_probe': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'grype': ((('source',), ('local_artifact', 'repository'), False),),
    'h8mail': ((('email',), ('email',), False),),
    'hadolint': ((('path',), ('local_artifact',), False),),
    'hash-identifier': ((('hash',), ('local_artifact',), True),),
    'hash_identifier': ((('hash',), ('local_artifact',), True),),
    'hashcat': ((('file',), ('local_artifact',), False),),
    'hashdeep': ((('path',), ('local_artifact',), False),),
    'hayabusa': ((('file',), ('local_artifact',), False),),
    'hcxdumptool': ((('interface',), ('interface',), False),),
    'holehe': ((('email',), ('email',), False),),
    'hping3': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'hsts_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'http_method_tampering_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'http_methods_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'http_probe': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'httpx': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'hydra': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'icat': ((('file',), ('local_artifact',), False),),
    'ike-scan': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'impacket-getnpusers': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'impacket-getuserspns': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'impacket-psexec': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'impacket-secretsdump': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'impacket-smbexec': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'impacket-wmiexec': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'inspec': ((('path',), ('local_artifact',), False),),
    'ip_intel_offline': ((('ip',), ('local_artifact',), True),),
    'jadx': ((('file',), ('local_artifact',), False),),
    'john': ((('file',), ('local_artifact',), False),),
    'jpeginfo': ((('file',), ('local_artifact',), False),),
    'jwt_analyzer': ((('token',), ('local_artifact',), True),),
    'jwt_tool': ((('token',), ('local_artifact',), True),),
    'jwt_weakness_check': ((('token',), ('local_artifact',), True),),
    'katana': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'kerbrute': ((('target',), ('domain', 'ip', 'cidr', 'url'), False), (('domain',), ('domain', 'organization'), False),),
    'kismet': ((('interface',), ('interface',), False),),
    'kiterunner': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'kube-bench': ((('local_artifact',), ('local_artifact',), False),),
    'kube-hunter': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'kubeaudit': ((('path',), ('local_artifact',), False),),
    'kubectl': ((('context', 'cloud_project'), ('cloud_project', 'organization'), False),),
    'kubescape': ((('path',), ('local_artifact',), False),),
    'ldap_anonymous_bind_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'ldapsearch': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'log2timeline': ((('file',), ('local_artifact',), False),),
    'lynis': ((('local_artifact',), ('local_artifact',), False),),
    'maigret': ((('username',), ('username',), False),),
    'masscan': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'medusa': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'mentalist': ((('config',), ('local_artifact',), False),),
    'mixed_content_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'mmls': ((('file',), ('local_artifact',), False),),
    'mobsfscan': ((('file',), ('local_artifact',), False),),
    'mongosh': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'mta_sts_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'mysql': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'ncrack': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'netcat': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'netexec': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'newman': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False), (('collection',), ('local_artifact',), False),),
    'nikto': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'nmap': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'nosqlmap': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'ntp_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'nuclei': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'objdump': ((('file',), ('local_artifact',), False),),
    'objection': ((('package',), ('local_artifact',), False),),
    'odat': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'onesixtyone': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'open_redirect_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'openscap': ((('path',), ('local_artifact',), False),),
    'osv-scanner': ((('path',), ('local_artifact',), False),),
    'outguess': ((('file',), ('local_artifact',), False),),
    'pacu': ((('cloud_account', 'profile'), ('cloud_account',), False),),
    'password_strength': ((('password',), ('local_artifact',), True),),
    'patator': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'photorec': ((('file',), ('local_artifact',), False),),
    'ping': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'pngcheck': ((('file',), ('local_artifact',), False),),
    'polaris': ((('path',), ('local_artifact',), False),),
    'prowler': ((('cloud_account', 'profile'), ('cloud_account', 'organization'), False),),
    'psql': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'radare2': ((('file',), ('local_artifact',), False),),
    'rate_limit_probe': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'reaver': ((('interface',), ('interface',), False),),
    'recon-ng': ((('target',), ('domain', 'ip', 'url', 'organization'), False),),
    'redis-cli': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'regripper': ((('file',), ('local_artifact',), False),),
    'reverse_dns': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'robots_sitemap': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'rpcclient': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'rustscan': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'scalpel': ((('file',), ('local_artifact',), False),),
    'scoutsuite': ((('cloud_account', 'profile'), ('cloud_account', 'organization'), False),),
    'security_headers_audit': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'semgrep': ((('path',), ('local_artifact',), False),),
    'session_cookie_entropy': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'sherlock': ((('username',), ('username',), False),),
    'shodan': ((('target',), ('ip', 'domain', 'cidr'), False),),
    'smb_signing_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'smbclient': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'smbmap': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'snmp_community_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'snmpwalk': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'snow': ((('file',), ('local_artifact',), False),),
    'socialscan': ((('target',), ('username', 'email'), False),),
    'spiderfoot': ((('target',), ('domain', 'ip', 'url', 'organization', 'email', 'username'), False),),
    'sqlmap': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'sri_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'ssh-audit': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'sslscan': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'sslyze': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'steghide': ((('file',), ('local_artifact',), False),),
    'stegseek': ((('file',), ('local_artifact',), False),),
    'strings': ((('file',), ('local_artifact',), False),),
    'subdomain_enum': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'subdomain_takeover_check': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'subfinder': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'syft': ((('source',), ('local_artifact', 'repository'), False),),
    'tcp_port_scan': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'tcpdump': ((('interface',), ('interface',), False),),
    'terrascan': ((('path',), ('local_artifact',), False),),
    'testdisk': ((('file',), ('local_artifact',), False),),
    'testssl': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'tfsec': ((('path',), ('local_artifact',), False),),
    'theharvester': ((('domain',), ('domain', 'organization'), False),),
    'tls_inspect': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'tls_rpt_check': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'traceroute': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'tripwire': ((('config',), ('local_artifact',), False),),
    'trivy': ((('path',), ('local_artifact', 'repository'), False),),
    'tshark': ((('interface',), ('interface',), False),),
    'upnp_discovery': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'url_analyzer': ((('url',), ('local_artifact',), True),),
    'velociraptor': ((('local_artifact',), ('local_artifact',), False),),
    'volatility3': ((('file',), ('local_artifact',), False),),
    'wafw00f': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'wapiti': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'waybackurls': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'websocket_probe': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'whois': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'wifite': ((('interface',), ('interface',), False),),
    'wpscan': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'yara': ((('file',), ('local_artifact',), False),),
    'zap': ((('target',), ('url', 'api_endpoint', 'domain', 'ip', 'cidr'), False),),
    'zgrab2': ((('target_file',), ('local_artifact',), False),),
    'zmap': ((('target',), ('domain', 'ip', 'cidr', 'url'), False),),
    'zsteg': ((('file',), ('local_artifact',), False),),
}


@dataclass(frozen=True)
class AuthorizationSubject:
    """One concrete subject extracted from a tool call."""

    type: str           # classified subject type (first matching type)
    types: tuple        # all types the binding allows
    param: str          # parameter the value came from
    value: str
    inline: bool = False

    @property
    def sensitive(self) -> bool:
        return self.inline or self.param.lower() in _SENSITIVE_PARAMS

    @property
    def display_value(self) -> str:
        return "***" if self.sensitive else self.value

    def to_dict(self) -> dict:
        return {"type": self.type, "types": list(self.types),
                "param": self.param, "value": self.display_value,
                "inline": self.inline}


@dataclass(frozen=True)
class SubjectCheck:
    """Outcome of checking a tool call's subjects against engagement."""

    allowed: bool
    reason: str
    subjects: tuple = ()          # tuple[AuthorizationSubject, ...]
    bindings: tuple = ()          # tuple[SubjectBinding, ...]
    declared: bool = True         # False: no subject definition at all
    inline_only: bool = False     # all subjects are inline artifacts
    failing: object = None        # AuthorizationSubject that was denied


def _spec_field(spec, name, default=None):
    if spec is None:
        return default
    if isinstance(spec, dict):
        return spec.get(name, default)
    return getattr(spec, name, default)


def apply_subject_assignments(spec) -> tuple:
    """Copy the bundled assignment onto ``spec`` if it declares none.

    Returns the spec's bindings. Idempotent; specs that declare their
    own subjects (plugins) are left untouched.
    """
    existing = _spec_field(spec, "subjects", ()) or ()
    if existing:
        return tuple(SubjectBinding.coerce(s) for s in existing)
    name = str(_spec_field(spec, "name", "") or "")
    assigned = SUBJECT_ASSIGNMENTS.get(name)
    if not assigned:
        return ()
    bindings = tuple(SubjectBinding.coerce(b) for b in assigned)
    if not _assignment_applies(spec, bindings):
        return ()
    try:
        spec.subjects = bindings
    except Exception:
        pass  # dict/frozen spec: resolution still finds the table entry
    return bindings


_SUBJECT_ONLY_PARAMS = frozenset({
    "cloud_account", "cloud_project", "local_artifact", "profile"})


def _assignment_applies(spec, bindings) -> bool:
    """True if the bundled assignment matches this spec's shape.

    A same-named custom/fake spec whose parameters cannot carry the
    assigned subject (e.g. a stub ``burp`` with a plain ``target``
    param instead of ``api_base``) is not the bundled tool; it falls
    through to derivation from its own declared fields.
    """
    declared_params = {str(getattr(param, "name", param))
                       for param in (_spec_field(spec, "params", None)
                                     or [])}
    if _spec_field(spec, "target_param", None):
        declared_params.add(str(_spec_field(spec, "target_param")))
    for binding in bindings:
        if not any(param in declared_params
                   or param in _SUBJECT_ONLY_PARAMS
                   for param in binding.params):
            return False
    return True


def resolve_subject_bindings(spec) -> tuple:
    """Subject bindings for a spec: declared, assigned, or derived.

    Derivation is only from explicit spec fields (see module docstring)
    and never invents a subject for an external/network tool that has
    no target parameter -- that case returns ``()`` and fails closed.
    """
    declared = _spec_field(spec, "subjects", ()) or ()
    if declared:
        return tuple(SubjectBinding.coerce(s) for s in declared)
    name = str(_spec_field(spec, "name", "") or "")
    assigned = SUBJECT_ASSIGNMENTS.get(name)
    if assigned:
        bindings = tuple(SubjectBinding.coerce(b) for b in assigned)
        if _assignment_applies(spec, bindings):
            return bindings
    network = bool(_spec_field(spec, "network", False))
    kind = str(_spec_field(spec, "kind", "") or "")
    target_param = _spec_field(spec, "target_param", None)
    if network and target_param:
        return (SubjectBinding(params=(str(target_param),),
                               types=_HOST_TYPES),)
    if not network and kind == "builtin":
        param = str(target_param) if target_param else "local_artifact"
        return (SubjectBinding(params=(param,),
                               types=("local_artifact",), inline=True),)
    return ()


def _classify(value: str, types: tuple) -> str:
    """Best subject type for ``value`` among the binding's ``types``."""
    text = value.strip()
    if len(types) == 1:
        return types[0]
    lowered = text.lower()
    if "email" in types and _EMAIL_RE.match(text):
        return "email"
    if "url" in types or "api_endpoint" in types:
        if "://" in text:
            return "url" if "url" in types else "api_endpoint"
    host = text.split("/", 1)[0].strip("[]")
    if "/" in text and "cidr" in types:
        try:
            ipaddress.ip_network(text, strict=False)
            return "cidr"
        except ValueError:
            pass
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host.count(":") == 1:
            name, _, port = host.rpartition(":")
            if port.isdigit():
                try:
                    ip = ipaddress.ip_address(name)
                except ValueError:
                    ip = None
    if ip is not None and "ip" in types:
        return "ip"
    if "domain" in types and "." in host and " " not in host \
            and "@" not in host:
        return "domain"
    if "local_artifact" in types and (
            text.startswith(("/", "./", "../", "~")) or "/" in text):
        return "local_artifact"
    # Ambiguous bare identifier: try types in declared order at check
    # time; the first type is the reported classification.
    return types[0]


def extract_subjects(spec, params: dict):
    """Extract concrete subjects; returns (subjects, error_or_None).

    A binding whose parameters are all missing/empty is an error --
    the subject is unidentified, so execution cannot be authorized.
    """
    bindings = resolve_subject_bindings(spec)
    if not bindings:
        return (), None
    subjects = []
    for binding in bindings:
        value = None
        used_param = binding.params[0] if binding.params else ""
        for param in binding.params:
            raw = (params or {}).get(param)
            if raw is not None and str(raw).strip():
                value = str(raw).strip()
                used_param = param
                break
        if value is None:
            if binding.inline and str(
                    _spec_field(spec, "kind", "") or "") == "builtin":
                # Offline builtin with no artifact supplied: nothing
                # external is acted on; param validation owns the rest.
                continue
            needed = " or ".join(binding.params) or "(subject)"
            return tuple(subjects), (
                f"missing authorization subject: {needed} "
                f"({'/'.join(binding.types)}) must be supplied and "
                f"declared in the engagement scope")
        subjects.append(AuthorizationSubject(
            type=_classify(value, binding.types), types=binding.types,
            param=used_param, value=value, inline=binding.inline))
    return tuple(subjects), None


def _types_to_try(subject: AuthorizationSubject) -> tuple:
    """Types to check for a classified subject.

    Unambiguous values are checked only as what they are: a CIDR
    range must fit a declared CIDR (its base address being in scope
    is not enough), an email is not a username, a URL is not a bare
    domain. Ambiguous bare identifiers may match any declared type
    the binding allows (cloud profile name vs organization, local
    path vs image repository, domain vs organization name).
    """
    classified = subject.type
    if classified in ("cidr", "email", "ip"):
        return (classified,)
    if classified in ("url", "api_endpoint"):
        return tuple(t for t in ("url", "api_endpoint")
                     if t in subject.types)
    if classified == "domain":
        return tuple(t for t in ("domain", "organization")
                     if t in subject.types)
    return subject.types


def _scope_allows_subject(scope, subject: AuthorizationSubject) -> bool:
    allows_subject = getattr(scope, "allows_subject", None)
    if callable(allows_subject):
        for subject_type in _types_to_try(subject):
            try:
                if allows_subject(subject_type, subject.value) is True:
                    return True
            except Exception:
                return False
        return False
    # Legacy scope objects (allows/require only) can only authorize
    # host subjects; anything else fails closed.
    if set(subject.types) <= {"domain", "ip", "cidr", "url",
                               "api_endpoint"}:
        allows = getattr(scope, "allows", None)
        if callable(allows):
            try:
                return allows(subject.value) is True
            except Exception:
                return False
        require = getattr(scope, "require", None)
        if callable(require):
            try:
                require(subject.value)
                return True
            except Exception:
                return False
    return False


def check_subjects(scope, spec, params: dict) -> SubjectCheck:
    """Check every subject of a tool call against the engagement.

    Never raises. ``scope=None`` denies every non-inline subject.
    """
    name = str(_spec_field(spec, "name", "") or "")
    try:
        bindings = resolve_subject_bindings(spec)
    except Exception as exc:
        return SubjectCheck(
            allowed=False, declared=False,
            reason=f"invalid authorization subject definition for "
                   f"{name}: {type(exc).__name__}: denied")
    if not bindings:
        return SubjectCheck(
            allowed=False, declared=False,
            reason=f"no authorization subject defined for tool {name}: "
                   f"denied (unscoped execution is not permitted)")
    for binding in bindings:
        unknown = [t for t in binding.types if t not in SUBJECT_TYPES]
        if unknown or not binding.types:
            return SubjectCheck(
                allowed=False, bindings=bindings,
                reason=f"invalid authorization subject type "
                       f"{unknown or '(none)'} for tool {name}: denied")
        if binding.inline and bool(_spec_field(spec, "network", False)):
            return SubjectCheck(
                allowed=False, bindings=bindings,
                reason=f"inline subject on network tool {name}: denied")

    subjects, error = extract_subjects(spec, params)
    if error is not None:
        return SubjectCheck(allowed=False, reason=error,
                            subjects=subjects, bindings=bindings)
    inline_only = bool(subjects) and all(s.inline for s in subjects)
    for subject in subjects:
        if subject.inline:
            continue  # operator-supplied artifact, analyzed offline
        if scope is None:
            return SubjectCheck(
                allowed=False, subjects=subjects, bindings=bindings,
                failing=subject,
                reason=f"out of scope: {subject.type} subject "
                       f"{subject.display_value!r} (no engagement "
                       f"scope configured)")
        if not _scope_allows_subject(scope, subject):
            field_name = SUBJECT_FIELDS.get(subject.type, subject.type)
            return SubjectCheck(
                allowed=False, subjects=subjects, bindings=bindings,
                failing=subject,
                reason=f"out of scope: {subject.type} subject "
                       f"{subject.display_value!r} is not declared in "
                       f"the engagement ({field_name})")
    return SubjectCheck(allowed=True, reason="subjects authorized",
                        subjects=subjects, bindings=bindings,
                        inline_only=inline_only)


# -- report / check ---------------------------------------------------------


def _registry_specs(registry) -> list:
    specs = []
    adapters = registry.all() if hasattr(registry, "all") else registry
    for adapter in adapters or []:
        specs.append(getattr(adapter, "spec", adapter))
    return specs


def tools_missing_subjects(registry) -> list:
    """Names of registered tools with no subject definition (target: [])."""
    missing = []
    for spec in _registry_specs(registry):
        if not resolve_subject_bindings(spec):
            missing.append(str(_spec_field(spec, "name", "") or "?"))
    return sorted(missing)


def subject_report(registry) -> dict:
    """Structured per-tool subject report for ``registry``."""
    tools = []
    for spec in _registry_specs(registry):
        bindings = resolve_subject_bindings(spec)
        tools.append({
            "name": str(_spec_field(spec, "name", "") or ""),
            "kind": str(_spec_field(spec, "kind", "") or ""),
            "category": str(_spec_field(spec, "category", "") or ""),
            "network": bool(_spec_field(spec, "network", False)),
            "target_param": _spec_field(spec, "target_param", None),
            "subjects": [b.to_dict() for b in bindings],
            "subject_types": sorted({t for b in bindings
                                     for t in b.types}),
        })
    tools.sort(key=lambda t: t["name"])
    missing = [t["name"] for t in tools if not t["subjects"]]
    by_type: dict[str, int] = {}
    for tool in tools:
        for subject_type in tool["subject_types"]:
            by_type[subject_type] = by_type.get(subject_type, 0) + 1
    return {"total_tools": len(tools), "missing_subjects": missing,
            "tools_by_subject_type": dict(sorted(by_type.items())),
            "tools": tools}


def render_subject_report(registry) -> str:
    """Markdown authorization-subject report (docs/AUTHORIZATION-SUBJECTS.md)."""
    report = subject_report(registry)
    lines = [
        "# Authorization subjects",
        "",
        "Every SENTINEL tool declares the authorization subject(s) it "
        "acts on. The policy gate extracts the concrete subject value "
        "from the call parameters and checks it against the engagement "
        "scope before execution; a missing or undeclared subject is "
        "denied. There is no unscoped external execution and no silent "
        "fallback to another subject type or field.",
        "",
        f"- Tools registered: {report['total_tools']}",
        f"- Tools without a subject definition: "
        f"{len(report['missing_subjects'])}"
        + (f" ({', '.join(report['missing_subjects'])})"
           if report["missing_subjects"] else ""),
        "",
        "## Engagement scope fields",
        "",
        "| Subject type | Scope field | Matching |",
        "|---|---|---|",
        "| domain | `domains` | exact or `*.apex` wildcard |",
        "| ip | `ips` / `cidrs` | exact IP, or inside a declared CIDR |",
        "| cidr | `cidrs` | range must fit inside a declared CIDR |",
        "| url | `urls` (+ `domains`) | host in scope, or under a "
        "declared URL prefix |",
        "| api_endpoint | `api_endpoints` / `urls` (+ `domains`) | "
        "host in scope, or under a declared endpoint prefix |",
        "| cloud_account | `cloud_accounts` | exact account/subscription "
        "id or credential profile name |",
        "| cloud_project | `cloud_projects` | exact project id or "
        "kubectl context name |",
        "| organization | `organizations` | exact organization name/id |",
        "| username | `usernames` | exact username |",
        "| email | `emails` (+ `domains`) | exact email, or its domain "
        "is in scope |",
        "| repository | `repositories` | exact repo/image reference; a "
        "declared entry ending in `/` is a prefix |",
        "| interface | `interfaces` | exact interface/device name |",
        "| local_artifact | `local_artifacts` | exact artifact id, or a "
        "path equal to / inside a declared path (resolved, so `..` "
        "and symlinks cannot escape) |",
        "",
        "Legacy scope files with only `domains`/`ips`/`cidrs` keep "
        "working for host-subject tools. `sentinel assess <domain>` "
        "also declares `urls`/`api_endpoints` for the target and the "
        "current directory as a `local_artifacts` entry (for "
        "source-code/local scans during the assessment). Cloud, "
        "OSINT, interface and local-artifact subjects must be declared "
        "explicitly, e.g.:",
        "",
        "```json",
        "{",
        '  "engagement": "Acme Q3",',
        '  "domains": ["example.com", "*.example.com"],',
        '  "cloud_accounts": ["123456789012"],',
        '  "cloud_projects": ["acme-prod"],',
        '  "usernames": ["acme_official"],',
        '  "emails": ["security@example.com"],',
        '  "repositories": ["ghcr.io/acme/"],',
        '  "interfaces": ["wlan0mon"],',
        '  "local_artifacts": ["/srv/acme-evidence"]',
        "}",
        "```",
        "",
        "Tools whose subject parameter is not a declared tool parameter "
        "(e.g. `cloud_account` for prowler, `local_artifact` for "
        "kube-bench) accept it as a subject-only parameter: "
        "`--param cloud_account=123456789012`. It is preserved for the "
        "policy gate and shown in the tool input schema.",
        "",
        "`inline` subjects are operator-supplied artifact values "
        "analyzed offline (hash/JWT/password/header analyzers): the "
        "value itself is the artifact, no engagement declaration is "
        "required, and the value is redacted from audit output. "
        "Inline is never valid on a network tool.",
        "",
        "## Tools by subject type",
        "",
        "| Subject type | Tools |",
        "|---|---:|",
    ]
    for subject_type, count in report["tools_by_subject_type"].items():
        lines.append(f"| {subject_type} | {count} |")
    lines += [
        "",
        "## Per-tool subjects",
        "",
        "| Tool | Kind | Network | Subject parameter(s) | Subject "
        "type(s) | Inline |",
        "|---|---|---|---|---|---|",
    ]
    for tool in report["tools"]:
        params = "; ".join(
            " or ".join(b["params"]) for b in tool["subjects"]) or "-"
        types = "; ".join(
            "/".join(b["types"]) for b in tool["subjects"]) or "-"
        inline = "yes" if tool["subjects"] and all(
            b["inline"] for b in tool["subjects"]) else "no"
        lines.append(
            f"| {tool['name']} | {tool['kind']} | "
            f"{'yes' if tool['network'] else 'no'} | {params} | "
            f"{types} | {inline} |")
    lines.append("")
    return "\n".join(lines)
