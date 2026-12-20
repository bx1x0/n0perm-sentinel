"""External Active Directory adapters for N0PERM SENTINEL .

Category ``active-directory``: Impacket suite, BloodHound.py, Certipy,
Kerbrute, ldapsearch, smbclient, snmpwalk, onesixtyone. AUTHORISED
ASSESSMENT ONLY: every adapter is scope-gated (``network=True``,
``target_param="target"`` = DC/host in scope) and the credential-attack /
remote-execution tools carry ``risk_class="intrusive"`` so the policy layer
can require explicit approval before they run. Only use against a domain
you are authorised to test.

Binary names are the modern Kali/Debian ``impacket`` package names
(``impacket-GetNPUsers``, ``impacket-GetUserSPNs``, ``impacket-secretsdump``,
``impacket-psexec``, ``impacket-smbexec``, ``impacket-wmiexec``); on a
source install the equivalents are ``GetNPUsers.py`` etc. Tool *names* are
lowercase (``impacket-getnpusers`` ...) to match the agent intrusive set.

Credential handling (verified against ``base._redact_argv``, which masks the
element after ``-p``/``-P``/``--password``/``-password``/``--pass``/``-c``
and ``key=value`` elements whose key contains pass/secret/token):
- bloodhound-python / certipy pass the password as ``-p <password>``: masked.
- snmpwalk passes the community as ``-c <community>``: masked. SNMPv3
  ``-A``/``-X`` passphrases are NOT masked by base, so v3 is not offered.
- ldapsearch ``-w <password>`` and smbclient ``-U user%password`` are NOT
  masked by base, so raw passwords are not accepted for those tools at all:
  ldapsearch takes ``-y <password-file>``, smbclient takes
  ``-A <auth-file>`` (or anonymous ``-N``).
- onesixtyone takes communities from a file (``-c <file>``), never argv.
- Kerbrute ``passwordspray`` takes the password as a bare positional (not
  masked), so only ``userenum`` / ``bruteuser`` (passwords from a file) are
  offered.
- Impacket's native shapes (``domain/user:password@host``, ``-hashes
  LM:NT``, ``-aesKey``) are NOT masked by base. Impacket adapters therefore
  subclass :class:`_AdExternalAdapter`, whose ``execute()`` post-scrubs the
  supplied password/hash/AES-key values out of ``metadata["argv"]``,
  ``raw_output`` and ``error`` after the base execute returns. Parsers
  additionally never emit hash/key material into findings (counts and
  account names only) -- see secretsdump / AS-REP / TGS handling.

Adapter metadata (class attributes on every adapter):
``os_support`` tuple, ``risk_class`` "passive"/"active"/"intrusive",
``auth_requirement`` free text, ``timeout_seconds``, ``version_args``.
Parsers never raise on garbage input.
"""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")
_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32})?:[0-9a-fA-F]{32}$|^[0-9a-fA-F]{32}$")
_AES_RE = re.compile(r"^[0-9a-fA-F]{32}(?:[0-9a-fA-F]{32})?$")


def _host(value, name="target"):
    v = safe_target(value)
    if "://" in v or "/" in v:
        raise ValueError(f"{name} must be a host or IP, not a URL/path: {v!r}")
    host = v
    if ":" in host and host.count(":") == 1 and not re.fullmatch(r"[0-9a-fA-F:]+", host):
        host, _, port = host.partition(":")
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError(f"invalid port in {name}: {v!r}")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        if any(int(o) > 255 for o in host.split(".")):
            raise ValueError(f"invalid IPv4 address: {v!r}")
        return v
    if ":" in host:  # bare IPv6 literal
        if not re.fullmatch(r"[0-9a-fA-F:]+", host):
            raise ValueError(f"invalid {name}: {v!r}")
        return v
    if not _HOST_RE.match(host):
        raise ValueError(f"invalid {name}: {v!r}")
    return v


def _domain(params, required=True):
    v = get_str(params, "domain").strip().rstrip(".")
    if not v:
        if required:
            raise ValueError("domain is required")
        return ""
    if v.startswith("-") or not _HOST_RE.match(v) or "." not in v:
        raise ValueError(f"domain must be a DNS domain name: {v!r}")
    return v


def _username(params, required=False):
    v = get_str(params, "username").strip()
    # Allow user@domain form; keep only the account part for Impacket shapes.
    v = v.split("@", 1)[0]
    if not v:
        if required:
            raise ValueError("username is required")
        return ""
    if not _USERNAME_RE.match(v):
        raise ValueError(f"invalid username: {v!r}")
    return v


def _secret(params, name):
    v = get_str(params, name)
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError(f"{name} contains control characters")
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


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _command(params, default="whoami"):
    v = get_str(params, "command", default).strip() or default
    if v.startswith("-") or len(v) > 500 or any(ord(c) < 32 for c in v):
        raise ValueError("command must not start with '-', exceed 500 chars, "
                         "or contain control characters")
    return v


class _AdExternalAdapter(ExternalAdapter):
    """ExternalAdapter + post-scrub of credential values from the result.

    Base ``_redact_argv`` cannot mask Impacket's positional
    ``domain/user:password@host`` or ``-hashes``/``-aesKey`` values, and
    ``raw_output`` can echo dumped material, so supplied secret values are
    replaced wherever they appear in metadata argv / raw_output / error.
    """

    _secret_params = ("password", "hash", "aes_key", "community")
    # Dumped/roasted credential material patterns scrubbed from raw_output
    # (findings already carry counts only).
    _output_patterns = [
        (re.compile(r"(:\d+:)[0-9a-fA-F]{32}:[0-9a-fA-F]{32}(:::)"), r"\1***:***\2"),
        (re.compile(r"(\$krb5(?:asrep|tgs)\$\d+\$[^:\s]*:)\S+"), r"\1***"),
        (re.compile(r"(\$DCC2\$\d+#[^#\s]+#)\S+"), r"\1***"),
        (re.compile(r"((?:aes\d+-cts-hmac-sha1-96|des-cbc-md5|rc4_hmac):)"
                    r"[0-9a-fA-F]+"), r"\1***"),
    ]

    def execute(self, ctx, params):
        result = super().execute(ctx, params)
        if result.raw_output:
            out = result.raw_output
            for pattern, repl in self._output_patterns:
                out = pattern.sub(repl, out)
            result.raw_output = out
        secrets = []
        for name in self._secret_params:
            v = get_str(params, name)
            if v:
                secrets.append(v)
                # Also scrub the bare NT half of an LM:NT hash.
                if ":" in v:
                    secrets.extend(p for p in v.split(":") if len(p) >= 16)
        if secrets:
            def scrub(text):
                out = str(text or "")
                for s in secrets:
                    out = out.replace(s, "***")
                return out
            if isinstance(result.metadata.get("argv"), list):
                result.metadata["argv"] = [scrub(a) for a in result.metadata["argv"]]
            result.raw_output = scrub(result.raw_output)
            if result.error:
                result.error = scrub(result.error)
        return result


def _impacket_auth(params):
    """Validate password/hash/aes_key exclusivity; return (kind, value)."""
    password = _secret(params, "password")
    hashv = get_str(params, "hash").strip()
    aes = get_str(params, "aes_key").strip()
    given = [bool(password), bool(hashv), bool(aes)]
    if sum(given) > 1:
        raise ValueError("give only one of password / hash / aes_key")
    if hashv and not _HASH_RE.match(hashv):
        raise ValueError("hash must be LM:NT, :NT or a 32-hex NT hash")
    if aes and not _AES_RE.match(aes):
        raise ValueError("aes_key must be 32 or 64 hex characters")
    if password:
        return "password", password
    if hashv:
        return "hash", hashv if ":" in hashv else ":" + hashv
    if aes:
        return "aes", aes
    return "none", ""


def _impacket_argv(binary, params, *, target_in_positional, extra=(),
                   command=None, username_required=True):
    """Build an Impacket argv. Positional credential is scrubbed post-run."""
    target = _host(get_str(params, "target"))
    domain = _domain(params)
    user = _username(params, required=username_required)
    kind, value = _impacket_auth(params)
    argv = [binary, *extra]
    if kind == "hash":
        argv += ["-hashes", value]
    elif kind == "aes":
        argv += ["-aesKey", value, "-k", "-no-pass"]
    elif kind == "none":
        argv.append("-no-pass")
    if not target_in_positional:
        argv += ["-dc-ip", target]
    positional = f"{domain}/{user}"
    if kind == "password":
        positional += f":{value}"
    if target_in_positional:
        positional += f"@{target}"
    argv.append(positional)
    if command is not None:
        argv.append(command)
    return argv


def _impacket_params(username_required=True, command=False):
    params = [
        ParamSpec("target", required=True, description="DC / host in scope"),
        ParamSpec("domain", required=True, description="AD DNS domain, e.g. corp.local"),
        ParamSpec("username", required=username_required, description="Domain username"),
        ParamSpec("password", description="Password (scrubbed from metadata/output)"),
        ParamSpec("hash", description="NTLM hash LM:NT or :NT (pass-the-hash)"),
        ParamSpec("aes_key", description="AES key hex (Kerberos auth)"),
    ]
    if command:
        params.append(ParamSpec("command", default="whoami",
                                description="Single command to run on the host"))
    return params


def _auth_failure(text):
    return bool(re.search(
        r"STATUS_LOGON_FAILURE|STATUS_ACCESS_DENIED|KDC_ERR|"
        r"invalid credentials|authentication failed|Access denied", text or "", re.I))


# ---------------------------------------------------------------------------
# Impacket: Kerberos roasting checks
# ---------------------------------------------------------------------------

class ImpacketGetNPUsersAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="impacket-getnpusers", category="active-directory", kind="external",
        binary="impacket-GetNPUsers",
        description="Authorised AD assessment: list accounts with Kerberos "
                    "pre-authentication disabled (AS-REP roastable); optionally "
                    "request AS-REP hashes (hash material never stored).",
        network=True, target_param="target",
        params=_impacket_params(username_required=False) + [
            ParamSpec("users_file", description="File of usernames to check (unauthenticated)"),
            ParamSpec("request", type="boolean", default=False,
                      description="Request AS-REP hashes (default: list only)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "none (users_file) or domain credentials"
    timeout_seconds = 300
    version_args = ["-h"]

    def build_argv(self, params):
        extra = []
        if get_bool(params, "request", False):
            extra.append("-request")
        users_file = _path(params, "users_file")
        if users_file:
            extra += ["-usersfile", users_file]
        if not _username(params) and not users_file:
            raise ValueError("give username and/or users_file")
        return _impacket_argv(self.spec.binary, params,
                              target_in_positional=False, extra=extra,
                              username_required=False)

    def parse(self, output, params):
        target, findings, seen = get_str(params, "target"), [], set()
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.match(r"\$krb5asrep\$\d+\$([^@:$]+)@", s)
                if m:
                    findings.append(self.finding(
                        target, f"AS-REP hash obtained for {m.group(1)}",
                        Severity.HIGH,
                        description="Account does not require Kerberos "
                                    "pre-authentication; AS-REP hash is "
                                    "offline-crackable (hash not stored).",
                        evidence=f"$krb5asrep$ hash for {m.group(1)} (redacted)"))
                    continue
                if "doesn't have UF_DONT_REQUIRE_PREAUTH" in s or s.startswith(("[*]", "Impacket", "Name", "----")):
                    continue
                # Listing table row: Name  MemberOf  PasswordLastSet ...
                m = re.match(r"^([A-Za-z0-9._\-]{1,64})\s{2,}\S", s)
                if m and m.group(1) not in seen and "MemberOf" not in s:
                    seen.add(m.group(1))
                    findings.append(self.finding(
                        target, f"AS-REP roastable account: {m.group(1)}",
                        Severity.MEDIUM,
                        description="UF_DONT_REQUIRE_PREAUTH is set.",
                        evidence=f"account {m.group(1)} listed by GetNPUsers"))
            if _auth_failure(output) and not findings:
                findings.append(self.finding(target, "GetNPUsers authentication failed",
                                             Severity.INFO, evidence="logon failure in output"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ImpacketGetUserSPNsAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="impacket-getuserspns", category="active-directory", kind="external",
        binary="impacket-GetUserSPNs",
        description="Authorised AD assessment: list accounts with SPNs "
                    "(Kerberoastable); optionally request TGS hashes "
                    "(hash material never stored).",
        network=True, target_param="target",
        params=_impacket_params() + [
            ParamSpec("request", type="boolean", default=False,
                      description="Request TGS hashes (default: list only)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "domain credentials"
    timeout_seconds = 300
    version_args = ["-h"]

    def build_argv(self, params):
        extra = ["-request"] if get_bool(params, "request", False) else []
        return _impacket_argv(self.spec.binary, params,
                              target_in_positional=False, extra=extra)

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.match(r"\$krb5tgs\$\d+\$\*?([^$*]+)\$?", s)
                if m:
                    acct = m.group(1).split("$")[0]
                    findings.append(self.finding(
                        target, f"TGS hash obtained for {acct}", Severity.HIGH,
                        description="Kerberoastable service account; TGS hash "
                                    "is offline-crackable (hash not stored).",
                        evidence=f"$krb5tgs$ hash for {acct} (redacted)"))
                    continue
                # Table row: ServicePrincipalName  Name  MemberOf ...
                m = re.match(r"^(\S+/\S+)\s{2,}([A-Za-z0-9._\-]{1,64})\s", s)
                if m and "ServicePrincipalName" not in s:
                    findings.append(self.finding(
                        target, f"Kerberoastable SPN {m.group(1)} (account {m.group(2)})",
                        Severity.MEDIUM, evidence=f"SPN {m.group(1)} on {m.group(2)}"))
            if _auth_failure(output) and not findings:
                findings.append(self.finding(target, "GetUserSPNs authentication failed",
                                             Severity.INFO, evidence="logon failure in output"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# ---------------------------------------------------------------------------
# Impacket: credential dumping + remote execution
# ---------------------------------------------------------------------------

class ImpacketSecretsdumpAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="impacket-secretsdump", category="active-directory", kind="external",
        binary="impacket-secretsdump",
        description="Authorised AD assessment: DCSync/SAM credential dump "
                    "check. Findings report counts/types only; no hash, key "
                    "or password material is ever stored in findings.",
        network=True, target_param="target",
        params=_impacket_params() + [
            ParamSpec("just_dc", type="boolean", default=True,
                      description="Limit to NTDS/DCSync (default) vs full SAM+LSA"),
            ParamSpec("just_dc_user", description="Limit DCSync to one account (optional)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "domain admin / replication rights"
    timeout_seconds = 600
    version_args = ["-h"]

    def build_argv(self, params):
        extra = []
        if get_bool(params, "just_dc", True):
            extra.append("-just-dc")
        just_user = get_str(params, "just_dc_user").strip()
        if just_user:
            if not _USERNAME_RE.match(just_user.split("\\")[-1]):
                raise ValueError(f"invalid just_dc_user: {just_user!r}")
            extra += ["-just-dc-user", just_user]
        return _impacket_argv(self.spec.binary, params,
                              target_in_positional=True, extra=extra)

    def parse(self, output, params):
        # SECURITY: count credential types; never copy values into findings.
        target, findings = get_str(params, "target"), []
        counts = {"ntlm_hashes": 0, "kerberos_keys": 0, "cached_logons": 0,
                  "lsa_secrets": 0, "plaintext": 0}
        accounts = []
        try:
            section = ""
            for line in (output or "").splitlines():
                s = line.strip()
                if s.startswith("[*]"):
                    section = s.lower()
                    continue
                # user:rid:lmhash:nthash:::
                m = re.match(r"^([^:\s]{1,64}):\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::", s)
                if m:
                    counts["ntlm_hashes"] += 1
                    accounts.append(m.group(1).split("\\")[-1])
                    continue
                if re.match(r"^[^:\s]+:\$DCC2\$", s):
                    counts["cached_logons"] += 1
                    continue
                # user:aes256-cts-hmac-sha1-96:<key> / des-cbc-md5:<key>
                m = re.match(r"^([^:\s]{1,64}):(?:aes\d+-cts-hmac-sha1-96|des-cbc-md5|rc4_hmac):[0-9a-fA-F]+$", s)
                if m:
                    counts["kerberos_keys"] += 1
                    continue
                if "lsa secrets" in section or "defaultpassword" in s.lower() \
                        or re.match(r"^\S+_SC_\S+:", s):
                    if ":" in s and not s.startswith(("[", "Impacket")):
                        counts["lsa_secrets"] += 1
                    continue
                # user:plaintext style lines inside a dump section
                if ("dumping" in section or "secrets" in section) \
                        and re.match(r"^[^:\s]{1,64}:[^:\s]{1,128}$", s):
                    counts["plaintext"] += 1
            total = sum(counts.values())
            if total:
                detail = ", ".join(f"{v} {k.replace('_', ' ')}"
                                   for k, v in counts.items() if v)
                findings.append(self.finding(
                    target, f"Credential material dumped ({total} items)",
                    Severity.CRITICAL,
                    description="secretsdump extracted credential material. "
                                "Values are deliberately not stored; rotate "
                                "affected credentials and review replication "
                                "permissions.",
                    evidence=f"counts only: {detail}; "
                             f"accounts with NTLM hashes: {len(set(accounts))}"))
            elif _auth_failure(output):
                findings.append(self.finding(
                    target, "secretsdump authentication/access failed",
                    Severity.MEDIUM, evidence="access denied / logon failure in output"))
            elif "dumping" in (output or "").lower():
                findings.append(self.finding(
                    target, "secretsdump ran, no credential material parsed",
                    Severity.INFO, evidence="dump sections present, zero items counted"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class _ImpacketExecAdapter(_AdExternalAdapter):
    _tool_label = "Impacket exec"

    def build_argv(self, params):
        return _impacket_argv(self.spec.binary, params,
                              target_in_positional=True,
                              command=_command(params))

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        text = output or ""
        try:
            command = get_str(params, "command", "whoami").strip() or "whoami"
            shell = bool(re.search(
                r"Windows PowerShell|Microsoft Windows|"
                r"[A-Za-z]:\\[^>\n]*>|Found writable share|"
                r"Executing command|SMBv3\.0 dialect", text))
            result_line = ""
            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith(("[*]", "[!]", "Impacket")):
                    continue
                if s.lower() == command.lower() or s.endswith(">") and "\\" in s:
                    continue
                if "copyright" in s.lower() or "press help" in s.lower():
                    continue
                result_line = s
                break
            if shell or result_line:
                findings.append(self.finding(
                    target, f"Remote command execution via {self._tool_label}",
                    Severity.CRITICAL,
                    description="Supplied credentials executed a command on "
                                "the host (administrative access).",
                    evidence=(f"command output: {result_line[:200]}"
                              if result_line else "shell/exec banner present")))
            elif _auth_failure(text):
                findings.append(self.finding(
                    target, f"{self._tool_label} authentication/access failed",
                    Severity.MEDIUM, evidence="access denied / logon failure in output"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ImpacketPsexecAdapter(_ImpacketExecAdapter):
    _tool_label = "impacket-psexec"
    spec = ToolSpec(
        name="impacket-psexec", category="active-directory", kind="external",
        binary="impacket-psexec",
        description="Authorised AD assessment: run one command via SMB "
                    "service creation (psexec) with supplied credentials.",
        network=True, target_param="target",
        params=_impacket_params(command=True))
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "local admin on target"
    timeout_seconds = 180
    version_args = ["-h"]


class ImpacketSmbexecAdapter(_ImpacketExecAdapter):
    _tool_label = "impacket-smbexec"
    spec = ToolSpec(
        name="impacket-smbexec", category="active-directory", kind="external",
        binary="impacket-smbexec",
        description="Authorised AD assessment: run one command via SMB "
                    "service execution (smbexec) with supplied credentials.",
        network=True, target_param="target",
        params=_impacket_params(command=True))
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "local admin on target"
    timeout_seconds = 180
    version_args = ["-h"]


class ImpacketWmiexecAdapter(_ImpacketExecAdapter):
    _tool_label = "impacket-wmiexec"
    spec = ToolSpec(
        name="impacket-wmiexec", category="active-directory", kind="external",
        binary="impacket-wmiexec",
        description="Authorised AD assessment: run one command over WMI "
                    "(wmiexec) with supplied credentials.",
        network=True, target_param="target",
        params=_impacket_params(command=True))
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "local admin on target"
    timeout_seconds = 180
    version_args = ["-h"]


# ---------------------------------------------------------------------------
# BloodHound.py / Certipy / Kerbrute
# ---------------------------------------------------------------------------

class BloodhoundPythonAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="bloodhound-python", category="active-directory", kind="external",
        binary="bloodhound-python",
        description="Authorised AD assessment: collect BloodHound attack-path "
                    "graph data (users, computers, sessions, ACLs) from a DC.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Domain controller in scope"),
            ParamSpec("domain", required=True, description="AD DNS domain"),
            ParamSpec("username", required=True, description="Domain username"),
            ParamSpec("password", description="Password (passed via -p, redacted in metadata)"),
            ParamSpec("collection", default="Default",
                      enum=["Default", "All", "DCOnly", "Group", "LocalAdmin",
                            "Session", "Trusts", "ACL", "Container"],
                      description="Collection method"),
            ParamSpec("nameserver", description="DNS server override (optional)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "domain credentials"
    timeout_seconds = 900
    version_args = ["--help"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        domain = _domain(params)
        user = _username(params, required=True)
        password = _secret(params, "password")
        if not password:
            raise ValueError("password is required (Kerberos ccache auth is not wired)")
        collection = _enum(params, "collection", "Default",
                           {"Default", "All", "DCOnly", "Group", "LocalAdmin",
                            "Session", "Trusts", "ACL", "Container"})
        argv = [self.spec.binary, "-u", user, "-p", password,
                "-d", domain, "-dc", target, "-c", collection, "--zip"]
        ns = get_str(params, "nameserver").strip()
        if ns:
            argv += ["-ns", _host(ns, "nameserver")]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.search(r"Found (\d+) (users|computers|groups|domains|"
                              r"containers|ous|gpos|sessions)", s, re.I)
                if m:
                    findings.append(self.finding(
                        target, f"BloodHound collected {m.group(1)} {m.group(2).lower()}",
                        Severity.INFO, evidence=s[:300]))
                    continue
                if re.search(r"Done in .* for collection", s) or "Compressing output" in s:
                    findings.append(self.finding(
                        target, "BloodHound collection completed", Severity.MEDIUM,
                        description="Attack-path graph data collected; review "
                                    "shortest paths to Domain Admins.",
                        evidence=s[:300]))
                elif re.search(r"Could not authenticate|Invalid credentials|"
                               r"LDAP connection failed", s, re.I):
                    findings.append(self.finding(
                        target, "BloodHound collection failed (auth/LDAP)",
                        Severity.INFO, evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class CertipyAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="certipy", category="active-directory", kind="external",
        binary="certipy",
        description="Authorised AD assessment: enumerate AD CS certificate "
                    "authorities/templates and flag ESC misconfigurations "
                    "(find mode only; no enrolment or exploitation).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Domain controller in scope"),
            ParamSpec("domain", required=True, description="AD DNS domain"),
            ParamSpec("username", required=True, description="Domain username"),
            ParamSpec("password", description="Password (passed via -p, redacted in metadata)"),
            ParamSpec("vulnerable_only", type="boolean", default=True,
                      description="Only report vulnerable templates (-vulnerable)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "active"
    auth_requirement = "domain credentials"
    timeout_seconds = 300
    version_args = ["--version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        domain = _domain(params)
        user = _username(params, required=True)
        password = _secret(params, "password")
        if not password:
            raise ValueError("password is required")
        argv = [self.spec.binary, "find", "-u", f"{user}@{domain}",
                "-p", password, "-dc-ip", target, "-stdout"]
        if get_bool(params, "vulnerable_only", True):
            argv.append("-vulnerable")
        return argv

    def parse(self, output, params):
        target, findings, seen_esc = get_str(params, "target"), [], set()
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.search(r"\b(ESC\d{1,2})\b\s*[:\-]?\s*(.*)", s)
                if m and m.group(1) not in seen_esc and (
                        "vulnerab" in (output or "").lower() or m.group(2)):
                    seen_esc.add(m.group(1))
                    findings.append(self.finding(
                        target, f"AD CS misconfiguration {m.group(1)}",
                        Severity.HIGH,
                        description=m.group(2).strip()[:300] or
                        "Vulnerable certificate template/CA configuration.",
                        evidence=s[:300]))
                    continue
                m = re.match(r"CA Name\s*:\s*(\S.*)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Certificate authority: {m.group(1).strip()}",
                        Severity.INFO, evidence=s[:300]))
                    continue
                m = re.match(r"Template Name\s*:\s*(\S.*)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Certificate template: {m.group(1).strip()}",
                        Severity.INFO, evidence=s[:300]))
            if _auth_failure(output) and not findings:
                findings.append(self.finding(target, "Certipy authentication failed",
                                             Severity.INFO, evidence="logon failure in output"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class KerbruteAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="kerbrute", category="active-directory", kind="external",
        binary="kerbrute",
        description="Authorised AD assessment: Kerberos username enumeration "
                    "or single-user password brute-force from a file "
                    "(threads capped, --safe lockout guard on by default). "
                    "Password-spray mode is deliberately not offered.",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Domain controller in scope"),
            ParamSpec("domain", required=True, description="AD DNS domain"),
            ParamSpec("mode", default="userenum", enum=["userenum", "bruteuser"],
                      description="userenum (users file) or bruteuser (one user, passwords file)"),
            ParamSpec("users_file", description="Username list (userenum)"),
            ParamSpec("username", description="Single username (bruteuser)"),
            ParamSpec("passwords_file", description="Password list (bruteuser)"),
            ParamSpec("threads", type="integer", default=10,
                      description="Parallel threads (capped at 20)"),
            ParamSpec("safe", type="boolean", default=True,
                      description="Stop on account-lockout warnings (--safe)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "none (pre-auth Kerberos)"
    timeout_seconds = 600
    version_args = ["version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        domain = _domain(params)
        mode = _enum(params, "mode", "userenum", {"userenum", "bruteuser"})
        threads = _capped(params, "threads", 10, 1, 20)
        argv = [self.spec.binary, mode, "--dc", target, "-d", domain,
                "-t", str(threads)]
        if get_bool(params, "safe", True):
            argv.append("--safe")
        if mode == "userenum":
            argv.append(_path(params, "users_file", required=True))
        else:
            argv += [_path(params, "passwords_file", required=True),
                     _username(params, required=True)]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.search(r"VALID LOGIN:\s*([^\s:]+)(?::\S+)?", s)
                if m:
                    findings.append(self.finding(
                        target, f"Valid Kerberos login: {m.group(1)}",
                        Severity.CRITICAL,
                        description="Kerbrute found a working password "
                                    "(password value not stored).",
                        evidence=f"VALID LOGIN: {m.group(1)}:*** (redacted)"))
                    continue
                m = re.search(r"VALID USERNAME:\s*(\S+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Valid username enumerated: {m.group(1)}",
                        Severity.MEDIUM, evidence=s[:300]))
                    continue
                if re.search(r"account.*locked|lockout", s, re.I):
                    findings.append(self.finding(
                        target, "Kerbrute lockout warning observed",
                        Severity.MEDIUM, evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# ---------------------------------------------------------------------------
# ldapsearch / smbclient / snmpwalk / onesixtyone
# ---------------------------------------------------------------------------

class LdapsearchAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="ldapsearch", category="active-directory", kind="external",
        binary="ldapsearch",
        description="Authorised AD assessment: LDAP directory query against a "
                    "DC (anonymous or bind with a password file; raw "
                    "passwords are never placed on argv).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="DC / LDAP host in scope"),
            ParamSpec("base_dn", required=True, description="Search base, e.g. DC=corp,DC=local"),
            ParamSpec("filter", default="(objectClass=user)",
                      description="LDAP search filter"),
            ParamSpec("attributes", description="Comma-separated attributes to return"),
            ParamSpec("bind_dn", description="Bind DN (optional; anonymous if empty)"),
            ParamSpec("password_file", description="File containing bind password (-y)"),
            ParamSpec("use_tls", type="boolean", default=False,
                      description="Use LDAPS (636) instead of LDAP (389)"),
            ParamSpec("port", type="integer", description="Port override (optional)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "none (anonymous) or bind credentials file"
    timeout_seconds = 120
    version_args = ["-VV"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        base = get_str(params, "base_dn").strip()
        if not base or base.startswith("-") or not re.fullmatch(
                r"[A-Za-z]+=[^,=\x00-\x1f]+(?:,[A-Za-z]+=[^,=\x00-\x1f]+)*", base):
            raise ValueError(f"invalid base_dn: {base!r}")
        filt = get_str(params, "filter", "(objectClass=user)").strip() or "(objectClass=user)"
        if filt.startswith("-") or not re.fullmatch(r"\([A-Za-z0-9_*=<>~!&|()\- .@\\]+\)", filt):
            raise ValueError(f"invalid LDAP filter: {filt!r}")
        use_tls = get_bool(params, "use_tls", False)
        port = _capped(params, "port", 636 if use_tls else 389, 1, 65535) \
            if params.get("port") not in (None, "", 0) else (636 if use_tls else 389)
        scheme = "ldaps" if use_tls else "ldap"
        argv = [self.spec.binary, "-x", "-LLL", "-o", "ldif-wrap=no",
                "-H", f"{scheme}://{target}:{port}"]
        bind = get_str(params, "bind_dn").strip()
        pw_file = _path(params, "password_file")
        if bind:
            if bind.startswith("-") or any(ord(c) < 32 for c in bind):
                raise ValueError(f"invalid bind_dn: {bind!r}")
            if not pw_file:
                raise ValueError("password_file is required with bind_dn "
                                 "(raw passwords are not accepted on argv)")
            argv += ["-D", bind, "-y", pw_file]
        elif pw_file:
            raise ValueError("password_file requires bind_dn")
        argv += ["-b", base, filt]
        attrs = get_str(params, "attributes").strip()
        if attrs:
            parts = [a.strip() for a in attrs.split(",") if a.strip()]
            for a in parts:
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9\-]*", a):
                    raise ValueError(f"invalid attribute name: {a!r}")
            argv += parts
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        entries, current = [], {}
        try:
            for line in (output or "").splitlines() + [""]:
                s = line.strip()
                if not s:
                    if current.get("dn"):
                        entries.append(current)
                    current = {}
                    continue
                m = re.match(r"^([A-Za-z][A-Za-z0-9\-]*):\s*(.*)$", s)
                if m:
                    current.setdefault(m.group(1).lower(), []).append(m.group(2))
            if entries:
                findings.append(self.finding(
                    target, f"LDAP query returned {len(entries)} entries",
                    Severity.INFO,
                    evidence=f"{len(entries)} DNs under {get_str(params, 'base_dn')}"))
            for e in entries[:_MAX_FINDINGS]:
                name = (e.get("samaccountname") or e.get("cn") or [""])[0]
                for group in e.get("memberof", []):
                    if re.search(r"CN=(Domain Admins|Enterprise Admins|Schema Admins),", group):
                        findings.append(self.finding(
                            target, f"Privileged group member: {name or e['dn'][0]}",
                            Severity.HIGH, evidence=f"memberOf {group[:200]}"))
                for desc in e.get("description", []):
                    if re.search(r"pass(word|wd)?\s*(is|:|=)", desc, re.I):
                        findings.append(self.finding(
                            target, f"Possible password in description of {name or e['dn'][0]}",
                            Severity.HIGH,
                            description="Description attribute appears to "
                                        "contain a password (value not stored).",
                            evidence="description attribute matched password pattern (redacted)"))
            if re.search(r"Invalid credentials|ldap_bind:.*\(49\)", output or ""):
                findings.append(self.finding(target, "LDAP bind failed (invalid credentials)",
                                             Severity.INFO, evidence="ldap_bind error 49"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SmbclientAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="smbclient", category="active-directory", kind="external",
        binary="smbclient",
        description="Authorised assessment: list SMB shares or list one "
                    "share's contents (anonymous, or auth file; raw "
                    "passwords are never placed on argv).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="SMB host in scope"),
            ParamSpec("share", description="Share to list (empty = list shares)"),
            ParamSpec("username", description="Username override (with auth_file)"),
            ParamSpec("auth_file", description="Samba credentials file (-A)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "none (anonymous) or credentials file"
    timeout_seconds = 120
    version_args = ["--version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        share = get_str(params, "share").strip()
        if share and not re.fullmatch(r"[A-Za-z0-9._\- $]{1,80}", share) \
                or share.startswith("-"):
            raise ValueError(f"invalid share name: {share!r}")
        auth_file = _path(params, "auth_file")
        user = _username(params)
        argv = [self.spec.binary]
        if share:
            argv += [f"//{target}/{share}", "-c", "ls"]
        else:
            argv += ["-L", target]
        if auth_file:
            argv += ["-A", auth_file]
            if user:
                argv += ["-U", user]
        elif user:
            raise ValueError("username requires auth_file "
                             "(raw passwords are not accepted on argv)")
        else:
            argv.append("-N")
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                if re.search(r"Anonymous login successful", s, re.I):
                    findings.append(self.finding(
                        target, "Anonymous SMB login successful", Severity.MEDIUM,
                        evidence=s[:300]))
                    continue
                # Share table row: Sharename  Type  Comment
                m = re.match(r"^(\S.*?)\s{2,}(Disk|IPC|Printer)\s*(.*)$", s)
                if m and m.group(1).lower() != "sharename":
                    sev = Severity.LOW if m.group(2) == "Disk" else Severity.INFO
                    findings.append(self.finding(
                        target, f"SMB share: {m.group(1).strip()} ({m.group(2)})",
                        sev, description=m.group(3).strip(), evidence=s[:300]))
                    continue
                # ls row inside a share: name  D/A  size  date
                m = re.match(r"^(\S.*?)\s+([DAHSR]+)\s+(\d+)\s+\w{3}\s", s)
                if m:
                    findings.append(self.finding(
                        target, f"Share file: {m.group(1).strip()}",
                        Severity.INFO, evidence=s[:300]))
                    continue
                if re.search(r"NT_STATUS_ACCESS_DENIED|NT_STATUS_LOGON_FAILURE", s):
                    findings.append(self.finding(
                        target, "SMB access denied / logon failure",
                        Severity.INFO, evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class SnmpwalkAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="snmpwalk", category="active-directory", kind="external",
        binary="snmpwalk",
        description="Authorised assessment: SNMP v1/v2c walk of a bounded OID "
                    "subtree (community via -c, redacted in metadata; v3 "
                    "passphrases are not offered as base cannot redact them).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="SNMP host in scope"),
            ParamSpec("community", default="public",
                      description="SNMP community string"),
            ParamSpec("version", default="2c", enum=["1", "2c"],
                      description="SNMP version"),
            ParamSpec("oid", default="1.3.6.1.2.1.1",
                      description="OID subtree to walk (default: system)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "SNMP community string"
    timeout_seconds = 120
    version_args = ["--version"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        community = _secret(params, "community") or "public"
        version = _enum(params, "version", "2c", {"1", "2c"})
        oid = get_str(params, "oid", "1.3.6.1.2.1.1").strip() or "1.3.6.1.2.1.1"
        if not re.fullmatch(r"\.?[0-9]+(?:\.[0-9]+)*", oid):
            raise ValueError(f"invalid OID: {oid!r}")
        return [self.spec.binary, f"-v{version}", "-c", community,
                "-t", "3", "-r", "1", target, oid]

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        community = get_str(params, "community", "public") or "public"
        try:
            values = {}
            for line in (output or "").splitlines():
                m = re.match(r"^(?:iso\.|SNMPv2-MIB::)?([\w.\-]+)\s*=\s*(?:\w+:\s*)?(.*)$",
                             line.strip())
                if m:
                    values[m.group(1)] = m.group(2).strip().strip('"')
            descr = next((v for k, v in values.items() if "sysDescr" in k or k.endswith(".1.1.0")), "")
            name = next((v for k, v in values.items() if "sysName" in k), "")
            if descr or values:
                findings.append(self.finding(
                    target, "SNMP community accepted"
                    + (" (default 'public')" if community == "public" else ""),
                    Severity.MEDIUM if community == "public" else Severity.LOW,
                    description="SNMP read access with the supplied community.",
                    evidence=(f"sysDescr: {descr[:250]}" if descr
                              else f"{len(values)} OID values returned")))
            if name:
                findings.append(self.finding(target, f"SNMP sysName: {name}",
                                             Severity.INFO, evidence=f"sysName: {name[:200]}"))
            if re.search(r"Timeout: No Response|No Such Object", output or "") and not values:
                findings.append(self.finding(target, "SNMP no response / community rejected",
                                             Severity.INFO, evidence="timeout or no such object"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class OnesixtyoneAdapter(_AdExternalAdapter):
    spec = ToolSpec(
        name="onesixtyone", category="active-directory", kind="external",
        binary="onesixtyone",
        description="Authorised assessment: test SNMP community strings from "
                    "a file against one host (credential guessing; "
                    "communities never placed on argv).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="SNMP host in scope"),
            ParamSpec("community_file", description="Community wordlist file (optional)"),
            ParamSpec("wait_ms", type="integer", default=10,
                      description="Wait between packets in ms (capped 1-1000)"),
        ])
    os_support = ("linux", "darwin")
    risk_class = "intrusive"
    auth_requirement = "none (community guessing)"
    timeout_seconds = 300
    version_args = ["-h"]

    def build_argv(self, params):
        target = _host(get_str(params, "target"))
        wait = _capped(params, "wait_ms", 10, 1, 1000)
        argv = [self.spec.binary]
        community_file = _path(params, "community_file")
        if community_file:
            argv += ["-c", community_file]
        argv += ["-w", str(wait), target]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        try:
            for line in (output or "").splitlines():
                # 10.0.0.5 [community] sysDescr...
                m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+\[([^\]]+)\]\s*(.*)$",
                             line.strip())
                if m:
                    findings.append(self.finding(
                        m.group(1), "SNMP community string accepted",
                        Severity.HIGH,
                        description="onesixtyone found a working SNMP "
                                    "community (value not stored).",
                        evidence=f"{m.group(1)} [***] {m.group(3)[:200]}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


AD_ADAPTER_CLASSES = [
    ImpacketGetNPUsersAdapter, ImpacketGetUserSPNsAdapter,
    ImpacketSecretsdumpAdapter, ImpacketPsexecAdapter,
    ImpacketSmbexecAdapter, ImpacketWmiexecAdapter,
    BloodhoundPythonAdapter, CertipyAdapter, KerbruteAdapter,
    LdapsearchAdapter, SmbclientAdapter, SnmpwalkAdapter,
    OnesixtyoneAdapter,
]
