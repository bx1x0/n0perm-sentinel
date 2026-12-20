"""External password / auth adapters.

Network credential tools (hydra, medusa, evil-winrm) are scope-gated via
target_param="target" and thread-capped. Offline crackers (john, hashcat,
hash-identifier) are local-file tools. Every value is a single argv element;
host/user/service values starting with "-" are rejected. Parsers never raise.
Only use against systems you are authorised to test."""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200


def _safe_path(value, name):
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
    return v


def _secret(value, name):
    """Credential value in flag-value position: single argv element."""
    v = str(value)
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters")
    return v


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


def _port(params):
    raw = params.get("port")
    if raw in (None, "", 0):
        return None
    return _capped(params, "port", 0, 1, 65535)


def _credential_args(params, pass_flag, passlist_flag):
    """Exactly one of password / passlist, as flag + single argv element."""
    password = get_str(params, "password")
    passlist = get_str(params, "passlist").strip()
    if password and passlist:
        raise ValueError("give only one of password / passlist")
    if password:
        return [pass_flag, _secret(password, "password")]
    if passlist:
        return [passlist_flag, _safe_path(passlist, "passlist")]
    raise ValueError("one of password / passlist is required")


_HYDRA_SERVICES = {"ssh", "ftp", "telnet", "smtp", "pop3", "imap", "rdp",
                   "mysql", "postgres", "smb", "vnc", "http-get", "https-get"}
_MEDUSA_SERVICES = {"ssh", "ftp", "telnet", "smtp", "pop3", "imap", "mysql",
                    "postgres", "smb", "vnc", "http", "rdp"}


def _auth_params(services, default_service):
    return [
        ParamSpec("target", required=True, description="Host in scope"),
        ParamSpec("service", default=default_service, enum=sorted(services),
                  description="Service to test"),
        ParamSpec("username", required=True, description="Username to test"),
        ParamSpec("password", description="Single password to try"),
        ParamSpec("passlist", description="Path to password wordlist"),
        ParamSpec("port", type="integer",
                  description="Port override (optional)"),
        ParamSpec("threads", type="integer", default=4,
                  description="Parallel threads (capped at 16)"),
    ]


class HydraAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="hydra", category="password", kind="external", binary="hydra",
        description="Test credentials against a network service in scope "
                    "(threads capped, stops on first valid login by default).",
        network=True, target_param="target",
        params=_auth_params(_HYDRA_SERVICES, "ssh") + [
            ParamSpec("stop_on_found", type="boolean", default=True,
                      description="Stop after first valid credential")])

    def build_argv(self, params):
        service = _enum(params, "service", "ssh", _HYDRA_SERVICES)
        threads = _capped(params, "threads", 4, 1, 16)
        argv = ["hydra", "-l", safe_target(get_str(params, "username"))]
        argv += _credential_args(params, "-p", "-P")
        argv += ["-t", str(threads)]
        port = _port(params)
        if port:
            argv += ["-s", str(port)]
        if get_bool(params, "stop_on_found", True):
            argv.append("-f")
        argv += [safe_target(get_str(params, "target")), service]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in (output or "").splitlines():
                m = re.search(r"\[(\d+)\]\[([\w-]+)\]\s+host:\s*(\S+)\s+"
                              r"login:\s*(\S+)\s+password:\s*(\S+)", line)
                if m:
                    findings.append(self.finding(
                        m.group(3),
                        f"Valid {m.group(2)} credential: {m.group(4)}",
                        Severity.CRITICAL,
                        description="Hydra found a working credential.",
                        evidence=line.strip()[:500]))
            if not findings and re.search(r"0 valid passwords found",
                                          output or ""):
                findings.append(self.finding(
                    target, "No valid credential found", Severity.INFO,
                    evidence="0 valid passwords found"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class MedusaAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="medusa", category="password", kind="external", binary="medusa",
        description="Test credentials against a network service in scope "
                    "(threads capped).",
        network=True, target_param="target",
        params=_auth_params(_MEDUSA_SERVICES, "ssh"))

    def build_argv(self, params):
        service = _enum(params, "service", "ssh", _MEDUSA_SERVICES)
        threads = _capped(params, "threads", 4, 1, 16)
        argv = ["medusa", "-h", safe_target(get_str(params, "target")),
                "-u", safe_target(get_str(params, "username"))]
        argv += _credential_args(params, "-p", "-P")
        argv += ["-M", service, "-t", str(threads), "-f"]
        port = _port(params)
        if port:
            argv += ["-n", str(port)]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in (output or "").splitlines():
                m = re.search(r"ACCOUNT FOUND:\s*\[([\w-]+)\]\s+Host:\s*(\S+)\s+"
                              r"User:\s*(\S+)\s+Password:\s*(\S+)", line)
                if m:
                    findings.append(self.finding(
                        m.group(2),
                        f"Valid {m.group(1)} credential: {m.group(3)}",
                        Severity.CRITICAL,
                        description="Medusa found a working credential.",
                        evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class JohnAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="john", category="password", kind="external", binary="john",
        description="Crack password hashes in a local file with John the Ripper, "
                    "or show previously cracked results.",
        network=False, target_param="file",
        params=[
            ParamSpec("file", required=True, description="Hash file to crack"),
            ParamSpec("wordlist", description="Path to wordlist (optional)"),
            ParamSpec("format", description="Hash format, e.g. raw-md5 (optional)"),
            ParamSpec("mode", default="crack", enum=["crack", "show"],
                      description="Crack, or show cracked passwords"),
        ])

    def build_argv(self, params):
        mode = _enum(params, "mode", "crack", {"crack", "show"})
        argv = ["john"]
        fmt = get_str(params, "format").strip()
        if fmt:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", fmt):
                raise ValueError(f"format contains illegal characters: {fmt!r}")
            argv.append("--format=" + fmt)
        if mode == "show":
            argv.append("--show")
        else:
            wordlist = get_str(params, "wordlist").strip()
            if wordlist:
                argv.append("--wordlist=" + _safe_path(wordlist, "wordlist"))
        argv.append(_safe_path(get_str(params, "file"), "file"))
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "file"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.match(r"(\S+)\s+\(([^)]+)\)$", s)
                if m and not s.lower().startswith(("loaded", "using", "will")):
                    findings.append(self.finding(
                        target, f"Cracked password for {m.group(2)}",
                        Severity.CRITICAL,
                        evidence=f"{m.group(2)}:{m.group(1)}"))
                    continue
                # --show output: user:password:uid:gid:...
                m = re.match(r"([^:\s]+):([^:\s]+):\d+:\d+:", s)
                if m:
                    findings.append(self.finding(
                        target, f"Cracked password for {m.group(1)}",
                        Severity.CRITICAL, evidence=s[:500]))
                    continue
                m = re.search(r"(\d+) password hashes cracked", s)
                if m:
                    findings.append(self.finding(
                        target, f"John cracked {m.group(1)} password hashes",
                        Severity.INFO if m.group(1) == "0" else Severity.HIGH,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HashcatAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="hashcat", category="password", kind="external", binary="hashcat",
        description="Crack hashes in a local file with hashcat (mode + attack type).",
        network=False, target_param="file",
        params=[
            ParamSpec("file", required=True, description="Hash file to crack"),
            ParamSpec("mode", type="integer", default=0,
                      description="Hashcat hash mode, e.g. 0=MD5, 1000=NTLM"),
            ParamSpec("attack", default="0", enum=["0", "1", "3", "6", "7"],
                      description="Attack mode: 0 dictionary, 3 brute-force, "
                                  "1/6/7 combinator/hybrid"),
            ParamSpec("wordlist", description="Path to wordlist / mask file"),
            ParamSpec("mask", description="Brute-force mask for attack 3, e.g. ?l?l?l?d?d"),
        ])

    def build_argv(self, params):
        try:
            mode = get_int(params, "mode", 0)
        except (TypeError, ValueError):
            raise ValueError("mode must be an integer")
        if not 0 <= mode <= 99999:
            raise ValueError(f"mode out of range: {mode}")
        attack = get_str(params, "attack", "0").strip() or "0"
        if attack not in {"0", "1", "3", "6", "7"}:
            raise ValueError(f"attack must be one of 0/1/3/6/7: {attack!r}")
        argv = ["hashcat", "-m", str(mode), "-a", attack,
                _safe_path(get_str(params, "file"), "file")]
        wordlist = get_str(params, "wordlist").strip()
        mask = get_str(params, "mask").strip()
        if attack == "3" and mask:
            if mask.startswith("-") or any(ord(c) < 32 for c in mask) \
                    or " " in mask:
                raise ValueError(f"mask contains illegal characters: {mask!r}")
            argv.append(mask)
        elif wordlist:
            argv.append(_safe_path(wordlist, "wordlist"))
        elif attack == "0":
            raise ValueError("wordlist is required for dictionary attack (attack=0)")
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "file"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                # Cracked line: <hash>:<plain>  (hash itself has no spaces;
                # salted formats may contain further colons before plain).
                m = re.match(r"^([0-9a-fA-F]{16,}(?::[^:\s]+)?):(\S+)$", s)
                if m and not s.lower().startswith(("hash", "status", "speed")):
                    findings.append(self.finding(
                        target, "Hash cracked", Severity.CRITICAL,
                        evidence=s[:500]))
                    continue
                m = re.match(r"Status\.+:\s*(\w+)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Hashcat status: {m.group(1)}",
                        Severity.HIGH if m.group(1).lower() == "cracked"
                        else Severity.INFO, evidence=s[:500]))
                m = re.match(r"Recovered\.+:\s*(\d+)/(\d+)", s)
                if m:
                    findings.append(self.finding(
                        target,
                        f"Hashcat recovered {m.group(1)}/{m.group(2)} hashes",
                        Severity.HIGH if int(m.group(1)) else Severity.INFO,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HashIdentifierAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="hash-identifier", category="password", kind="external",
        binary="hash-identifier",
        description="Identify the likely type of a hash string.",
        network=False, target_param="hash",
        params=[ParamSpec("hash", required=True,
                          description="Hash string to identify")])

    def build_argv(self, params):
        value = get_str(params, "hash").strip()
        if not value or value.startswith("-"):
            raise ValueError("hash is empty or must not start with '-'")
        if not re.fullmatch(r"[A-Za-z0-9+/=_\-$.:\[\]]+", value):
            raise ValueError(f"hash contains illegal characters: {value!r}")
        return ["hash-identifier", value]

    def parse(self, output, params):
        target, findings = get_str(params, "hash"), []
        section = None
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                low = s.lower()
                if "possible hashs" in low or "possible hashes" in low:
                    section = "possible"
                    continue
                if "least possible" in low:
                    section = "least"
                    continue
                m = re.match(r"\[\+\]\s*(.+)", s)
                if m and section:
                    findings.append(self.finding(
                        target,
                        f"{'Possible' if section == 'possible' else 'Less likely'} "
                        f"hash type: {m.group(1).strip()}",
                        Severity.INFO, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class EvilWinrmAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="evil-winrm", category="password", kind="external",
        binary="evil-winrm",
        description="Run a single command over WinRM on a host in scope with "
                    "supplied credentials (also confirms shell access).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Windows host in scope"),
            ParamSpec("username", required=True, description="Username"),
            ParamSpec("password", description="Password (optional)"),
            ParamSpec("port", type="integer",
                      description="WinRM port override (optional)"),
            ParamSpec("command", default="whoami",
                      description="Single command to run on the host"),
        ])

    def build_argv(self, params):
        argv = ["evil-winrm", "-i", safe_target(get_str(params, "target")),
                "-u", safe_target(get_str(params, "username"))]
        password = get_str(params, "password")
        if password:
            argv += ["-p", _secret(password, "password")]
        port = _port(params)
        if port:
            argv += ["-P", str(port)]
        command = get_str(params, "command", "whoami") or "whoami"
        if len(command) > 500 or any(ord(c) < 32 for c in command):
            raise ValueError("command is too long or contains control characters")
        # Single argv element: the shell on the far end parses it, we never do.
        argv += ["-c", command]
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "target"), []
        text = output or ""
        try:
            if re.search(r"Evil-WinRM shell|WinRM shell", text):
                findings.append(self.finding(
                    target, "WinRM shell access obtained", Severity.CRITICAL,
                    evidence="Evil-WinRM shell banner present"))
            command = get_str(params, "command", "whoami") or "whoami"
            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith(("*", "Evil-WinRM", "Info:", "Warning:")):
                    continue
                if s.lower() == command.lower():
                    continue
                findings.append(self.finding(
                    target, f"Command output: {s[:140]}", Severity.HIGH,
                    evidence=s[:500]))
                break
            if re.search(r"(?i)unauthorized|access denied|"
                         r"authentication failed", text) and not findings:
                findings.append(self.finding(
                    target, "WinRM authentication failed", Severity.MEDIUM,
                    evidence=text.strip().splitlines()[0][:500]
                    if text.strip() else ""))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


PASSWORD_ADAPTER_CLASSES = [
    HydraAdapter, MedusaAdapter, JohnAdapter, HashcatAdapter,
    HashIdentifierAdapter, EvilWinrmAdapter,
]
