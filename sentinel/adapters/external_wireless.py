"""External wireless adapters for N0PERM SENTINEL .

Category ``wireless``: airodump-ng, aireplay-ng, aircrack-ng, wifite,
kismet, hcxdumptool, reaver. LAB / AUTHORISED USE ONLY: these tools need a
monitor-mode interface and (except offline aircrack-ng) transmit or capture
802.11 traffic. Only run them against wireless networks you own or are
explicitly authorised to assess, in a lab or scoped engagement. Attack /
capture tools carry ``risk_class="intrusive"`` so the policy layer can
require explicit approval; passive survey tools are ``"active"`` (they
still need root + monitor mode).

Scope note: interface/BSSID targets cannot be checked by the host/domain
scope system, so these adapters use ``network=False`` with
``target_param="interface"`` (aircrack-ng: ``"capture_file"``) and rely on
the intrusive-approval gate plus operator authorisation. Flagged for the
coordinator: a MAC/ESSID allowlist would be the proper scope primitive.

Validation: interface names, BSSID/client MACs (colon or hyphen form,
normalised to colon uppercase), channel 1-165, ESSIDs and file paths are
strictly validated; every value is a single argv element and values
starting with ``-`` are rejected (flag-injection defence).

Credential safety: parsers never emit recovered keys/PSKs/PINs into
findings (status/counts only), and ``execute()`` post-scrubs key material
patterns from ``raw_output``. Parsers never raise on garbage input.

Adapter metadata: ``os_support`` tuple, ``risk_class``
"passive"/"active"/"intrusive", ``auth_requirement``, ``timeout_seconds``,
``version_args``.
"""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_bool, get_int, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,31}$")
_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
# Key material patterns scrubbed from raw_output / never emitted in findings.
_KEY_PATTERNS = [
    (re.compile(r"(KEY FOUND!\s*\[)[^\]]*(\])"), r"\1***\2"),
    (re.compile(r"(WPA PSK:\s*')[^']*(')"), r"\1***\2"),
    (re.compile(r"(WPS PIN:\s*')[^']*(')"), r"\1***\2"),
    (re.compile(r"(?i)((?:password|psk|key)\s*[:=]\s*)\S+"), r"\1***"),
]


def _interface(params, required=True):
    v = get_str(params, "interface").strip()
    if not v:
        if required:
            raise ValueError("interface is required")
        return ""
    if not _IFACE_RE.match(v):
        raise ValueError(f"invalid interface name: {v!r}")
    return v


def _mac(params, name, required=False):
    v = get_str(params, name).strip()
    if not v:
        if required:
            raise ValueError(f"{name} is required")
        return ""
    if not _MAC_RE.match(v):
        raise ValueError(f"{name} must be a MAC address (AA:BB:CC:DD:EE:FF): {v!r}")
    return v.replace("-", ":").upper()


def _channel(params, required=False):
    raw = params.get("channel")
    if raw in (None, "", 0):
        if required:
            raise ValueError("channel is required")
        return None
    try:
        v = get_int(params, "channel", 0)
    except (TypeError, ValueError):
        raise ValueError("channel must be an integer")
    if not 1 <= v <= 165:
        raise ValueError(f"channel out of range (1-165): {v}")
    return v


def _essid(params, required=False):
    v = get_str(params, "essid").strip()
    if not v:
        if required:
            raise ValueError("essid is required")
        return ""
    if v.startswith("-") or len(v) > 32 or any(ord(c) < 32 for c in v):
        raise ValueError(f"invalid essid: {v!r}")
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


class _WirelessAdapter(ExternalAdapter):
    """ExternalAdapter + key-material scrub of raw_output."""

    def execute(self, ctx, params):
        result = super().execute(ctx, params)
        if result.raw_output:
            out = result.raw_output
            for pattern, repl in _KEY_PATTERNS:
                out = pattern.sub(repl, out)
            result.raw_output = out
        return result


def _iface_params(extra=()):
    return [ParamSpec("interface", required=True,
                      description="Monitor-mode wireless interface (lab/authorised only)"),
            *extra]


# ---------------------------------------------------------------------------
# Survey / capture
# ---------------------------------------------------------------------------

class AirodumpNgAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="airodump-ng", category="wireless", kind="external",
        binary="airodump-ng",
        description="Lab/authorised wireless survey: passive 802.11 capture "
                    "listing nearby APs/clients (CSV output). Bounded by "
                    "executor timeout; monitor mode + root required.",
        network=False, target_param="interface",
        params=_iface_params([
            ParamSpec("bssid", description="Limit capture to one AP BSSID (MAC)"),
            ParamSpec("channel", type="integer", description="Channel 1-165 (optional)"),
            ParamSpec("output_prefix", default="sentinel-airodump",
                      description="Capture file prefix"),
        ]))
    os_support = ("linux",)
    risk_class = "active"
    auth_requirement = "root + monitor-mode interface"
    timeout_seconds = 120
    version_args = ["--help"]

    def build_argv(self, params):
        argv = [self.spec.binary, "--output-format", "csv",
                "-w", _path(params, "output_prefix") or "sentinel-airodump"]
        bssid = _mac(params, "bssid")
        if bssid:
            argv += ["--bssid", bssid]
        channel = _channel(params)
        if channel:
            argv += ["-c", str(channel)]
        argv.append(_interface(params))
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "interface"), []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                # CSV AP row: BSSID, first, last, channel, speed, privacy,
                # cipher, auth, power, beacons, iv, lanip, idlen, essid, key
                parts = [p.strip() for p in s.split(",")]
                if len(parts) >= 14 and _MAC_RE.match(parts[0]):
                    bssid, channel, privacy, essid = parts[0], parts[3], parts[5], parts[13]
                    if privacy.upper().startswith("WEP"):
                        sev, note = Severity.HIGH, "WEP encryption (broken)"
                    elif privacy.upper() in ("OPN", "OPEN", ""):
                        sev, note = Severity.MEDIUM, "open network (no encryption)"
                    else:
                        sev, note = Severity.INFO, privacy
                    findings.append(self.finding(
                        bssid, f"Wireless network: {essid or '(hidden)'} [{note}]",
                        sev, evidence=f"BSSID {bssid} channel {channel} "
                                      f"privacy {privacy} ESSID {essid or '(hidden)'}"))
                    continue
                if re.search(r"WPA handshake:\s*([0-9A-Fa-f:]{17})", s):
                    m = re.search(r"WPA handshake:\s*([0-9A-Fa-f:]{17})", s)
                    findings.append(self.finding(
                        m.group(1).upper(), "WPA handshake captured",
                        Severity.MEDIUM,
                        description="Handshake material captured for offline "
                                    "analysis (not stored).",
                        evidence=f"WPA handshake for {m.group(1).upper()}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class KismetAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="kismet", category="wireless", kind="external", binary="kismet",
        description="Lab/authorised wireless survey: passive 802.11 "
                    "detection/IDS with Kismet (no ncurses UI). Root + "
                    "monitor-mode interface required.",
        network=False, target_param="interface",
        params=_iface_params([
            ParamSpec("log_prefix", default="sentinel-kismet",
                      description="Log file prefix"),
        ]))
    os_support = ("linux", "darwin")
    risk_class = "active"
    auth_requirement = "root + monitor-mode interface"
    timeout_seconds = 120
    version_args = ["--version"]

    def build_argv(self, params):
        return [self.spec.binary, "-c", _interface(params),
                "--no-ncurses-wrapper",
                "--log-prefix", _path(params, "log_prefix") or "sentinel-kismet"]

    def parse(self, output, params):
        target, findings, seen = get_str(params, "interface"), [], set()
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                m = re.search(r'Detected new wireless network "([^"]*)".*?'
                              r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", s)
                if m and m.group(2).upper() not in seen:
                    seen.add(m.group(2).upper())
                    findings.append(self.finding(
                        m.group(2).upper(),
                        f"Wireless network detected: {m.group(1) or '(hidden)'}",
                        Severity.INFO,
                        evidence=f"ESSID {m.group(1) or '(hidden)'} BSSID {m.group(2).upper()}"))
                    continue
                if re.search(r"DEAUTHFLOOD|deauthentication flood", s, re.I):
                    findings.append(self.finding(
                        target, "Possible deauthentication flood detected",
                        Severity.HIGH, evidence=s[:300]))
                elif re.search(r"CRYPTODROP|WEP.*weak|weak IV", s, re.I):
                    findings.append(self.finding(
                        target, "Weak wireless encryption alert", Severity.MEDIUM,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HcxdumptoolAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="hcxdumptool", category="wireless", kind="external",
        binary="hcxdumptool",
        description="Lab/authorised assessment: capture PMKID/handshake "
                    "material to a pcapng file for offline analysis. "
                    "Intrusive: actively probes APs. Root + monitor mode.",
        network=False, target_param="interface",
        params=_iface_params([
            ParamSpec("output_file", required=True,
                      description="Output pcapng capture file"),
            ParamSpec("channel", type="integer", description="Channel 1-165 (optional)"),
        ]))
    os_support = ("linux",)
    risk_class = "intrusive"
    auth_requirement = "root + monitor-mode interface"
    timeout_seconds = 180
    version_args = ["--version"]

    def build_argv(self, params):
        argv = [self.spec.binary, "-i", _interface(params),
                "-o", _path(params, "output_file", required=True),
                "--enable_status=1"]
        channel = _channel(params)
        if channel:
            argv.append(f"--channel={channel}")
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "interface"), []
        try:
            text = output or ""
            pmkid = len(re.findall(r"PMKID", text))
            # Status lines report counts; prefer explicit counters.
            m = re.search(r"(\d+)\s+PMKID", text)
            if m:
                pmkid = int(m.group(1))
            handshakes = 0
            m = re.search(r"(\d+)\s+(?:EAPOL|handshake)", text, re.I)
            if m:
                handshakes = int(m.group(1))
            if pmkid or handshakes:
                findings.append(self.finding(
                    target, "Wireless credential material captured",
                    Severity.HIGH,
                    description="PMKID/handshake material written to the "
                                "capture file for offline analysis (values "
                                "not stored in findings).",
                    evidence=f"PMKID count: {pmkid}; handshake/EAPOL count: {handshakes}"))
            for line in text.splitlines():
                m = re.search(r"\[([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\].*?"
                              r"(?:ESSID[: ]+)?(\S+)?", line)
                if m and "FOUND" in line.upper():
                    findings.append(self.finding(
                        m.group(1).upper(), "Access point observed by hcxdumptool",
                        Severity.INFO, evidence=f"BSSID {m.group(1).upper()}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# ---------------------------------------------------------------------------
# Attack tools (intrusive, approval-gated)
# ---------------------------------------------------------------------------

class AireplayNgAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="aireplay-ng", category="wireless", kind="external",
        binary="aireplay-ng",
        description="Lab/authorised assessment ONLY: send a small, capped "
                    "number of deauthentication frames (or injection test) "
                    "against your own AP/client. Intrusive.",
        network=False, target_param="interface",
        params=_iface_params([
            ParamSpec("mode", default="deauth", enum=["deauth", "test"],
                      description="deauth (capped count) or injection test"),
            ParamSpec("bssid", description="Target AP BSSID (MAC; required for deauth)"),
            ParamSpec("client", description="Target client MAC (optional)"),
            ParamSpec("count", type="integer", default=1,
                      description="Deauth bursts (capped 1-10)"),
        ]))
    os_support = ("linux",)
    risk_class = "intrusive"
    auth_requirement = "root + monitor-mode interface"
    timeout_seconds = 60
    version_args = ["--help"]

    def build_argv(self, params):
        mode = _enum(params, "mode", "deauth", {"deauth", "test"})
        iface = _interface(params)
        if mode == "test":
            return [self.spec.binary, "-9", iface]
        bssid = _mac(params, "bssid", required=True)
        count = _capped(params, "count", 1, 1, 10)
        argv = [self.spec.binary, "-0", str(count), "-a", bssid]
        client = _mac(params, "client")
        if client:
            argv += ["-c", client]
        argv.append(iface)
        return argv

    def parse(self, output, params):
        target = _mac(params, "bssid") or get_str(params, "interface")
        findings = []
        try:
            text = output or ""
            sent = len(re.findall(r"Sending DeAuth", text))
            if sent:
                findings.append(self.finding(
                    target, f"Deauthentication frames sent ({sent} bursts observed)",
                    Severity.HIGH,
                    description="Clients of the target AP were deauthenticated "
                                "(authorised lab test).",
                    evidence=f"Sending DeAuth lines: {sent}"))
            m = re.search(r"Injection is working!", text)
            if m:
                findings.append(self.finding(
                    target, "Packet injection working on interface",
                    Severity.MEDIUM, evidence="Injection is working!"))
            m = re.search(r"(\d+)/(\d+):\s*(\d+)%", text)
            if m and not findings:
                findings.append(self.finding(
                    target, f"Injection test result {m.group(3)}%",
                    Severity.INFO, evidence=m.group(0)))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class AircrackNgAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="aircrack-ng", category="wireless", kind="external",
        binary="aircrack-ng",
        description="Offline dictionary attack against a captured WPA/WEP "
                    "handshake file from an authorised assessment. "
                    "Recovered key is never stored in findings.",
        network=False, target_param="capture_file",
        params=[
            ParamSpec("capture_file", required=True,
                      description="Capture file (.cap/.pcap) with handshake"),
            ParamSpec("wordlist", required=True, description="Password wordlist file"),
            ParamSpec("bssid", description="Target AP BSSID (MAC, optional)"),
            ParamSpec("essid", description="Target ESSID (optional)"),
        ])
    os_support = ("linux", "darwin", "windows")
    risk_class = "intrusive"
    auth_requirement = "none (offline)"
    timeout_seconds = 900
    version_args = ["--help"]

    def build_argv(self, params):
        argv = [self.spec.binary, "-w", _path(params, "wordlist", required=True)]
        bssid = _mac(params, "bssid")
        if bssid:
            argv += ["-b", bssid]
        essid = _essid(params)
        if essid:
            argv += ["-e", essid]
        argv.append(_path(params, "capture_file", required=True))
        return argv

    def parse(self, output, params):
        target, findings = get_str(params, "capture_file"), []
        try:
            text = output or ""
            if re.search(r"KEY FOUND!", text):
                findings.append(self.finding(
                    target, "Wireless key recovered (value not stored)",
                    Severity.CRITICAL,
                    description="aircrack-ng recovered the network key from "
                                "the capture; rotate the PSK. Key value is "
                                "deliberately not stored.",
                    evidence="KEY FOUND! [ *** ] (redacted)"))
            elif re.search(r"Passphrase not in dictionary", text):
                findings.append(self.finding(
                    target, "Passphrase not in dictionary", Severity.INFO,
                    evidence="Passphrase not in dictionary"))
            m = re.search(r"\((\d+) handshake", text)
            if m:
                findings.append(self.finding(
                    target, f"Capture contains {m.group(1)} handshake(s)",
                    Severity.INFO, evidence=f"({m.group(1)} handshake"))
            if re.search(r"No valid WPA handshakes|0 handshake", text) and not findings:
                findings.append(self.finding(
                    target, "No valid handshake in capture", Severity.INFO,
                    evidence="no valid WPA handshake"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class WifiteAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="wifite", category="wireless", kind="external", binary="wifite",
        description="Lab/authorised assessment ONLY: automated wireless "
                    "attack against a single specified AP (WPA/WPS). "
                    "Intrusive; root + monitor mode required.",
        network=False, target_param="interface",
        params=_iface_params([
            ParamSpec("bssid", description="Target AP BSSID (MAC)"),
            ParamSpec("essid", description="Target ESSID"),
            ParamSpec("wordlist", description="Dictionary file for WPA attack"),
            ParamSpec("attack", default="wpa", enum=["wpa", "wps", "pmkid"],
                      description="Attack type"),
        ]))
    os_support = ("linux",)
    risk_class = "intrusive"
    auth_requirement = "root + monitor-mode interface"
    timeout_seconds = 900
    version_args = ["--help"]

    def build_argv(self, params):
        bssid, essid = _mac(params, "bssid"), _essid(params)
        if not bssid and not essid:
            raise ValueError("give bssid and/or essid: wifite must be "
                             "scoped to a single authorised AP")
        attack = _enum(params, "attack", "wpa", {"wpa", "wps", "pmkid"})
        argv = [self.spec.binary, "-i", _interface(params)]
        if bssid:
            argv += ["--bssid", bssid]
        if essid:
            argv += ["--essid", essid]
        if attack == "wpa":
            argv.append("--wpa")
        elif attack == "wps":
            argv += ["--wps", "--no-wpa"]
        else:
            argv += ["--pmkid", "--no-wpa"]
        wordlist = _path(params, "wordlist")
        if wordlist:
            argv += ["--dict", wordlist]
        return argv

    def parse(self, output, params):
        target = _mac(params, "bssid") or _essid(params) or get_str(params, "interface")
        findings = []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                if re.search(r"cracked|crack.*successful|KEY FOUND", s, re.I) \
                        and re.search(r"\[.\]|success|found", s, re.I):
                    findings.append(self.finding(
                        target, "Wireless credential recovered (value not stored)",
                        Severity.CRITICAL,
                        description="Wifite recovered the network credential; "
                                    "rotate the PSK / disable WPS.",
                        evidence="crack success reported (credential redacted)"))
                    break
                if re.search(r"handshake.*captured|captured.*handshake", s, re.I):
                    findings.append(self.finding(
                        target, "WPA handshake captured by wifite",
                        Severity.MEDIUM, evidence="handshake captured (material not stored)"))
                elif re.search(r"PMKID.*captured|captured.*PMKID", s, re.I):
                    findings.append(self.finding(
                        target, "PMKID captured by wifite", Severity.MEDIUM,
                        evidence="PMKID captured (material not stored)"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ReaverAdapter(_WirelessAdapter):
    spec = ToolSpec(
        name="reaver", category="wireless", kind="external", binary="reaver",
        description="Lab/authorised assessment ONLY: WPS PIN attack against "
                    "a single specified AP. Intrusive; root + monitor mode. "
                    "Recovered PIN/PSK are never stored in findings.",
        network=False, target_param="interface",
        params=_iface_params([
            ParamSpec("bssid", required=True, description="Target AP BSSID (MAC)"),
            ParamSpec("channel", type="integer", description="Channel 1-165 (optional)"),
            ParamSpec("pin", description="Known/partial WPS PIN to test (4 or 8 digits)"),
            ParamSpec("delay", type="integer", default=1,
                  description="Delay between PIN attempts in seconds (capped 0-60)"),
        ]))
    os_support = ("linux",)
    risk_class = "intrusive"
    auth_requirement = "root + monitor-mode interface"
    timeout_seconds = 900
    version_args = ["-h"]

    def build_argv(self, params):
        argv = [self.spec.binary, "-i", _interface(params),
                "-b", _mac(params, "bssid", required=True),
                "-d", str(_capped(params, "delay", 1, 0, 60)), "-vv"]
        channel = _channel(params)
        if channel:
            argv += ["-c", str(channel)]
        pin = get_str(params, "pin").strip()
        if pin:
            if not re.fullmatch(r"\d{4}|\d{8}", pin):
                raise ValueError("pin must be 4 or 8 digits")
            argv += ["-p", pin]
        return argv

    def parse(self, output, params):
        target = _mac(params, "bssid") or get_str(params, "interface")
        findings = []
        try:
            text = output or ""
            if re.search(r"WPS PIN:\s*'\d+'|WPA PSK:\s*'[^']+'", text):
                findings.append(self.finding(
                    target, "WPS PIN/PSK recovered (values not stored)",
                    Severity.CRITICAL,
                    description="Reaver recovered the WPS PIN and/or WPA PSK; "
                                "disable WPS and rotate the PSK.",
                    evidence="WPS PIN / WPA PSK recovered (redacted)"))
            elif re.search(r"AP rate limiting|detected AP rate limiting|"
                           r"WARNING:.*locked", text, re.I):
                findings.append(self.finding(
                    target, "WPS rate limiting / lockout observed",
                    Severity.MEDIUM,
                    evidence="AP rate limiting detected during reaver run"))
            m = re.findall(r"(\d+\.\d+)% complete", text)
            if m and not findings:
                findings.append(self.finding(
                    target, f"Reaver progress {m[-1]}% complete", Severity.INFO,
                    evidence=f"{m[-1]}% complete"))
            if re.search(r"WPS transaction failed|Failed to associate", text) and not findings:
                findings.append(self.finding(
                    target, "Reaver association/transaction failed",
                    Severity.INFO, evidence="WPS transaction failed"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


WIRELESS_ADAPTER_CLASSES = [
    AirodumpNgAdapter, AireplayNgAdapter, AircrackNgAdapter, WifiteAdapter,
    KismetAdapter, HcxdumptoolAdapter, ReaverAdapter,
]
