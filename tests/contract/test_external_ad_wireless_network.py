"""Contract tests for AD + wireless + network-capture adapters.

Fixture/localhost only: no real network, AD or wireless activity. External
tools are exercised through argv construction, parser fixtures, garbage
input, and fake-binary stubs on PATH. Credential material in fixtures is
fake and must never appear in findings/metadata/raw_output.
"""
import os
import stat
import types

import pytest

from sentinel.adapters.base import _redact_argv
from sentinel.adapters.external_ad import AD_ADAPTER_CLASSES
from sentinel.adapters.external_network_capture import NETWORK_CAPTURE_ADAPTER_CLASSES
from sentinel.adapters.external_wireless import WIRELESS_ADAPTER_CLASSES
from sentinel.adapters.external_ad import (
    BloodhoundPythonAdapter, CertipyAdapter, ImpacketGetNPUsersAdapter,
    ImpacketGetUserSPNsAdapter, ImpacketPsexecAdapter,
    ImpacketSecretsdumpAdapter, ImpacketSmbexecAdapter,
    ImpacketWmiexecAdapter, KerbruteAdapter, LdapsearchAdapter,
    OnesixtyoneAdapter, SmbclientAdapter, SnmpwalkAdapter,
)
from sentinel.adapters.external_network_capture import (
    BettercapAdapter, Hping3Adapter, IkeScanAdapter, TcpdumpAdapter,
    TsharkAdapter, Zgrab2Adapter, ZmapAdapter,
)
from sentinel.adapters.external_wireless import (
    AircrackNgAdapter, AireplayNgAdapter, AirodumpNgAdapter,
    HcxdumptoolAdapter, KismetAdapter, ReaverAdapter, WifiteAdapter,
)
from sentinel.core.executor import Executor
from sentinel.core.models import Severity

ALL = AD_ADAPTER_CLASSES + WIRELESS_ADAPTER_CLASSES + NETWORK_CAPTURE_ADAPTER_CLASSES
PW = "Sup3rSecretPW!"
NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
LM = "aad3b435b51404eeaad3b435b51404ee"

AD_BASE = {"target": "dc01.corp.local", "domain": "corp.local",
           "username": "alice", "password": PW}

CASES = [
    # --- AD ---
    (ImpacketGetNPUsersAdapter, dict(AD_BASE),
     ["impacket-GetNPUsers", "-dc-ip", "dc01.corp.local", f"corp.local/alice:{PW}"],
     "Impacket v0.11.0 - Copyright Fortra\n"
     "Name    MemberOf  PasswordLastSet             LastLogon  UAC\n"
     "------  --------  --------------------------  ---------  ---\n"
     "svc-backup        2024-01-02 10:00:00.000000  <never>    0x410200\n"
     "[*] User bob doesn't have UF_DONT_REQUIRE_PREAUTH set\n",
     "AS-REP roastable account: svc-backup"),
    (ImpacketGetUserSPNsAdapter, dict(AD_BASE),
     ["impacket-GetUserSPNs", "-dc-ip", "dc01.corp.local", f"corp.local/alice:{PW}"],
     "ServicePrincipalName          Name     MemberOf  PasswordLastSet  LastLogon  Delegation\n"
     "----------------------------  -------  --------  ---------------  ---------  ----------\n"
     "MSSQLSvc/sql01.corp.local:1433  svc-sql            2024-01-02       <never>\n",
     "Kerberoastable SPN MSSQLSvc/sql01.corp.local:1433"),
    (ImpacketSecretsdumpAdapter, dict(AD_BASE),
     ["impacket-secretsdump", "-just-dc", f"corp.local/alice:{PW}@dc01.corp.local"],
     "Impacket v0.11.0 - Copyright Fortra\n"
     "[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\n"
     f"corp.local\\Administrator:500:{LM}:{NT}:::\n"
     f"corp.local\\krbtgt:502:{LM}:{'b' * 32}:::\n"
     "[*] Kerberos keys grabbed\n"
     f"corp.local\\krbtgt:aes256-cts-hmac-sha1-96:{'c' * 64}\n"
     "[*] Cleaning up...\n",
     "Credential material dumped (3 items)"),
    (ImpacketPsexecAdapter, dict(AD_BASE),
     ["impacket-psexec", f"corp.local/alice:{PW}@dc01.corp.local", "whoami"],
     "Impacket v0.11.0 - Copyright Fortra\n"
     "[*] Requesting shares on dc01.corp.local.....\n"
     "[*] Found writable share ADMIN$\n"
     "Microsoft Windows [Version 10.0.20348.1]\n"
     "corp\\alice\n",
     "Remote command execution via impacket-psexec"),
    (ImpacketSmbexecAdapter, dict(AD_BASE),
     ["impacket-smbexec", f"corp.local/alice:{PW}@dc01.corp.local", "whoami"],
     "Impacket v0.11.0 - Copyright Fortra\n"
     "[!] Launching semi-interactive shell - Careful what you execute\n"
     "C:\\Windows\\system32>whoami\n"
     "corp\\alice\n",
     "Remote command execution via impacket-smbexec"),
    (ImpacketWmiexecAdapter, dict(AD_BASE),
     ["impacket-wmiexec", f"corp.local/alice:{PW}@dc01.corp.local", "whoami"],
     "Impacket v0.11.0 - Copyright Fortra\n"
     "[*] SMBv3.0 dialect used\n"
     "corp\\alice\n",
     "Remote command execution via impacket-wmiexec"),
    (BloodhoundPythonAdapter, dict(AD_BASE),
     ["bloodhound-python", "-u", "alice", "-p", PW, "-d", "corp.local",
      "-dc", "dc01.corp.local", "-c", "Default", "--zip"],
     "INFO: Found AD domain: corp.local\n"
     "INFO: Found 42 users\n"
     "INFO: Found 17 computers\n"
     "INFO: Done in 00M 12S for collection\n",
     "BloodHound collected 42 users"),
    (CertipyAdapter, dict(AD_BASE),
     ["certipy", "find", "-u", "alice@corp.local", "-p", PW,
      "-dc-ip", "dc01.corp.local", "-stdout", "-vulnerable"],
     "Certificate Authorities\n"
     "  0\n"
     "    CA Name                             : CORP-CA\n"
     "Certificate Templates\n"
     "  0\n"
     "    Template Name                       : VulnTemplate\n"
     "    [!] Vulnerabilities\n"
     "      ESC1                              : Enrollee supplies subject\n",
     "AD CS misconfiguration ESC1"),
    (KerbruteAdapter,
     {"target": "dc01.corp.local", "domain": "corp.local",
      "users_file": "/tmp/users.txt"},
     ["kerbrute", "userenum", "--dc", "dc01.corp.local", "-d", "corp.local",
      "-t", "10", "--safe", "/tmp/users.txt"],
     "2024/01/01 10:00:00 >  [+] VALID USERNAME:       alice@corp.local\n"
     "2024/01/01 10:00:01 >  [+] VALID USERNAME:       bob@corp.local\n",
     "Valid username enumerated: alice@corp.local"),
    (LdapsearchAdapter,
     {"target": "dc01.corp.local", "base_dn": "DC=corp,DC=local",
      "attributes": "sAMAccountName,memberOf"},
     ["ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no",
      "-H", "ldap://dc01.corp.local:389", "-b", "DC=corp,DC=local",
      "(objectClass=user)", "sAMAccountName", "memberOf"],
     "dn: CN=Alice,CN=Users,DC=corp,DC=local\n"
     "sAMAccountName: alice\n"
     "memberOf: CN=Domain Admins,CN=Users,DC=corp,DC=local\n"
     "\n"
     "dn: CN=Bob,CN=Users,DC=corp,DC=local\n"
     "sAMAccountName: bob\n",
     "LDAP query returned 2 entries"),
    (SmbclientAdapter, {"target": "files01.corp.local"},
     ["smbclient", "-L", "files01.corp.local", "-N"],
     "Anonymous login successful\n"
     "\n\tSharename       Type      Comment\n"
     "\t---------       ----      -------\n"
     "\tADMIN$          Disk      Remote Admin\n"
     "\tpublic          Disk      Public share\n"
     "\tIPC$            IPC       Remote IPC\n",
     "Anonymous SMB login successful"),
    (SnmpwalkAdapter, {"target": "10.0.0.5"},
     ["snmpwalk", "-v2c", "-c", "public", "-t", "3", "-r", "1",
      "10.0.0.5", "1.3.6.1.2.1.1"],
     "SNMPv2-MIB::sysDescr.0 = STRING: Linux dc01 5.15.0 x86_64\n"
     "SNMPv2-MIB::sysName.0 = STRING: dc01\n",
     "SNMP community accepted (default 'public')"),
    (OnesixtyoneAdapter, {"target": "10.0.0.5",
                          "community_file": "/tmp/communities.txt"},
     ["onesixtyone", "-c", "/tmp/communities.txt", "-w", "10", "10.0.0.5"],
     "Scanning 1 hosts, 10 communities\n"
     "10.0.0.5 [private-community-value] Linux dc01 5.15.0\n",
     "SNMP community string accepted"),
    # --- wireless ---
    (AirodumpNgAdapter, {"interface": "wlan0mon", "channel": 6,
                         "bssid": "aa:bb:cc:dd:ee:ff"},
     ["airodump-ng", "--output-format", "csv", "-w", "sentinel-airodump",
      "--bssid", "AA:BB:CC:DD:EE:FF", "-c", "6", "wlan0mon"],
     "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
     "AA:BB:CC:DD:EE:FF, 2024-01-01 10:00:00, 2024-01-01 10:01:00, 6, 130, WPA2, CCMP, PSK, -42, 100, 0, 0.0.0.0, 7, LabWiFi,\n"
     "11:22:33:44:55:66, 2024-01-01 10:00:00, 2024-01-01 10:01:00, 1, 54, WEP, WEP, OPN, -70, 50, 10, 0.0.0.0, 6, OldNet,\n",
     "Wireless network: LabWiFi"),
    (AireplayNgAdapter, {"interface": "wlan0mon", "bssid": "AA:BB:CC:DD:EE:FF",
                         "client": "11:22:33:44:55:66", "count": 2},
     ["aireplay-ng", "-0", "2", "-a", "AA:BB:CC:DD:EE:FF",
      "-c", "11:22:33:44:55:66", "wlan0mon"],
     "10:00:00  Waiting for beacon frame (BSSID: AA:BB:CC:DD:EE:FF) on channel 6\n"
     "10:00:01  Sending DeAuth (code 7) to station -- BSSID: [AA:BB:CC:DD:EE:FF]\n"
     "10:00:01  Sending DeAuth (code 7) to station -- BSSID: [AA:BB:CC:DD:EE:FF]\n",
     "Deauthentication frames sent (2 bursts observed)"),
    (AircrackNgAdapter, {"capture_file": "/tmp/lab.cap",
                         "wordlist": "/tmp/words.txt",
                         "bssid": "AA:BB:CC:DD:EE:FF"},
     ["aircrack-ng", "-w", "/tmp/words.txt", "-b", "AA:BB:CC:DD:EE:FF",
      "/tmp/lab.cap"],
     "Opening /tmp/lab.cap\n"
     "Read 1234 packets.\n"
     "   #  BSSID              ESSID                     Encryption\n"
     "   1  AA:BB:CC:DD:EE:FF  LabWiFi                   WPA (1 handshake)\n"
     "KEY FOUND! [ correct-horse-battery ]\n",
     "Wireless key recovered (value not stored)"),
    (WifiteAdapter, {"interface": "wlan0mon", "bssid": "AA:BB:CC:DD:EE:FF",
                     "wordlist": "/tmp/words.txt"},
     ["wifite", "-i", "wlan0mon", "--bssid", "AA:BB:CC:DD:EE:FF",
      "--wpa", "--dict", "/tmp/words.txt"],
     "[+] LabWiFi (AA:BB:CC:DD:EE:FF) WPA handshake captured\n"
     "[+] cracked LabWiFi: correct-horse-battery\n",
     "Wireless credential recovered (value not stored)"),
    (KismetAdapter, {"interface": "wlan0mon"},
     ["kismet", "-c", "wlan0mon", "--no-ncurses-wrapper",
      "--log-prefix", "sentinel-kismet"],
     'INFO: Detected new wireless network "LabWiFi" bssid AA:BB:CC:DD:EE:FF channel 6\n'
     "ALERT: DEAUTHFLOOD deauthentication flood detected\n",
     "Wireless network detected: LabWiFi"),
    (HcxdumptoolAdapter, {"interface": "wlan0mon",
                          "output_file": "/tmp/capture.pcapng", "channel": 6},
     ["hcxdumptool", "-i", "wlan0mon", "-o", "/tmp/capture.pcapng",
      "--enable_status=1", "--channel=6"],
     "session summary\n"
     "3 PMKID captured\n"
     "2 EAPOL captured\n",
     "Wireless credential material captured"),
    (ReaverAdapter, {"interface": "wlan0mon", "bssid": "AA:BB:CC:DD:EE:FF",
                     "channel": 6},
     ["reaver", "-i", "wlan0mon", "-b", "AA:BB:CC:DD:EE:FF", "-d", "1",
      "-vv", "-c", "6"],
     "[+] Waiting for beacon from AA:BB:CC:DD:EE:FF\n"
     "[+] WPS PIN: '12345670'\n"
     "[+] WPA PSK: 'correct-horse-battery'\n",
     "WPS PIN/PSK recovered (values not stored)"),
    # --- network2 ---
    (BettercapAdapter, {"interface": "eth0", "probe_seconds": 5},
     ["bettercap", "-iface", "eth0", "-eval",
      "net.probe on; sleep 5; net.show; q"],
     "192.168.1.1  aa:bb:cc:dd:ee:01  gateway  Vendor Inc\n"
     "192.168.1.20  aa:bb:cc:dd:ee:20  workstation\n",
     "LAN host discovered: 192.168.1.1"),
    (TsharkAdapter, {"interface": "eth0", "count": 50, "duration": 5},
     ["tshark", "-i", "eth0", "-c", "50", "-a", "duration:5", "-n"],
     "    1   0.000000    10.0.0.2 -> 10.0.0.1    DNS 70 Standard query A example.com\n"
     "    2   0.010000    10.0.0.2 -> 10.0.0.3    HTTP 200 GET /login HTTP/1.1\n"
     "    3   0.020000    10.0.0.3 -> 10.0.0.2    TCP 60 80 -> 51000 [ACK]\n",
     "Captured 3 packets"),
    (TcpdumpAdapter, {"interface": "eth0", "count": 50,
                      "filter": "host 10.0.0.1"},
     ["tcpdump", "-i", "eth0", "-c", "50", "-nn", "-l", "host 10.0.0.1"],
     "tcpdump: listening on eth0, link-type EN10MB\n"
     "10:00:00.000000 IP 10.0.0.2.51000 > 10.0.0.1.53: 1234+ A? example.com. (29)\n"
     "10:00:00.100000 IP 10.0.0.2.51001 > 10.0.0.1.443: Flags [S], seq 1, length 0\n"
     "2 packets captured\n",
     "Captured 2 packets"),
    (Hping3Adapter, {"target": "10.0.0.5", "port": 443, "count": 3},
     ["hping3", "-c", "3", "-i", "u500000", "-S", "-p", "443", "10.0.0.5"],
     "HPING 10.0.0.5 (eth0 10.0.0.5): S set, 40 headers + 0 data bytes\n"
     "len=46 ip=10.0.0.5 ttl=64 DF id=0 sport=443 flags=SA seq=0 win=64240 rtt=1.2 ms\n"
     "--- 10.0.0.5 hping statistic ---\n"
     "3 packets transmitted, 1 packets received, 66% packet loss\n",
     "hping3 reply from 10.0.0.5 flags=SA"),
    (ZmapAdapter, {"target": "10.0.0.0/24", "port": 443},
     ["zmap", "-p", "443", "-B", "1M", "--max-results", "1000", "10.0.0.0/24"],
     "10.0.0.5\n10.0.0.9\n",
     "Host responding on TCP 443: 10.0.0.5"),
    (Zgrab2Adapter, {"target_file": "/tmp/targets.txt", "module": "http",
                     "port": 8080},
     ["zgrab2", "http", "--input-file", "/tmp/targets.txt",
      "--timeout", "10s", "--port", "8080"],
     '{"ip":"10.0.0.5","data":{"http":{"status":"success","result":'
     '{"response":{"status_line":"HTTP/1.1 200 OK"}}}}}\n',
     "zgrab2 http banner from 10.0.0.5"),
    (IkeScanAdapter, {"target": "10.0.0.1"},
     ["ike-scan", "-M", "--retry=1", "--timeout=2000", "10.0.0.1"],
     "Starting ike-scan 1.9.5 with 1 hosts\n"
     "10.0.0.1 Main Mode Handshake returned HDR=(CKY-R=abc) SA=(Enc=3DES Hash=SHA1 Group=2:modp1024 Auth=PSK LifeType=Seconds LifeDuration=28800)\n",
     "IKE Main Mode handshake from 10.0.0.1"),
]

INTRUSIVE = {
    "impacket-getnpusers", "impacket-getuserspns", "impacket-secretsdump",
    "impacket-psexec", "impacket-smbexec", "impacket-wmiexec",
    "bloodhound-python", "kerbrute", "onesixtyone",
    "aireplay-ng", "aircrack-ng", "wifite", "hcxdumptool", "reaver",
    "bettercap", "hping3", "zmap",
}


def test_pack_shape_and_metadata():
    assert len(AD_ADAPTER_CLASSES) == 13
    assert len(WIRELESS_ADAPTER_CLASSES) == 7
    assert len(NETWORK_CAPTURE_ADAPTER_CLASSES) == 7
    names = [c.spec.name for c in ALL]
    assert len(names) == len(set(names)) == 27
    for cls in ALL:
        assert cls.spec.kind == "external" and cls.spec.binary
        assert cls.os_support and isinstance(cls.os_support, tuple)
        assert cls.risk_class in ("passive", "active", "intrusive")
        assert cls.auth_requirement
        assert isinstance(cls.timeout_seconds, int) and cls.timeout_seconds > 0
        assert cls.version_args
    assert {c.spec.name for c in ALL if c.risk_class == "intrusive"} == INTRUSIVE
    assert {c.spec.category for c in AD_ADAPTER_CLASSES} == {"active-directory"}
    assert {c.spec.category for c in WIRELESS_ADAPTER_CLASSES} == {"wireless"}
    assert {c.spec.category for c in NETWORK_CAPTURE_ADAPTER_CLASSES} == {"network"}
    # AD + targeted network tools are scope-gated on target.
    for cls in AD_ADAPTER_CLASSES:
        assert cls.spec.network and cls.spec.target_param == "target"
    for cls in (Hping3Adapter, ZmapAdapter, IkeScanAdapter):
        assert cls.spec.network and cls.spec.target_param == "target"


@pytest.mark.parametrize("cls,params,expected,fixture,title", CASES,
                         ids=[c[0].spec.name for c in CASES])
def test_argv_and_parser(cls, params, expected, fixture, title):
    adapter = cls()
    assert adapter.build_argv(dict(params)) == expected
    findings = adapter.parse(fixture, dict(params))
    assert findings, f"{cls.spec.name} parser produced no findings"
    assert any(title in f.title for f in findings), [f.title for f in findings]
    for f in findings:
        assert f.tool == cls.spec.name
        assert isinstance(f.severity, Severity)
    # No fake credential material in any finding field.
    blob = " ".join(f"{f.title} {f.description} {f.evidence}" for f in findings)
    for secret in (PW, NT, LM, "correct-horse-battery", "12345670",
                   "private-community-value"):
        assert secret not in blob, f"{cls.spec.name} leaked {secret!r}"


@pytest.mark.parametrize("cls,params,expected,fixture,title", CASES,
                         ids=[c[0].spec.name for c in CASES])
def test_parser_garbage_safety(cls, params, expected, fixture, title):
    adapter = cls()
    for garbage in ("", "garbage\n\x00\xff not a tool output", "[]" * 500,
                    "a:b:c:d:e:f\n" * 100):
        assert isinstance(adapter.parse(garbage, dict(params)), list)
        assert isinstance(adapter.parse(None, dict(params)), list)


# Flag-injection / validation: mutate one field per adapter to a hostile value.
INJECTION = [
    (ImpacketGetNPUsersAdapter, dict(AD_BASE, target="-dc-ip")),
    (ImpacketGetNPUsersAdapter, dict(AD_BASE, domain="-evil.local")),
    (ImpacketGetNPUsersAdapter, dict(AD_BASE, username="-alice")),
    (ImpacketGetUserSPNsAdapter, dict(AD_BASE, target="dc01;rm")),
    (ImpacketSecretsdumpAdapter, dict(AD_BASE, hash="not-a-hash")),
    (ImpacketSecretsdumpAdapter, dict(AD_BASE, password=PW, hash=f":{NT}")),
    (ImpacketPsexecAdapter, dict(AD_BASE, command="-rf")),
    (ImpacketSmbexecAdapter, dict(AD_BASE, username="alice bob")),
    (ImpacketWmiexecAdapter, dict(AD_BASE, domain="corp")),
    (BloodhoundPythonAdapter, dict(AD_BASE, collection="Everything")),
    (BloodhoundPythonAdapter, dict(AD_BASE, password="")),
    (CertipyAdapter, dict(AD_BASE, target="https://dc01.corp.local")),
    (KerbruteAdapter, {"target": "dc01.corp.local", "domain": "corp.local",
                       "users_file": "-oProxyCommand"}),
    (KerbruteAdapter, {"target": "dc01.corp.local", "domain": "corp.local",
                       "mode": "passwordspray", "users_file": "/tmp/u.txt"}),
    (LdapsearchAdapter, {"target": "dc01.corp.local", "base_dn": "-b"}),
    (LdapsearchAdapter, {"target": "dc01.corp.local",
                         "base_dn": "DC=corp,DC=local", "filter": "-x"}),
    (LdapsearchAdapter, {"target": "dc01.corp.local",
                         "base_dn": "DC=corp,DC=local",
                         "bind_dn": "CN=alice,DC=corp,DC=local"}),  # no pw file
    (SmbclientAdapter, {"target": "files01.corp.local", "share": "-c"}),
    (SmbclientAdapter, {"target": "files01.corp.local", "username": "alice"}),
    (SnmpwalkAdapter, {"target": "10.0.0.5", "version": "3"}),
    (SnmpwalkAdapter, {"target": "10.0.0.5", "oid": "-c"}),
    (OnesixtyoneAdapter, {"target": "-c"}),
    (AirodumpNgAdapter, {"interface": "-w"}),
    (AireplayNgAdapter, {"interface": "wlan0mon"}),  # bssid required
    (AircrackNgAdapter, {"capture_file": "-w", "wordlist": "/tmp/w.txt"}),
    (WifiteAdapter, {"interface": "wlan0mon"}),  # must scope to one AP
    (KismetAdapter, {"interface": "wlan0;id"}),
    (HcxdumptoolAdapter, {"interface": "wlan0mon", "output_file": "-o"}),
    (ReaverAdapter, {"interface": "wlan0mon", "bssid": "AA:BB:CC:DD:EE:FF",
                     "pin": "12ab"}),
    (BettercapAdapter, {"interface": "-eval"}),
    (TsharkAdapter, {"interface": "eth0", "display_filter": "-Y"}),
    (TcpdumpAdapter, {"interface": "eth0", "filter": "-w /tmp/x"}),
    (Hping3Adapter, {"target": "--flood"}),
    (Hping3Adapter, {"target": "10.0.0.5", "mode": "flood"}),
    (ZmapAdapter, {"target": "10.0.0.0/33"}),
    (ZmapAdapter, {"target": "-B"}),
    (Zgrab2Adapter, {"target_file": "/tmp/t.txt", "module": "http;id"}),
    (IkeScanAdapter, {"target": "--aggressive"}),
]


@pytest.mark.parametrize("cls,params", INJECTION,
                         ids=[f"{c[0].spec.name}-{i}" for i, c in enumerate(INJECTION)])
def test_injection_rejected(cls, params):
    with pytest.raises(ValueError):
        cls().build_argv(dict(params))


@pytest.mark.parametrize("bad_mac", ["ZZ:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE",
                                     "AA:BB:CC:DD:EE:FF:00", "-a",
                                     "AABBCCDDEEFF", "AA.BB.CC.DD.EE.FF"])
def test_mac_validation(bad_mac):
    with pytest.raises(ValueError):
        AireplayNgAdapter().build_argv(
            {"interface": "wlan0mon", "bssid": bad_mac})
    with pytest.raises(ValueError):
        ReaverAdapter().build_argv(
            {"interface": "wlan0mon", "bssid": bad_mac})


def test_mac_normalisation_and_channel_validation():
    argv = AirodumpNgAdapter().build_argv(
        {"interface": "wlan0mon", "bssid": "aa-bb-cc-dd-ee-ff", "channel": 36})
    assert "AA:BB:CC:DD:EE:FF" in argv and "36" in argv
    for bad_channel in (0 - 1, 166, 999, "six"):
        if bad_channel == -1:
            params = {"interface": "wlan0mon", "channel": -1}
        else:
            params = {"interface": "wlan0mon", "channel": bad_channel}
        with pytest.raises(ValueError):
            AirodumpNgAdapter().build_argv(params)
    for ok_channel in (1, 6, 149, 165):
        AirodumpNgAdapter().build_argv(
            {"interface": "wlan0mon", "channel": ok_channel})


def test_caps_enforced():
    assert "10" in AireplayNgAdapter().build_argv(
        {"interface": "wlan0mon", "bssid": "AA:BB:CC:DD:EE:FF", "count": 9999})
    assert Hping3Adapter().build_argv(
        {"target": "10.0.0.5", "count": 9999})[2] == "10"
    assert "1000" in TsharkAdapter().build_argv(
        {"interface": "eth0", "count": 99999})
    assert "duration:60" in TsharkAdapter().build_argv(
        {"interface": "eth0", "duration": 9999})
    assert "10000" in ZmapAdapter().build_argv(
        {"target": "10.0.0.0/24", "max_results": 999999})
    assert "sleep 30" in BettercapAdapter().build_argv(
        {"interface": "eth0", "probe_seconds": 9999})[-1]


def test_credential_argv_shapes_redacted_by_base():
    # -p shapes (bloodhound/certipy), -c community (snmpwalk), -p PIN (reaver)
    for cls, params in [
            (BloodhoundPythonAdapter, dict(AD_BASE)),
            (CertipyAdapter, dict(AD_BASE)),
            (SnmpwalkAdapter, {"target": "10.0.0.5", "community": PW}),
            (ReaverAdapter, {"interface": "wlan0mon",
                             "bssid": "AA:BB:CC:DD:EE:FF", "pin": "12345670"})]:
        redacted = _redact_argv(cls().build_argv(dict(params)))
        assert PW not in " ".join(redacted)
        assert "12345670" not in " ".join(redacted)
        assert "***" in redacted
    # Raw-password shapes base cannot redact are not offered at all:
    # ldapsearch/smbclient reject username-without-file (covered above) and
    # kerbrute has no passwordspray mode (covered above).


def test_secretsdump_parser_never_emits_credential_material():
    fixture = next(c[3] for c in CASES if c[0] is ImpacketSecretsdumpAdapter)
    findings = ImpacketSecretsdumpAdapter().parse(fixture, dict(AD_BASE))
    assert findings and findings[0].severity == Severity.CRITICAL
    blob = " ".join(f"{f.title} {f.description} {f.evidence} {f.target}"
                    for f in findings)
    for secret in (NT, LM, "b" * 32, "c" * 64, PW):
        assert secret not in blob
    assert "2 ntlm hashes" in blob and "1 kerberos keys" in blob


def test_roast_hashes_redacted_in_findings():
    asrep = ImpacketGetNPUsersAdapter().parse(
        f"$krb5asrep$23$svc-backup@CORP.LOCAL:{'d' * 64}\n", dict(AD_BASE))
    assert asrep and "svc-backup" in asrep[0].title
    assert "d" * 64 not in asrep[0].evidence
    tgs = ImpacketGetUserSPNsAdapter().parse(
        f"$krb5tgs$23$*svc-sql$CORP.LOCAL$MSSQLSvc/sql01*:{'e' * 64}\n",
        dict(AD_BASE))
    assert tgs and "e" * 64 not in tgs[0].evidence


# --- fake-binary end-to-end (stub on PATH, real Executor, no network) ---

def _write_stub(tmp_path, binary, fixture):
    stub = tmp_path / binary
    stub.write_text("#!/bin/sh\ncat <<'SENTINEL_EOF'\n" + fixture +
                    "SENTINEL_EOF\n")
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)


@pytest.mark.parametrize("cls_name", [
    "impacket-secretsdump", "bloodhound-python", "aircrack-ng",
    "tshark", "ldapsearch", "reaver",
])
def test_fake_binary_e2e(cls_name, tmp_path, monkeypatch):
    cls, params, _argv, fixture, title = next(
        c for c in CASES if c[0].spec.name == cls_name)
    _write_stub(tmp_path, cls.spec.binary, fixture)
    monkeypatch.setenv(
        "PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")
    ctx = types.SimpleNamespace(executor=Executor(), timeout=10)
    result = cls().execute(ctx, dict(params))
    assert result.ok, result.error
    assert result.tool == cls_name
    assert result.metadata["argv"][0] == cls.spec.binary
    assert any(title in f.title for f in result.findings)
    # Secrets must not survive anywhere in the result.
    blob = " ".join(result.metadata["argv"]) + result.raw_output + " ".join(
        f"{f.title} {f.description} {f.evidence}" for f in result.findings)
    for secret in (PW, NT, LM, "correct-horse-battery", "12345670"):
        assert secret not in blob, f"{cls_name} leaked {secret!r} via execute()"
