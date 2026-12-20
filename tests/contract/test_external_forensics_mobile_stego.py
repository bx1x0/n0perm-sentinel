"""Contract tests for forensics / mobile / stego external adapters.

Every adapter: argv construction, flag/shell injection rejection, parser
against a realistic fixture, parser survival on garbage. Plus fake-binary
integration (fls / adb / zsteg) through the real Executor. No network.
"""
from __future__ import annotations

import json
import os
import stat

import pytest

from sentinel.adapters.external_forensics import FORENSICS_ADAPTER_CLASSES
from sentinel.adapters.external_mobile import MOBILE_ADAPTER_CLASSES
from sentinel.adapters.external_stego import STEGO_ADAPTER_CLASSES
from sentinel.core.models import Severity

ALL_CLASSES = (FORENSICS_ADAPTER_CLASSES + MOBILE_ADAPTER_CLASSES +
               STEGO_ADAPTER_CLASSES)
BY_NAME = {cls.spec.name: cls for cls in ALL_CLASSES}

# name -> (params, expected argv, fixture output, min findings, needle)
CASES = {
    "fls": (
        {"file": "disk.img", "recursive": True},
        ["fls", "-r", "disk.img"],
        "r/r 12345: secret.txt\nd/d 16: docs\nr/r * 999: deleted.txt\n",
        3, "deleted.txt"),
    "icat": (
        {"file": "disk.img", "inode": 12345},
        ["icat", "disk.img", "12345"],
        "hello\npassword=hunter2\nhttps://example.com/login\n",
        3, "redacted"),
    "mmls": (
        {"file": "disk.img"}, ["mmls", "disk.img"],
        "      Slot      Start        End          Length       Description\n"
        "000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
        "002:  000:000   0000002048   0001050623   0001048576   NTFS / exFAT (0x07)\n"
        "003:  000:001   0001050624   0002099199   0001048576   Linux (0x83)\n",
        3, "NTFS"),
    "bulk-extractor": (
        {"file": "disk.img"},
        ["bulk_extractor", "-o", "bulk-extractor-output", "disk.img"],
        "1234\tuser@example.com\tcontext\n"
        "5678\thttps://example.com/x\tcontext\n"
        "bulk_extractor found 42 features\n",
        3, "user@example.com"),
    "photorec": (
        {"file": "disk.img"},
        ["photorec", "/log", "/d", "photorec-output", "/cmd", "disk.img",
         "partition_none,search"],
        "Recovering file /recup_dir.1/f0000001.jpg\n"
        "25 files saved in /recup_dir.1 directory.\n"
        "jpg: 20 files\n",
        3, "25"),
    "testdisk": (
        {"file": "disk.img"},
        ["testdisk", "/log", "/cmd", "disk.img,analyse"],
        " 1 P NTFS 0 1 1 1023 254 63 204800\nStructure: Ok\n",
        2, "NTFS"),
    "ddrescue": (
        {"file": "disk.img", "output_file": "rescued.img"},
        ["ddrescue", "disk.img", "rescued.img", "ddrescue.log"],
        "rescued: 512 MB, read errors: 3, pct rescued: 98.50%\n"
        "remaining time: 2m\n",
        3, "98.5"),
    "scalpel": (
        {"file": "disk.img"},
        ["scalpel", "-o", "scalpel-output", "disk.img"],
        "Carving file /scalpel-output/jpg/00000001.jpg\n"
        "12 files were carved\n",
        2, "carved 12"),
    "regripper": (
        {"file": "SYSTEM", "plugin": "userassist"},
        ["rip.pl", "-r", "SYSTEM", "-p", "userassist"],
        "ComputerName = WS-01\n"
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil = "
        "C:\\evil.exe\n"
        "password=letmein\n",
        3, "Persistence"),
    "log2timeline": (
        {"file": "disk.img"},
        ["log2timeline", "--storage-file", "timeline.plaso", "disk.img"],
        "Processing completed.\n1234 events extracted\n"
        "2024-01-01T10:00:00+00:00,LOG,File entry,/etc/passwd\n",
        3, "1234"),
    "chainsaw": (
        {"file": "evtx/", "rules": "rules/"},
        ["chainsaw", "hunt", "evtx/", "-r", "rules/", "--json"],
        json.dumps([{"name": "Mimikatz credential dumping",
                     "level": "high", "count": 2}]),
        2, "Mimikatz"),
    "hayabusa": (
        {"file": "evtx/"},
        ["hayabusa", "json-timeline", "-d", "evtx/", "-o", "-"],
        json.dumps({"Level": "high", "RuleTitle": "Suspicious Service "
                    "Install"}) + "\n" +
        json.dumps({"Level": "medium", "RuleTitle": "Failed Logon"}) + "\n",
        3, "Suspicious"),
    "velociraptor": (
        {"mode": "artifacts-list"},
        ["velociraptor", "artifacts", "list"],
        "Windows.System.Pslist\nLinux.Sys.Users\n",
        2, "Windows.System.Pslist"),
    "autopsy": (
        {}, ["autopsy", "--version"],
        "Autopsy 4.21.0\n",
        1, "Autopsy"),
    "apktool": (
        {"file": "app.apk"},
        ["apktool", "d", "-f", "-o", "apktool-output", "app.apk"],
        "I: Using Apktool 2.9.3 on app.apk\n"
        "I: Decoding AndroidManifest.xml with resources...\n"
        "W: Could not decode some resources\n",
        3, "Decoding"),
    "jadx": (
        {"file": "app.apk"},
        ["jadx", "-d", "jadx-output", "app.apk"],
        "INFO  - loading ...\nINFO  - done, 2 errors\n",
        2, "2 decompilation errors"),
    "apkleaks": (
        {"file": "app.apk"}, ["apkleaks", "-f", "app.apk"],
        "[AWS Access Key]\nAKIAIOSFODNN7EXAMPLE\n"
        "[URLs]\nhttps://api.example.com/v1\n",
        2, "redacted"),
    "mobsfscan": (
        {"file": "src/"}, ["mobsfscan", "--json", "src/"],
        json.dumps({"results": {
            "android_hardcoded_key": {
                "metadata": {"severity": "high",
                             "description": "Hardcoded secret key"},
                "files": [{"file_path": "Main.java"}]}},
            "errors": []}),
        1, "android_hardcoded_key"),
    "frida": (
        {"device": "usb", "applications": True},
        ["frida-ps", "-U", "-a"],
        "PID  Name\n1234 com.example.app\n5678 sshd\n",
        3, "com.example.app"),
    "objection": (
        {"package": "com.example.app", "command": "env"},
        ["objection", "-g", "com.example.app", "explore",
         "--startup-command", "env"],
        "Name: Example\nPackage: com.example.app\n"
        "Data Directory: /data/user/0/com.example.app\n",
        3, "com.example.app"),
    "adb": (
        {"mode": "permissions", "package": "com.example.app"},
        ["adb", "shell", "dumpsys", "package", "com.example.app"],
        "versionName=1.2.3\n"
        "android.permission.READ_SMS granted=true\n"
        "android.permission.CAMERA granted=true\n"
        "debuggable=true\n",
        4, "READ_SMS"),
    "stegseek": (
        {"file": "cover.jpg", "wordlist": "rockyou.txt"},
        ["stegseek", "cover.jpg", "rockyou.txt", "stegseek-output.txt"],
        'Found passphrase: "hunter2"\nOriginal filename: "secret.txt"\n',
        2, "redacted"),
    "zsteg": (
        {"file": "img.png"}, ["zsteg", "-a", "img.png"],
        'b1,rgb,lsb,xy .. text: "hello flag{abc123}"\n'
        "b2,r,msb,xy .. file: Zip archive data\n",
        2, "flag{abc123}"),
    "outguess": (
        {"file": "cover.jpg"},
        ["outguess", "-r", "cover.jpg", "outguess-output.txt"],
        "Reading cover.jpg....\nExtracting usable bits: 1234 bits\n",
        2, "Extracting"),
    "snow": (
        {"file": "cover.txt", "password": "pw123"},
        ["snow", "-C", "-p", "pw123", "cover.txt"],
        "meet me at https://example.com/x\n",
        2, "SNOW"),
    "ciphey": (
        {"file": "cipher.txt"}, ["ciphey", "-f", "cipher.txt", "-q"],
        "Format: Base64\nPossible plaintext: hello world\n",
        2, "hello world"),
    "featherduster": (
        {"file": "cipher.bin"}, ["featherduster", "cipher.bin"],
        "Block size: 16\nECB mode detected: repeated blocks found\n",
        2, "ECB"),
    "pngcheck": (
        {"file": "img.png"}, ["pngcheck", "-v", "img.png"],
        "chunk IHDR at offset 0x0c, length 13\n"
        "tEXt chunk: Comment=hello\n"
        "OK: img.png (800x600, 24-bit RGB, non-interlaced, 90.0%).\n",
        3, "tEXt"),
    "jpeginfo": (
        {"file": "img.jpg"}, ["jpeginfo", "-c", "img.jpg"],
        "img.jpg 800 x 600 24bit Exif  [OK]\nComment: hello\n",
        3, "800"),
}

INJECTIONS = {
    "fls": [{"file": "-r"}, {"file": "d.img", "offset": -1},
            {"file": "d.img", "offset": "1;id"}, {"file": "a;rm"}],
    "icat": [{"file": "-o", "inode": 1}, {"file": "d.img", "inode": -1},
             {"file": "d.img", "inode": "abc"},
             {"file": "d.img", "inode": "1|id"}],
    "mmls": [{"file": "--help"}, {"file": "a;rm"}, {"file": "$(id)"}],
    "bulk-extractor": [{"file": "-o"}, {"file": "d.img", "output_dir": "-x"},
                       {"file": "$(id)"}],
    "photorec": [{"file": "-cmd"}, {"file": "d.img", "output_dir": "/tmp/x;rm"}],
    "testdisk": [{"file": "disk.img,search"}, {"file": "-log"}],
    "ddrescue": [{"file": "d.img", "output_file": "-f"},
                 {"file": "a|b", "output_file": "o.img"}],
    "scalpel": [{"file": "d.img", "config": "-c"},
                {"file": "d.img", "output_dir": "`id`"}],
    "regripper": [{"file": "SYSTEM", "plugin": "evil;id"},
                  {"file": "SYSTEM", "plugin": "-p"}, {"file": "-r"}],
    "log2timeline": [{"file": "d.img", "storage_file": "-s"},
                     {"file": "a b.img"}],
    "chainsaw": [{"file": "evtx/", "rules": "-r"}, {"file": "--json"}],
    "hayabusa": [{"file": "-d"}, {"file": "evtx;id"}],
    "velociraptor": [{"mode": "query"}, {"mode": "artifacts-list;id"}],
    "autopsy": [{"mode": "start"}, {"mode": "--help;id"}],
    "apktool": [{"file": "-o"}, {"file": "a.apk", "output_dir": "a&b"}],
    "jadx": [{"file": "--output"}, {"file": "a.apk;id"}],
    "apkleaks": [{"file": "-f"}],
    "mobsfscan": [{"file": "a`id`"}, {"file": "-o"}],
    "frida": [{"device": "remote"}, {"device": "-U"}],
    "objection": [{"package": "-g"}, {"package": "com.example;id"},
                  {"package": "notapackage"},
                  {"package": "com.example.app", "command": "run"}],
    "adb": [{"mode": "shell"},
            {"mode": "permissions", "package": "bad"},
            {"mode": "permissions"},
            {"mode": "packages", "package": "-a"}],
    "stegseek": [{"file": "c.jpg", "wordlist": "-w"},
                 {"file": "-sf", "wordlist": "w.txt"}],
    "zsteg": [{"file": "-a"}, {"file": "i.png;id"}],
    "outguess": [{"file": "c.jpg", "output_file": "-o"}, {"file": "-r"}],
    "snow": [{"file": "-C"}, {"file": "c.txt", "password": "a\nb"}],
    "ciphey": [{"file": "-t"}],
    "featherduster": [{"file": "a;b"}],
    "pngcheck": [{"file": "-v"}],
    "jpeginfo": [{"file": "-c"}],
}

EXPECTED_CATEGORY = {}
for _cls in FORENSICS_ADAPTER_CLASSES:
    EXPECTED_CATEGORY[_cls.spec.name] = "forensics"
for _cls in MOBILE_ADAPTER_CLASSES:
    EXPECTED_CATEGORY[_cls.spec.name] = "mobile"
for _cls in STEGO_ADAPTER_CLASSES:
    EXPECTED_CATEGORY[_cls.spec.name] = "stego"

NO_TARGET = {"velociraptor", "autopsy", "frida", "objection", "adb"}
EXPECTED_BINARY = {
    "regripper": "rip.pl", "autopsy": "autopsy", "mobsfscan": "mobsfscan",
    "frida": "frida-ps", "snow": "snow",
    "bulk-extractor": "bulk_extractor",
}
GARBAGE = "\x00\xff {{{ ]]] not json at all\n-*- ???\n" + "x" * 5000


def test_counts_and_no_steghide_duplicate():
    assert len(FORENSICS_ADAPTER_CLASSES) == 14
    assert len(MOBILE_ADAPTER_CLASSES) == 7
    assert len(STEGO_ADAPTER_CLASSES) == 8
    assert len(ALL_CLASSES) == 29
    assert len(BY_NAME) == len(ALL_CLASSES), "duplicate tool names"
    assert "steghide" not in BY_NAME  # already in external_binary
    assert set(CASES) == set(BY_NAME), "every adapter needs a contract case"
    assert set(INJECTIONS) == set(BY_NAME)


@pytest.mark.parametrize("cls", ALL_CLASSES, ids=lambda c: c.spec.name)
def test_spec_sanity(cls):
    spec = cls.spec
    assert spec.kind == "external"
    assert spec.binary
    assert spec.category == EXPECTED_CATEGORY[spec.name]
    assert spec.network is False  # local file / local device only
    if spec.name in EXPECTED_BINARY:
        assert spec.binary == EXPECTED_BINARY[spec.name]
    param_names = [p.name for p in spec.params]
    assert len(param_names) == len(set(param_names))
    if spec.name in NO_TARGET:
        assert spec.target_param is None
    else:
        assert spec.target_param == "file"
        assert "file" in param_names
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
def test_injection_rejected(name):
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


def test_secrets_are_redacted():
    for name, secret in (("icat", "hunter2"),
                         ("apkleaks", "AKIAIOSFODNN7EXAMPLE"),
                         ("stegseek", "hunter2"),
                         ("regripper", "letmein")):
        params, _, fixture, _, _ = CASES[name]
        findings = BY_NAME[name]().parse(fixture, dict(params))
        haystack = " ".join(f.title + " " + f.evidence for f in findings)
        assert secret not in haystack, name


def test_offsets_and_inodes_must_be_ints():
    fls = BY_NAME["fls"]()
    assert fls.build_argv({"file": "d.img", "offset": 2048}) == \
        ["fls", "-o", "2048", "d.img"]
    for bad in (True, 1.5, "0x10", -5):
        with pytest.raises(ValueError):
            fls.build_argv({"file": "d.img", "offset": bad})


# --- fake-binary integration through the real Executor ---------------------

def _fake_binary(tmp_path, name, fixture):
    script = tmp_path / name
    script.write_text("#!/bin/sh\ncat <<'SENTINEL_EOF'\n" + fixture +
                      "\nSENTINEL_EOF\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    return script


@pytest.mark.parametrize("name,params,fixture,needle", [
    ("fls", CASES["fls"][0], CASES["fls"][2], "deleted.txt"),
    ("adb", {"mode": "devices"},
     "List of devices attached\nemulator-5554\tdevice product:sdk "
     "model:Pixel\n", "emulator-5554"),
    ("zsteg", CASES["zsteg"][0], CASES["zsteg"][2], "flag{abc123}"),
])
def test_fake_binary_integration(name, params, fixture, needle,
                                 tmp_path, monkeypatch):
    executor_mod = pytest.importorskip("sentinel.core.executor")
    adapter = BY_NAME[name]()
    _fake_binary(tmp_path, adapter.spec.binary, fixture)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])

    class Ctx:
        executor = executor_mod.Executor(default_timeout=10)
        timeout = 10

    result = adapter.execute(Ctx(), dict(params))
    assert result.ok, result.error
    assert result.metadata["argv"][0] == adapter.spec.binary
    assert result.findings
    haystack = " ".join(f.title + " " + f.evidence for f in result.findings)
    assert needle.lower() in haystack.lower()
