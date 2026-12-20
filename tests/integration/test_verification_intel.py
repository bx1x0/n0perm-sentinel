"""verification framework + OSV vulnerability intelligence.

No live network and no intrusive execution: OSV/NVD/EPSS/KEV use
mocked transports, external-tool probes use fake binaries / injected
runners (which must cap at fixture-tested) plus the real built-ins and
any real binary present on this machine against localhost fixtures.
"""
import json
import os
import shutil
import stat

import pytest

from sentinel.cli import main
from sentinel.core.models import Finding, ParamSpec, Severity, ToolSpec
from sentinel.core.registry import Registry, default_registry
from sentinel.core.verification import (
    CheckResult,
    VerificationRecord,
    VerificationStatus,
    VerificationStore,
    render_verification_matrix,
    summarise_records,
    verify_tools,
)
from sentinel.intel import (
    Confidence,
    FindingLifecycle,
    OsvClient,
    VulnIntelEngine,
    extract_osv_ids,
    extract_package_coordinate,
    validate_osv_id,
)
from sentinel.intel.clients import validate_osv_id as _validate_osv_id

OSV_RECORD = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "aliases": ["CVE-2021-23337"],
    "summary": "Command injection in lodash",
    "details": "lodash before 4.17.21 is vulnerable to command injection.",
    "severity": [{
        "type": "CVSS_V3",
        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }],
    "affected": [{
        "package": {"ecosystem": "npm", "name": "lodash",
                    "purl": "pkg:npm/lodash"},
        "ranges": [{"type": "SEMVER", "events": [
            {"introduced": "0"}, {"fixed": "4.17.21"}]}],
    }],
    "references": [{"type": "ADVISORY",
                    "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}],
    "database_specific": {"severity": "CRITICAL",
                          "cwe_ids": ["CWE-78", "CWE-77"]},
    "published": "2021-02-15T00:00:00Z",
    "modified": "2023-01-01T00:00:00Z",
}


class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def advance(self, seconds):
        self.now += seconds


def osv_fetcher_factory(calls, query_vulns=None, record=None):
    """Mocked transport: OSV POST query + GET by id, 4-arg fetcher."""
    def fetcher(url, headers, timeout, body=None):
        calls.append({"url": url, "body": body})
        if url.endswith("/v1/query"):
            payload = json.loads(body.decode("utf-8"))
            assert payload["package"] == {"name": "lodash",
                                           "ecosystem": "npm"}
            assert payload["version"] == "4.17.20"
            return {"vulns": [record or OSV_RECORD]
                    if query_vulns is None else query_vulns}
        if "/v1/vulns/" in url:
            return record or OSV_RECORD
        raise AssertionError(f"unexpected URL: {url}")
    return fetcher


# ---------------------------------------------------------------------------
# Verification: honest ceilings
# ---------------------------------------------------------------------------

def _fake_binary(tmp_path, name="faketool"):
    path = tmp_path / name
    path.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then echo 'faketool version 1.2.3';"
        " exit 0; fi\n"
        "if [ \"$1\" = \"--help\" ]; then echo 'Usage: faketool [-n N] FILE';"
        " exit 0; fi\n"
        "echo 'fixture output'\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def test_fake_binary_caps_at_fixture_tested(tmp_path):
    registry = default_registry()
    fake = _fake_binary(tmp_path)
    (record,) = verify_tools(registry, tools=["strings"],
                             binary_overrides={"strings": fake},
                             workers=1)
    # Every probe passes against the fake -- and still no real claim.
    assert record.status is VerificationStatus.FIXTURE_TESTED
    assert record.evidence_source == "binary-override"
    assert record.check("safe_local_lab_execution").status == "pass"
    assert any("capped at fixture-tested" in note
               for note in record.limitations)


def test_injected_runner_caps_and_timeout_is_structured():
    registry = default_registry()

    def timeout_runner(argv, timeout):
        if argv[0] == "__sentinel_missing_binary__":
            raise FileNotFoundError(argv[0])
        return ("", "", None, True)  # timed out

    (record,) = verify_tools(registry, tools=["strings"],
                             runner=timeout_runner, workers=1)
    assert record.status is VerificationStatus.FIXTURE_TESTED
    assert record.check("version_probe").status == "fail"
    assert record.check("safe_local_lab_execution").status == "fail"
    # Timeout was enforced/reported structurally: error handling passes.
    assert record.check("error_handling").status == "pass"


def test_absent_binary_is_fixture_tested_at_most():
    registry = default_registry()
    (record,) = verify_tools(registry, tools=["nmap"], workers=1)
    if shutil.which("nmap") is None:
        assert record.status is VerificationStatus.FIXTURE_TESTED
        assert record.binary_path is None
        assert record.check("availability").status == "fail"
        assert record.check("safe_local_lab_execution").status == "skip"
        assert any("absent" in note for note in record.limitations)
    # Fixture checks themselves pass either way.
    for name in ("input_validation", "argv_construction",
                 "parser_fixture"):
        assert record.check(name).status == "pass", name


def test_present_builtin_executes_in_local_lab():
    registry = default_registry()
    records = verify_tools(
        registry, tools=["hash_identifier", "url_analyzer"], workers=2)
    for item in records:
        assert item.status is VerificationStatus.REAL_BINARY_VERIFIED
        assert item.check("safe_local_lab_execution").status == "pass"
        assert any("built-in" in note for note in item.limitations)


@pytest.mark.skipif(shutil.which("strings") is None,
                    reason="strings binary not present on this machine")
def test_present_real_binary_verified_with_path_and_hash():
    registry = default_registry()
    (record,) = verify_tools(registry, tools=["strings"], workers=1)
    assert record.status is VerificationStatus.REAL_BINARY_VERIFIED
    assert record.binary_path == shutil.which("strings")
    assert record.version
    assert record.binary_sha256 and len(record.binary_sha256) == 64
    assert record.check("supported_args").status in ("pass", "warn")
    assert record.check("error_handling").status == "pass"


def test_forged_real_binary_record_is_downgraded_on_load():
    forged = VerificationRecord.from_dict({
        "tool": "nmap", "kind": "external", "binary": "nmap",
        "binary_path": None, "status": "real-binary-verified",
        "checks": [], "evidence_source": "real",
    })
    assert forged.status is VerificationStatus.IMPLEMENTED
    assert any("downgraded" in note for note in forged.limitations)

    passing = [CheckResult(name, "pass") for name in (
        "input_validation", "argv_construction", "parser_fixture",
        "availability", "version_probe", "supported_args",
        "safe_local_lab_execution", "error_handling")]
    mock = VerificationRecord(
        tool="nmap", kind="external", binary="nmap",
        binary_path="/usr/bin/nmap",
        status=VerificationStatus.REAL_BINARY_VERIFIED, checks=passing,
        evidence_source="injected-runner")
    assert mock.status is VerificationStatus.FIXTURE_TESTED


class _BrokenParserAdapter:
    spec = ToolSpec(
        name="broken-parser", category="test", description="fixture",
        kind="external", binary="broken-parser", network=False,
        target_param="file",
        params=[ParamSpec("file", "string", True)])

    def build_argv(self, params):
        return ["broken-parser", params["file"]]

    def parse(self, output, params):
        raise RuntimeError("parser exploded")


class _InjectableAdapter:
    spec = ToolSpec(
        name="injectable", category="test", description="fixture",
        kind="external", binary="injectable", network=True,
        target_param="target",
        params=[ParamSpec("target", "string", True)])

    def build_argv(self, params):
        return ["injectable", params["target"]]

    def parse(self, output, params):
        return []


def test_failing_fixture_checks_stay_implemented():
    registry = Registry()
    registry.register(_BrokenParserAdapter())
    registry.register(_InjectableAdapter())
    records = {r.tool: r for r in verify_tools(registry, workers=1)}
    assert records["broken-parser"].status is \
        VerificationStatus.IMPLEMENTED
    assert records["broken-parser"].check("parser_fixture").status == "fail"
    assert records["injectable"].status is VerificationStatus.IMPLEMENTED
    assert records["injectable"].check("argv_construction").status == "fail"


def test_records_persist_and_matrix_renders(tmp_path):
    registry = default_registry()
    records_path = str(tmp_path / "verification.json")
    records = verify_tools(registry, tools=["hash_identifier", "nmap"],
                           workers=2, records_path=records_path)
    store = VerificationStore(records_path)
    latest = store.latest()
    assert set(latest) == {"hash_identifier", "nmap"}
    assert len(store.load()) == 2
    # Second run appends history; latest still resolves.
    verify_tools(registry, tools=["nmap"], workers=1,
                 records_path=records_path)
    assert len(store.load()) == 3
    assert store.latest()["nmap"].tool == "nmap"

    matrix = render_verification_matrix(registry, records)
    assert "There is no production-verified status" in matrix
    assert "| hash_identifier |" in matrix
    assert "Real-binary-verified" in matrix
    if shutil.which("nmap") is None:
        nmap_row = next(line for line in matrix.splitlines()
                        if line.startswith("| nmap |"))
        assert "Fixture-tested" in nmap_row
        assert "Real-binary-verified" not in nmap_row
    summary = summarise_records(records)
    assert summary["total"] == 2
    assert summary["builtin"] == 1 and summary["external"] == 1


def test_cli_verify_tools_json_records_matrix(tmp_path, capsys):
    records_path = str(tmp_path / "records.json")
    matrix_path = str(tmp_path / "VERIFICATION-MATRIX.md")
    code = main(["verify-tools", "--tool", "hash_identifier",
                 "--tool", "nmap", "--records", records_path,
                 "--matrix", matrix_path, "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 2
    assert os.path.exists(records_path)
    matrix = open(matrix_path, encoding="utf-8").read()
    assert "verification matrix" in matrix
    # Unknown tool is a usage error, not a crash.
    assert main(["verify-tools", "--tool", "no-such-tool",
                 "--no-persist"]) == 2


# ---------------------------------------------------------------------------
# OSV client: cache, TTL, rate limit, offline, mocked transport
# ---------------------------------------------------------------------------

def test_osv_id_validation_and_extraction():
    assert validate_osv_id("ghsa-35jh-r3h4-6jhm") == "GHSA-35jh-r3h4-6jhm"
    assert _validate_osv_id("cve-2021-23337") == "CVE-2021-23337"
    with pytest.raises(ValueError):
        validate_osv_id("GHSA-../../etc/passwd")
    assert extract_osv_ids("see GHSA-35jh-r3h4-6jhm and PYSEC-2021-1") == \
        ["GHSA-35jh-r3h4-6jhm", "PYSEC-2021-1"]
    assert extract_package_coordinate(
        "GHSA-35jh-r3h4-6jhm in lodash@4.17.20 (npm)") == {
            "name": "lodash", "ecosystem": "npm", "version": "4.17.20"}
    assert extract_package_coordinate("pkg:pypi/requests@2.19.0") == {
        "name": "requests", "ecosystem": "PyPI", "version": "2.19.0"}
    # Bare name@version with no ecosystem evidence is not guessed.
    assert extract_package_coordinate("lodash@4.17.20 is old") is None


def test_osv_client_query_cache_ttl_and_rate_limit(tmp_path):
    clock = FakeClock()
    calls = []
    client = OsvClient(cache_dir=str(tmp_path),
                       fetcher=osv_fetcher_factory(calls),
                       clock=clock, sleeper=clock.sleep,
                       ttl_seconds=3600, min_interval=2.0)
    records = client.query_package("lodash", "npm", "4.17.20")
    assert records[0]["osv_id"] == "GHSA-35jh-r3h4-6jhm"
    assert records[0]["cve_ids"] == ["CVE-2021-23337"]
    assert records[0]["cwe_ids"] == ["CWE-78", "CWE-77"]
    assert records[0]["fixed_versions"] == ["4.17.21"]
    assert records[0]["source"] == "live"
    # A second live lookup inside the interval waits (rate limit).
    record = client.get_vuln("GHSA-35jh-r3h4-6jhm")
    assert clock.sleeps and clock.sleeps[0] > 0
    # Cache hit: no further fetch.
    calls_before = len(calls)
    again = client.query_package("lodash", "npm", "4.17.20")
    assert again[0]["source"] == "cache"
    assert len(calls) == calls_before
    # After TTL expiry it refetches.
    clock.advance(3601)
    client.query_package("lodash", "npm", "4.17.20")
    assert len(calls) == calls_before + 1
    assert record["summary"] == "Command injection in lodash"


def test_osv_offline_unknown_vs_checked_empty(tmp_path):
    # Offline with no cache: unknown (None), never "not vulnerable".
    offline = OsvClient(cache_dir=str(tmp_path), offline=True)
    assert offline.query_package("lodash", "npm", "4.17.20") is None
    assert offline.get_vuln("GHSA-35jh-r3h4-6jhm") is None
    assert offline.last_source == "offline"
    # Checked and empty is a different, known answer.
    calls = []
    client = OsvClient(fetcher=osv_fetcher_factory(calls, query_vulns=[]),
                       min_interval=0)
    assert client.query_package("lodash", "npm", "4.17.20") == []
    # Legacy 3-arg fetcher cannot POST: unknown, not empty.
    legacy = OsvClient(
        fetcher=lambda url, headers, timeout: {"vulns": []},
        min_interval=0)
    assert legacy.query_package("lodash", "npm", "4.17.20") is None


# ---------------------------------------------------------------------------
# OSV engine enrichment
# ---------------------------------------------------------------------------

def _lodash_finding(tool="osv-scanner", title=None, evidence=None):
    return Finding(
        tool=tool, target="/srv/app",
        title=title or "GHSA-35jh-r3h4-6jhm in lodash@4.17.20 (npm)",
        severity=Severity.CRITICAL,
        evidence=evidence or "package-lock.json pins lodash@4.17.20 (npm)")


def test_engine_osv_enrichment_alias_cvss_fix_and_priority():
    calls = []
    engine = VulnIntelEngine(
        fetchers={"osv": osv_fetcher_factory(calls),
                  "nvd": lambda u, h, t: {"vulnerabilities": []},
                  "epss": lambda u, h, t: {"data": []},
                  "kev": lambda u, h, t: {"vulnerabilities": []}})
    (item,) = engine.enrich([_lodash_finding()])
    assert item.osv.known is True and item.osv.matched is True
    assert item.osv_ids == ["GHSA-35jh-r3h4-6jhm"]
    assert item.cve_ids == ["CVE-2021-23337"]  # alias expansion
    assert "CWE-78" in item.cwe_ids
    assert item.cvss.score == 9.8  # from the OSV CVSS vector
    assert item.package_name == "lodash"
    assert item.package_ecosystem == "npm"
    assert item.package_version == "4.17.20"
    assert item.osv.fixed_versions == ["4.17.21"]
    assert item.confidence is Confidence.CONFIRMED  # exact version match
    assert "osv.dev" in item.provenance
    assert item.risk_factors["osv_matched"] is True
    assert item.remediation_priority in ("P1-immediate", "P2-high")
    assert any("upgrade lodash" in a and "4.17.21" in a
               for a in item.remediation_actions)
    assert VulnIntelEngine.group_by_package([item])["npm:lodash"] == [item]
    assert VulnIntelEngine.remediation_queue([item]) == [item]
    # Serialisation round-trips the OSV fields.
    from sentinel.intel import EnrichedFinding
    restored = EnrichedFinding.from_dict(item.to_dict())
    assert restored.osv.matched is True
    assert restored.remediation_priority == item.remediation_priority


def test_engine_dedupes_ghsa_and_cve_reports_and_correlates():
    calls = []
    engine = VulnIntelEngine(fetchers={"osv": osv_fetcher_factory(calls)})
    findings = [
        _lodash_finding(),
        Finding(tool="trivy", target="/srv/app",
                title="CVE-2021-23337 in lodash@4.17.20 (npm)",
                severity=Severity.HIGH,
                evidence="lodash@4.17.20 (npm) in image layers"),
        Finding(tool="semgrep", target="/srv/app",
                title="eval() usage", severity=Severity.MEDIUM,
                evidence="eval(user_input) in app.js"),
    ]
    enriched = engine.enrich(findings)
    assert len(enriched) == 2  # GHSA + CVE reports merged
    merged = next(e for e in enriched if e.cve_ids)
    assert merged.duplicate_count == 2
    assert "osv-scanner" in merged.provenance
    assert "trivy" in merged.provenance
    other = next(e for e in enriched if not e.cve_ids)
    assert other.id in merged.related_finding_ids
    assert "same asset" in merged.correlation[other.id]


def test_engine_osv_no_match_and_withdrawn_are_fp_indicators():
    calls = []
    engine = VulnIntelEngine(
        fetchers={"osv": osv_fetcher_factory(calls, query_vulns=[])})
    # Title claims the GHSA; the exact-version query finds nothing.
    # (The by-id lookup still returns the record in this mock, so use
    # a CVE-only claim to isolate the package-query verdict.)
    finding = Finding(
        tool="scanner", target="/srv/app",
        title="CVE-2021-23337 in lodash@4.17.20 (npm)",
        severity=Severity.CRITICAL,
        evidence="lodash@4.17.20 (npm) may be vulnerable")
    (item,) = engine.enrich([finding])
    assert item.osv.known is True and item.osv.matched is False
    assert any("no record matching" in i
               for i in item.false_positive_indicators)
    assert item.confidence is Confidence.SUSPECTED

    withdrawn = dict(OSV_RECORD, withdrawn="2023-06-01T00:00:00Z")
    engine = VulnIntelEngine(fetchers={
        "osv": osv_fetcher_factory([], record=withdrawn)})
    (item,) = engine.enrich([_lodash_finding()])
    assert any("withdrawn" in i for i in item.false_positive_indicators)
    assert item.confidence is Confidence.SUSPECTED


def test_engine_offline_osv_unknown_never_fabricated():
    engine = VulnIntelEngine()  # offline/cache-only by default
    assert engine.offline is True
    (item,) = engine.enrich([_lodash_finding()])
    assert item.osv.known is False and item.osv.matched is False
    assert item.osv_ids == ["GHSA-35jh-r3h4-6jhm"]  # extracted, unchecked
    assert not any("OSV checked" in i
                   for i in item.false_positive_indicators)
    assert item.remediation_priority  # still prioritised offline


def test_engine_lifecycle_status_applied_and_queue():
    lifecycle = FindingLifecycle()
    engine = VulnIntelEngine()
    finding = _lodash_finding()
    (item,) = engine.enrich([finding], lifecycle=lifecycle)
    assert item.status.value == "new"
    lifecycle.transition(item.id, "triaged")
    lifecycle.transition(item.id, "confirmed")
    lifecycle.transition(item.id, "remediated", note="upgraded lodash")
    # Rescan: same finding (same id, as from the evidence store)
    # keeps remediated status, drops priority.
    (again,) = engine.enrich([finding], lifecycle=lifecycle)
    assert again.id == item.id
    assert again.status.value == "remediated"
    assert again.remediation_priority == "P4-monitor"
    assert VulnIntelEngine.remediation_queue([again]) == []
    assert lifecycle.remediation_queue() == []
    lifecycle.close()


def test_cli_intel_enrich_osv_offline_and_lifecycle(tmp_path, capsys):
    from sentinel.core.store import EvidenceStore
    db = str(tmp_path / "evidence.db")
    store = EvidenceStore(db)
    store.add_finding(_lodash_finding())
    store.close()
    # Offline by default: OSV fields present, unknown, no network.
    assert main(["intel", "enrich", "--db", db, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["osv"]["known"] is False
    assert payload[0]["osv_ids"] == ["GHSA-35jh-r3h4-6jhm"]
    assert payload[0]["package_name"] == "lodash"
    assert payload[0]["remediation_priority"]
    # Lifecycle tracking registers the finding in the same DB.
    assert main(["intel", "enrich", "--db", db,
                 "--track-lifecycle"]) == 0
    out = capsys.readouterr().out
    assert "enriched finding" in out
    lifecycle = FindingLifecycle(db)
    assert lifecycle.summary()["total"] == 1
    lifecycle.close()
