"""Unit tests for the sentinel.intel engine, models and lifecycle.

No live network: intel data comes from fake fetchers returning
documented-schema fixtures, or from the engine's offline mode.
"""
import pytest

from sentinel.core.models import Finding, Severity
from sentinel.intel import (
    Confidence,
    EnrichedFinding,
    FindingLifecycle,
    FindingStatus,
    InvalidTransitionError,
    VulnIntelEngine,
    cvss31_base_score,
    cvss_severity,
    extract_cve_ids,
    extract_cwe_ids,
    identify_tech,
    normalise_asset,
    parse_cvss_vector,
)
from tests.unit.test_intel_clients import (
    EPSS_FIXTURE,
    KEV_FIXTURE,
    NVD_FIXTURE,
)


def dispatch_fetcher(url, headers, timeout):
    """Route fake fetches by URL to the matching fixture."""
    if "nvd.nist.gov" in url:
        return NVD_FIXTURE
    if "api.first.org" in url:
        return EPSS_FIXTURE
    if "cisa.gov" in url:
        return KEV_FIXTURE
    raise AssertionError(f"unexpected URL: {url}")


def online_engine(**kwargs):
    kwargs.setdefault("fetchers", dispatch_fetcher)
    return VulnIntelEngine(**kwargs)


# ---------------------------------------------------------------------------
# CVSS v3.1 calculator vs known FIRST-calculator vectors
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vector,expected", [
    # Network RCE, scope unchanged / changed.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    # Reflected XSS archetype.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    # Local privilege escalation.
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    # Hard-to-exploit network DoS.
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
    # No impact at all.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    # Physical, hard, privileged, user interaction, low confidentiality.
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    # Information disclosure only.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    # Authenticated network RCE (PR:L, scope unchanged).
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    # Adjacent-network RCE.
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    # v3.0 prefix and bare vector use the same formula.
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    # Metric order must not matter.
    ("CVSS:3.1/S:U/C:H/I:H/A:H/AV:N/AC:L/PR:N/UI:N", 9.8),
])
def test_cvss31_known_vectors(vector, expected):
    assert cvss31_base_score(vector) == expected


@pytest.mark.parametrize("vector", [
    "",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",          # missing metric
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",     # bad value
    "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
    "CVSS:2.0/AV:N/AC:L/Au:N/C:C/I:C/A:C",               # unsupported
    "CVSS:3.1/ZZ:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",     # unknown metric
    "not a vector",
])
def test_cvss31_invalid_vectors_raise(vector):
    with pytest.raises(ValueError):
        cvss31_base_score(vector)


def test_parse_cvss_vector_and_severity_bands():
    metrics = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N")
    assert metrics == {"AV": "N", "AC": "L", "PR": "N", "UI": "N",
                       "S": "C", "C": "H", "I": "L", "A": "N"}
    assert cvss_severity(0.0) == "none"
    assert cvss_severity(3.9) == "low"
    assert cvss_severity(4.0) == "medium"
    assert cvss_severity(6.9) == "medium"
    assert cvss_severity(7.0) == "high"
    assert cvss_severity(8.9) == "high"
    assert cvss_severity(9.0) == "critical"
    assert cvss_severity(None) == ""


# ---------------------------------------------------------------------------
# Identifier extraction / asset + tech identification
# ---------------------------------------------------------------------------

def test_extract_cve_and_cwe_ids():
    text = ("cve-2021-44228 and CVE-2023-12345, again CVE-2021-44228; "
            "see CWE-79 and cwe-089. Not one: CVE-21-1, CWE-x.")
    assert extract_cve_ids(text) == ["CVE-2021-44228", "CVE-2023-12345"]
    assert extract_cwe_ids(text) == ["CWE-79", "CWE-89"]
    assert extract_cve_ids("") == [] and extract_cwe_ids(None) == []


def test_normalise_asset():
    assert normalise_asset("https://Example.COM:443/path?q=1") == "example.com"
    assert normalise_asset("http://example.com:8080/a") == "example.com:8080"
    assert normalise_asset("Example.com.") == "example.com"
    assert normalise_asset("10.0.0.5:22") == "10.0.0.5:22"
    assert normalise_asset("") == ""


def test_identify_tech_with_versions():
    techs, versions = identify_tech(
        "Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k; "
        "X-Powered-By: PHP/7.4.3; SSH-2.0-OpenSSH_8.9")
    assert "apache" in techs and versions["apache"] == "2.4.49"
    assert "openssl" in techs and versions["openssl"].startswith("1.1.1")
    assert "php" in techs and versions["php"] == "7.4.3"
    assert "openssh" in techs
    techs, versions = identify_tech("nginx/1.18.0 on WordPress")
    assert techs == ["nginx", "wordpress"]
    assert versions["nginx"] == "1.18.0"
    assert identify_tech("nothing recognisable here") == ([], {})


# ---------------------------------------------------------------------------
# Enrichment: intel lookups, risk ordering, provenance
# ---------------------------------------------------------------------------

def test_enrich_kev_high_epss_outranks_plain_medium():
    findings = [
        Finding(tool="scanner_a", target="https://app.example.com/",
                title="Missing X-Frame-Options header",
                severity=Severity.MEDIUM,
                evidence="Response headers lack X-Frame-Options."),
        Finding(tool="scanner_a", target="https://app.example.com/",
                title="Apache Log4j2 RCE CVE-2021-44228",
                severity=Severity.CRITICAL,
                evidence="Log4j 2.14.1 in use; JNDI lookup confirmed "
                         "reachable, internet-facing service."),
    ]
    enriched = online_engine().enrich(findings)
    assert len(enriched) == 2
    top, second = enriched
    assert top.cve_ids == ["CVE-2021-44228"]
    assert top.cvss.score == 10.0
    assert top.cvss.severity == "critical"
    assert "CWE-20" in top.cwe_ids and "CWE-400" in top.cwe_ids
    assert top.epss.score == pytest.approx(0.97565)
    assert top.epss.percentile == pytest.approx(0.99987)
    assert top.kev.listed is True and top.kev.known is True
    assert top.kev.ransomware is True
    assert top.kev.due_date == "2021-12-24"
    assert top.exploitability == "known_exploited"
    assert top.confidence is Confidence.CONFIRMED
    assert "log4j" in top.affected_tech
    for source in ("scanner_a", "nvd", "epss:first.org", "cisa-kev"):
        assert source in top.provenance
    # Risk ordering + explainable breakdown.
    assert top.contextual_risk > second.contextual_risk + 30
    factors = top.risk_factors
    total = sum(factors[k] for k in
                ("cvss", "epss", "kev", "exposure", "confidence",
                 "false_positive_penalty"))
    assert top.contextual_risk == pytest.approx(min(100.0, total))
    assert factors["kev"] == 20.0
    assert second.cve_ids == [] and second.kev.listed is False
    assert second.confidence is Confidence.CONFIRMED  # direct observation


def test_enrich_offline_mode_no_network_unknown_kev():
    engine = VulnIntelEngine()  # no fetchers, no cache, no allow_network
    assert engine.offline is True
    findings = [Finding(
        tool="nuclei", target="https://app.example.com",
        title="CVE-2021-44228 Log4Shell",
        severity=Severity.CRITICAL,
        evidence="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H "
                 "stated by template.")]
    (item,) = engine.enrich(findings)
    # CVSS computed locally from the stated vector.
    assert item.cvss.score == 10.0
    assert "finding-evidence" in item.provenance
    # EPSS/KEV unknown offline -- never fabricated.
    assert item.epss.score is None
    assert item.kev.listed is False and item.kev.known is False
    assert item.contextual_risk > 40  # still scored from CVSS/exposure


def test_enrich_extracts_ids_from_references_and_description():
    findings = [Finding(
        tool="osint", target="example.com", title="Outdated component",
        severity=Severity.HIGH, description="Maps to CWE-502 deserialization.",
        evidence="Component fingerprint matched.",
        references=["https://nvd.nist.gov/vuln/detail/CVE-2023-12345"])]
    (item,) = VulnIntelEngine().enrich(findings)
    assert item.cve_ids == ["CVE-2023-12345"]
    assert item.cwe_ids == ["CWE-502"]


def test_enrich_empty_input():
    assert VulnIntelEngine().enrich([]) == []
    assert VulnIntelEngine().enrich(None) == []


# ---------------------------------------------------------------------------
# Dedupe + correlation
# ---------------------------------------------------------------------------

def test_dedupe_same_cve_same_asset_merges_provenance():
    findings = [
        Finding(tool="scanner_a", target="https://app.example.com/login",
                title="CVE-2021-44228 in Log4j", severity=Severity.HIGH,
                evidence="log4j-core 2.14.1 on classpath."),
        Finding(tool="scanner_b", target="app.example.com",
                title="Log4Shell (CVE-2021-44228)", severity=Severity.CRITICAL,
                evidence="JNDI callback received from app.example.com."),
        Finding(tool="scanner_a", target="other.example.com",
                title="CVE-2021-44228 in Log4j", severity=Severity.HIGH,
                evidence="log4j-core 2.14.1 on classpath."),
    ]
    enriched = VulnIntelEngine().enrich(findings)
    assert len(enriched) == 2  # same CVE, two distinct assets
    merged = next(e for e in enriched
                  if e.affected_asset == "app.example.com")
    assert merged.duplicate_count == 2
    assert set(merged.merged_finding_ids) == {findings[0].id, findings[1].id}
    assert "scanner_a" in merged.provenance
    assert "scanner_b" in merged.provenance
    assert merged.severity is Severity.CRITICAL  # highest severity wins
    assert "classpath" in merged.finding.evidence
    assert "JNDI callback" in merged.finding.evidence
    # Two independent tools corroborate -> confirmed.
    assert merged.confidence is Confidence.CONFIRMED


def test_correlation_by_asset_and_tech():
    findings = [
        Finding(tool="a", target="https://app.example.com",
                title="Missing CSP header", severity=Severity.LOW,
                evidence="Server: nginx/1.18.0, no CSP header."),
        Finding(tool="b", target="https://app.example.com/admin",
                title="Weak TLS", severity=Severity.MEDIUM,
                evidence="TLS 1.0 enabled on nginx."),
        Finding(tool="c", target="https://static.example.org",
                title="Old nginx", severity=Severity.LOW,
                evidence="Server: nginx/1.10.0"),
        Finding(tool="d", target="https://unrelated.example.net",
                title="Missing CSP header", severity=Severity.LOW,
                evidence="Server: Apache/2.4.49, no CSP header."),
    ]
    enriched = VulnIntelEngine().enrich(findings)
    by_title_asset = {(e.title, e.affected_asset): e for e in enriched}
    csp = by_title_asset[("Missing CSP header", "app.example.com")]
    tls = by_title_asset[("Weak TLS", "app.example.com")]
    old = by_title_asset[("Old nginx", "static.example.org")]
    other = by_title_asset[("Missing CSP header", "unrelated.example.net")]
    assert tls.id in csp.related_finding_ids      # same asset
    assert old.id in csp.related_finding_ids      # shared tech (nginx)
    assert other.id not in csp.related_finding_ids
    assert VulnIntelEngine.group_by_asset(enriched)["app.example.com"]
    assert len(VulnIntelEngine.group_by_tech(enriched)["nginx"]) == 3


# ---------------------------------------------------------------------------
# Confidence + false-positive indicators
# ---------------------------------------------------------------------------

def test_version_only_single_source_is_suspected_with_fp_indicators():
    findings = [Finding(
        tool="banner_scan", target="https://app.example.com",
        title="Apache httpd CVE-2021-41773 may be vulnerable",
        severity=Severity.HIGH,
        description="Based on the version banner, the server may be "
                    "vulnerable.",
        evidence="")]
    (item,) = VulnIntelEngine().enrich(findings)
    assert item.confidence is Confidence.SUSPECTED
    joined = " | ".join(item.false_positive_indicators)
    assert "version-only" in joined
    assert "no supporting evidence" in joined
    assert "single-source" in joined
    assert item.risk_factors["false_positive_penalty"] == -15.0  # capped


def test_scanner_disagreement_flags_fp_and_forces_suspected():
    findings = [
        Finding(tool="scanner_a", target="https://app.example.com",
                title="Apache CVE-2021-41773 path traversal",
                severity=Severity.HIGH,
                evidence="Apache/2.4.49 banner observed; exploit "
                         "confirmed by scanner."),
        Finding(tool="scanner_b", target="https://app.example.com",
                title="Apache path traversal check",
                severity=Severity.INFO,
                evidence="Apache 2.4.51 detected; not vulnerable, "
                         "patched build."),
    ]
    enriched = VulnIntelEngine().enrich(findings)
    claim = next(e for e in enriched if e.cve_ids)
    assert any("scanner disagreement" in i
               for i in claim.false_positive_indicators)
    assert claim.confidence is Confidence.SUSPECTED


def test_exploitability_bands_from_epss():
    findings = [Finding(
        tool="scanner", target="example.com",
        title="Widget XSS CVE-2023-12345", severity=Severity.MEDIUM,
        evidence="Reflected parameter confirmed in response.")]
    (item,) = online_engine().enrich(findings)
    assert item.epss.score == pytest.approx(0.00123)
    assert item.kev.listed is True  # fixture lists it, ransomware unknown
    assert item.kev.ransomware is False
    assert item.exploitability == "known_exploited"  # KEV wins over EPSS


def test_internal_asset_scores_lower_exposure():
    public = Finding(tool="s", target="https://app.example.com",
                     title="CVE-2021-44228 Log4j", severity=Severity.CRITICAL,
                     evidence="internet-facing, port 443 open, confirmed.")
    internal = Finding(tool="s", target="192.168.1.10",
                       title="CVE-2021-44228 Log4j",
                       severity=Severity.CRITICAL,
                       evidence="internal host, confirmed.")
    enriched = VulnIntelEngine().enrich([internal, public])
    assert enriched[0].affected_asset == "app.example.com"
    assert enriched[0].risk_factors["exposure_value"] == 1.0
    assert enriched[1].risk_factors["exposure_value"] == 0.3
    assert enriched[0].contextual_risk > enriched[1].contextual_risk


# ---------------------------------------------------------------------------
# Model serialisation
# ---------------------------------------------------------------------------

def test_enriched_finding_dict_roundtrip():
    findings = [Finding(
        tool="scanner_a", target="https://app.example.com",
        title="Apache Log4j2 RCE CVE-2021-44228",
        severity=Severity.CRITICAL,
        evidence="Log4j confirmed reachable, internet-facing.")]
    (item,) = online_engine().enrich(findings)
    data = item.to_dict()
    assert data["severity"] == "critical"
    assert data["kev"]["in_kev"] is True
    restored = EnrichedFinding.from_dict(data)
    assert restored.id == item.id
    assert restored.cve_ids == item.cve_ids
    assert restored.cvss.score == 10.0
    assert restored.epss.score == pytest.approx(0.97565)
    assert restored.kev.listed is True and restored.kev.ransomware is True
    assert restored.confidence is item.confidence
    assert restored.status is FindingStatus.NEW
    assert restored.contextual_risk == pytest.approx(item.contextual_risk)
    assert restored.to_dict() == data


# ---------------------------------------------------------------------------
# Lifecycle store
# ---------------------------------------------------------------------------

def test_lifecycle_happy_path_and_history():
    store = FindingLifecycle()
    assert store.register("f1", asset="app.example.com", title="Log4Shell")
    assert store.register("f1") is False  # duplicate registration ignored
    assert store.status_of("f1") is FindingStatus.NEW
    store.transition("f1", "triaged", actor="berlin", note="looking")
    store.transition("f1", FindingStatus.CONFIRMED, actor="berlin")
    row = store.transition("f1", "remediated", note="upgraded log4j")
    assert row["status"] == "remediated"
    assert row["asset"] == "app.example.com"
    history = store.history("f1")
    assert [h["to_status"] for h in history] == [
        "new", "triaged", "confirmed", "remediated"]
    assert history[1]["actor"] == "berlin"
    assert history[1]["from_status"] == "new"
    # Regression reopen is allowed.
    store.transition("f1", "triaged", note="reappeared in rescan")
    assert store.status_of("f1") is FindingStatus.TRIAGED
    store.close()


def test_lifecycle_invalid_transitions_rejected():
    store = FindingLifecycle()
    store.register("f1")
    with pytest.raises(InvalidTransitionError):
        store.transition("f1", "remediated")   # must triage/confirm first
    with pytest.raises(InvalidTransitionError):
        store.transition("f1", "new")          # same-status is invalid
    store.transition("f1", "false_positive")
    with pytest.raises(InvalidTransitionError):
        store.transition("f1", "remediated")
    with pytest.raises(InvalidTransitionError):
        store.transition("f1", "confirmed")    # reopen via triaged/new
    store.transition("f1", "new")              # reopen path works
    with pytest.raises(ValueError):
        store.transition("f1", "bogus-status")
    with pytest.raises(KeyError):
        store.transition("unknown-id", "triaged")
    # Failed transitions leave status and history untouched.
    assert store.status_of("f1") is FindingStatus.NEW
    assert [h["to_status"] for h in store.history("f1")] == [
        "new", "false_positive", "new"]


def test_lifecycle_query_and_summary(tmp_path):
    path = str(tmp_path / "intel.db")
    findings = [
        Finding(tool="s", target="https://a.example.com", title="One",
                severity=Severity.HIGH, evidence="x"),
        Finding(tool="s", target="https://b.example.com", title="Two",
                severity=Severity.LOW, evidence="y"),
    ]
    enriched = VulnIntelEngine().enrich(findings)
    with FindingLifecycle(path) as store:
        assert store.register_many(enriched) == 2
        assert store.register_many(enriched) == 0
        store.transition(enriched[0].id, "accepted", note="risk accepted")
        assert [r["finding_id"] for r in store.query(status="accepted")] == \
            [enriched[0].id]
        assert [r["finding_id"] for r in
                store.query(asset="b.example.com")] == [enriched[1].id]
        assert len(store.query()) == 2
        summary = store.summary()
        assert summary["total"] == 2
        assert summary["by_status"]["accepted"] == 1
        assert summary["by_status"]["new"] == 1
        assert summary["by_status"]["remediated"] == 0
    # Persisted on disk: reopening sees the same state.
    with FindingLifecycle(path) as store:
        assert store.status_of(enriched[0].id) is FindingStatus.ACCEPTED
        assert store.get("missing") is None
        assert store.status_of("missing") is None
