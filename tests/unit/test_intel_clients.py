"""Unit tests for sentinel.intel clients (NVD / EPSS / CISA KEV).

No live network: every client gets a fake fetcher and a fake clock.
Fixtures follow the documented public response schemas.
"""
import json

import pytest

from sentinel.intel.clients import (
    DiskCache,
    EpssClient,
    KevClient,
    NvdClient,
    validate_cve_id,
)

# ---------------------------------------------------------------------------
# Fixtures (documented response shapes)
# ---------------------------------------------------------------------------

NVD_FIXTURE = {
    "resultsPerPage": 1,
    "totalResults": 1,
    "vulnerabilities": [{
        "cve": {
            "id": "CVE-2021-44228",
            "published": "2021-12-10T10:15:00.000",
            "lastModified": "2023-11-07T03:15:00.000",
            "descriptions": [
                {"lang": "es", "value": "descripcion"},
                {"lang": "en", "value": "Apache Log4j2 JNDI RCE."},
            ],
            "metrics": {
                "cvssMetricV2": [{
                    "type": "Primary",
                    "baseSeverity": "HIGH",
                    "cvssData": {"version": "2.0", "baseScore": 9.3,
                                 "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C"},
                }],
                "cvssMetricV31": [{
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1", "baseScore": 10.0,
                        "baseSeverity": "CRITICAL",
                        "vectorString":
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    },
                }],
            },
            "weaknesses": [
                {"description": [{"lang": "en", "value": "CWE-20"}]},
                {"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
                {"description": [{"lang": "en", "value": "CWE-400"}]},
            ],
            "references": [{"url": "https://logging.apache.org/log4j/"}],
        }
    }],
}

EPSS_FIXTURE = {
    "status": "OK",
    "status-code": 200,
    "version": "1.0",
    "access": "public",
    "total": 2,
    "data": [
        {"cve": "CVE-2021-44228", "epss": "0.97565",
         "percentile": "0.99987", "date": "2026-12-19"},
        {"cve": "CVE-2023-12345", "epss": "0.00123",
         "percentile": "0.45678", "date": "2026-12-19"},
    ],
}

KEV_FIXTURE = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.19",
    "dateReleased": "2026-12-19T00:00:00.000Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution",
            "dateAdded": "2021-12-10",
            "shortDescription": "JNDI features do not protect against RCE.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
        },
        {
            "cveID": "CVE-2023-12345",
            "vendorProject": "Example",
            "product": "Widget",
            "vulnerabilityName": "Example Widget XSS",
            "dateAdded": "2023-05-01",
            "requiredAction": "Apply updates.",
            "dueDate": "2023-05-22",
            "knownRansomwareCampaignUse": "Unknown",
        },
    ],
}


class FakeClock:
    def __init__(self, start=1_700_000_000.0):
        self.now = start
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def advance(self, seconds):
        self.now += seconds


class FakeFetcher:
    """Records calls; returns queued payloads or raises queued errors."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append({"url": url, "headers": dict(headers),
                           "timeout": timeout})
        if not self.responses:
            raise AssertionError(f"unexpected fetch: {url}")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


# ---------------------------------------------------------------------------
# CVE id validation
# ---------------------------------------------------------------------------

def test_validate_cve_id():
    assert validate_cve_id("cve-2021-44228") == "CVE-2021-44228"
    assert validate_cve_id(" CVE-2024-1234567 ") == "CVE-2024-1234567"
    for bad in ("", "CVE-21-1", "not-a-cve", "CVE-2021-44228; rm -rf", None):
        with pytest.raises(ValueError):
            validate_cve_id(bad)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_nvd_parse_prefers_v31_and_english():
    record = NvdClient.parse(NVD_FIXTURE, "CVE-2021-44228")
    assert record["cve_id"] == "CVE-2021-44228"
    assert record["description"] == "Apache Log4j2 JNDI RCE."
    assert record["cvss_score"] == 10.0
    assert record["cvss_severity"] == "critical"
    assert record["cvss_version"] == "3.1"
    assert record["cvss_vector"].startswith("CVSS:3.1/")
    # Placeholder weaknesses are dropped, real CWEs kept.
    assert record["cwe_ids"] == ["CWE-20", "CWE-400"]
    assert record["references"] == ["https://logging.apache.org/log4j/"]


def test_nvd_parse_empty_and_malformed():
    assert NvdClient.parse({"vulnerabilities": []}) is None
    assert NvdClient.parse({}) is None
    assert NvdClient.parse({"vulnerabilities": [{"cve": {}}]})["cvss_score"] is None


def test_epss_parse_string_scores():
    records = EpssClient.parse(EPSS_FIXTURE)
    assert records["CVE-2021-44228"]["epss"] == pytest.approx(0.97565)
    assert records["CVE-2021-44228"]["percentile"] == pytest.approx(0.99987)
    assert records["CVE-2023-12345"]["date"] == "2026-12-19"
    assert EpssClient.parse({"data": [{"cve": "bogus", "epss": "x"}]}) == {}
    assert EpssClient.parse(None) == {}


def test_kev_parse_ransomware_flag():
    records = KevClient.parse(KEV_FIXTURE)
    assert records["CVE-2021-44228"]["listed"] is True
    assert records["CVE-2021-44228"]["ransomware"] is True
    assert records["CVE-2021-44228"]["date_added"] == "2021-12-10"
    assert records["CVE-2021-44228"]["due_date"] == "2021-12-24"
    assert records["CVE-2023-12345"]["ransomware"] is False
    assert KevClient.parse({"vulnerabilities": [{"cveID": "nope"}]}) == {}


# ---------------------------------------------------------------------------
# Fetch + cache behaviour
# ---------------------------------------------------------------------------

def test_nvd_fetch_then_cache_hit(tmp_path):
    clock = FakeClock()
    fetcher = FakeFetcher(json.dumps(NVD_FIXTURE))
    client = NvdClient(cache_dir=str(tmp_path), fetcher=fetcher,
                       clock=clock, sleeper=clock.sleep, min_interval=0)
    record = client.get_cve("CVE-2021-44228")
    assert record["cvss_score"] == 10.0
    assert record["source"] == "live"
    assert "cveId=CVE-2021-44228" in fetcher.calls[0]["url"]
    # Second lookup is served from disk cache: no further fetch.
    again = client.get_cve("cve-2021-44228")
    assert again["source"] == "cache"
    assert len(fetcher.calls) == 1


def test_cache_ttl_expiry_refetches(tmp_path):
    clock = FakeClock()
    fetcher = FakeFetcher(EPSS_FIXTURE, EPSS_FIXTURE)
    client = EpssClient(cache_dir=str(tmp_path), fetcher=fetcher,
                        clock=clock, sleeper=clock.sleep, min_interval=0,
                        ttl_seconds=3600)
    assert client.get_epss("CVE-2021-44228")["source"] == "live"
    clock.advance(3599)
    assert client.get_epss("CVE-2021-44228")["source"] == "cache"
    clock.advance(2)  # past TTL
    assert client.get_epss("CVE-2021-44228")["source"] == "live"
    assert len(fetcher.calls) == 2


def test_offline_serves_stale_cache_and_never_fetches(tmp_path):
    clock = FakeClock()
    fetcher = FakeFetcher(KEV_FIXTURE)
    online = KevClient(cache_dir=str(tmp_path), fetcher=fetcher,
                       clock=clock, sleeper=clock.sleep, min_interval=0,
                       ttl_seconds=60)
    assert online.is_kev("CVE-2021-44228") is True
    clock.advance(3600)  # entry now stale
    offline = KevClient(cache_dir=str(tmp_path), fetcher=FakeFetcher(),
                        clock=clock, sleeper=clock.sleep, offline=True,
                        ttl_seconds=60)
    record = offline.get_kev("CVE-2021-44228")
    assert record is not None and record["source"] == "stale-cache"
    assert offline.is_kev("CVE-1999-0001") is False


def test_offline_without_cache_is_unknown_not_false(tmp_path):
    client = KevClient(cache_dir=str(tmp_path), fetcher=FakeFetcher(),
                       offline=True)
    assert client.catalog() is None
    assert client.get_kev("CVE-2021-44228") is None
    # Unknown must be distinguishable from "checked, not listed".
    assert client.is_kev("CVE-2021-44228") is None


def test_network_failure_degrades_to_stale_then_none(tmp_path):
    clock = FakeClock()
    fetcher = FakeFetcher(EPSS_FIXTURE, ConnectionError("down"),
                          ConnectionError("still down"))
    client = EpssClient(cache_dir=str(tmp_path), fetcher=fetcher,
                        clock=clock, sleeper=clock.sleep, min_interval=0,
                        ttl_seconds=60)
    assert client.get_epss("CVE-2021-44228")["epss"] > 0.9
    clock.advance(3600)
    stale = client.get_epss("CVE-2021-44228")
    assert stale["source"] == "stale-cache"
    # A CVE with no cache entry at all degrades to None, never raises.
    assert client.get_epss("CVE-2023-12345") is None
    assert client.last_source == "unavailable"


def test_malformed_response_degrades_to_none():
    client = NvdClient(fetcher=FakeFetcher(b"<html>not json</html>"),
                       min_interval=0)
    assert client.get_cve("CVE-2021-44228") is None


def test_epss_batch_request():
    fetcher = FakeFetcher(EPSS_FIXTURE)
    client = EpssClient(fetcher=fetcher, min_interval=0)
    records = client.get_epss_many(["CVE-2021-44228", "CVE-2023-12345",
                                    "CVE-2021-44228"])  # dupe collapsed
    assert set(records) == {"CVE-2021-44228", "CVE-2023-12345"}
    assert "cve=CVE-2021-44228,CVE-2023-12345" in fetcher.calls[0]["url"]
    assert client.get_epss_many([]) == {}


def test_kev_lookup_listed_and_absent():
    client = KevClient(fetcher=FakeFetcher(KEV_FIXTURE), min_interval=0)
    assert client.is_kev("CVE-2021-44228") is True
    # Catalog is cached in-memory? No: second call refetches without a
    # cache dir, so give the absent-check its own client.
    client2 = KevClient(fetcher=FakeFetcher(KEV_FIXTURE, KEV_FIXTURE),
                        min_interval=0)
    assert client2.is_kev("CVE-1999-0001") is False
    assert client2.get_kev("CVE-1999-0001") is None


# ---------------------------------------------------------------------------
# Rate limiting + API key handling
# ---------------------------------------------------------------------------

def test_rate_limit_waits_min_interval():
    clock = FakeClock()
    fetcher = FakeFetcher(EPSS_FIXTURE, EPSS_FIXTURE, EPSS_FIXTURE)
    client = EpssClient(fetcher=fetcher, clock=clock, sleeper=clock.sleep,
                        min_interval=5.0)
    client.get_epss("CVE-2021-44228")          # first fetch: no wait
    client.get_epss("CVE-2023-12345")          # immediate: waits 5s
    clock.advance(3.0)
    client.get_epss("CVE-2024-0001")           # 3s later: waits 2s
    assert clock.sleeps == [5.0, 2.0]
    assert len(fetcher.calls) == 3


def test_nvd_default_interval_depends_on_api_key(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert NvdClient(fetcher=FakeFetcher()).min_interval == 6.0
    monkeypatch.setenv("NVD_API_KEY", "test-key-value")
    assert NvdClient(fetcher=FakeFetcher()).min_interval == 0.6


def test_api_key_sent_as_header_never_returned(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "test-key-value")
    fetcher = FakeFetcher(NVD_FIXTURE)
    client = NvdClient(fetcher=fetcher, min_interval=0)
    record = client.get_cve("CVE-2021-44228")
    assert fetcher.calls[0]["headers"]["apiKey"] == "test-key-value"
    assert "test-key-value" not in json.dumps(record)


def test_no_api_key_header_without_env(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    fetcher = FakeFetcher(NVD_FIXTURE)
    NvdClient(fetcher=fetcher, min_interval=0).get_cve("CVE-2021-44228")
    assert "apiKey" not in fetcher.calls[0]["headers"]


def test_invalid_cve_id_raises_before_fetch():
    client = EpssClient(fetcher=FakeFetcher(), min_interval=0)
    with pytest.raises(ValueError):
        client.get_epss("CVE-2021-44228/../../etc")


# ---------------------------------------------------------------------------
# DiskCache unit behaviour
# ---------------------------------------------------------------------------

def test_disk_cache_roundtrip_and_corruption(tmp_path):
    clock = FakeClock()
    cache = DiskCache(str(tmp_path), ttl_seconds=100, clock=clock)
    assert cache.get("k") is None
    cache.put("k", {"a": 1})
    assert cache.get("k") == ({"a": 1}, True)
    clock.advance(101)
    assert cache.get("k") is None
    assert cache.get("k", allow_stale=True) == ({"a": 1}, False)
    # Corrupt the stored file: treated as a miss, never an exception.
    path = cache._path("k")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("{corrupt")
    assert cache.get("k", allow_stale=True) is None


def test_disk_cache_disabled_without_dir():
    cache = DiskCache(None)
    cache.put("k", {"a": 1})  # no-op, no error
    assert cache.get("k") is None
