"""NVD / EPSS (FIRST.org) / CISA KEV / OSV clients, stdlib only.

Design rules:

* **Injectable fetcher** -- every client takes ``fetcher(url, headers,
  timeout) -> bytes | str | dict``. Tests inject fakes; the default
  fetcher uses :mod:`urllib.request`. No test ever touches the network.
* **Local JSON disk cache with TTL** -- responses are cached under
  ``cache_dir`` (one JSON file per cache key, written atomically).
  Fresh cache entries are served without any fetch.
* **Rate-limit respect** -- a minimum interval between live fetches per
  client instance, enforced through an injectable ``clock``/``sleeper``
  so tests can assert the wait without actually sleeping.
* **API keys via environment only** -- a client is configured with the
  *name* of an environment variable (e.g. ``NVD_API_KEY``); the value is
  read at fetch time, sent as a header, and never logged, cached or
  included in any returned dict.
* **Graceful offline degradation** -- network/parse failures never raise
  out of the public lookup methods. The fallback order is:
  fresh cache -> live fetch -> stale cache -> ``None`` ("unknown").
  ``offline=True`` skips the live fetch entirely (cache-only mode).
  Callers must treat ``None`` as *unknown*, never as "not vulnerable".

Response shapes parsed (documented public schemas):

* NVD API 2.0: ``{"vulnerabilities": [{"cve": {"id": ..., "descriptions":
  [{"lang": "en", "value": ...}], "metrics": {"cvssMetricV31":
  [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
  "vectorString": "CVSS:3.1/..."}}]}, "weaknesses": [{"description":
  [{"value": "CWE-79"}]}], "references": [{"url": ...}]}}]}``
* EPSS API: ``{"status": "OK", "data": [{"cve": "CVE-...", "epss":
  "0.12345", "percentile": "0.98765", "date": "2026-12-20"}]}``
  (scores arrive as strings).
* CISA KEV feed: ``{"vulnerabilities": [{"cveID": ..., "vendorProject":
  ..., "product": ..., "vulnerabilityName": ..., "dateAdded": ...,
  "dueDate": ..., "requiredAction": ...,
  "knownRansomwareCampaignUse": "Known"|"Unknown"}]}``
* OSV (api.osv.dev): ``POST /v1/query`` with
  ``{"package": {"name": ..., "ecosystem": ...}, "version": ...}``
  returns ``{"vulns": [<OSV record>, ...]}``; ``GET /v1/vulns/{id}``
  returns one record. An OSV record carries ``id``, ``aliases``
  (CVE/GHSA/...), ``summary``, ``severity`` (CVSS vectors),
  ``affected[].ranges[].events`` (introduced/fixed),
  ``database_specific`` (``cwe_ids``, ``severity`` label),
  ``references``, ``published``/``modified`` and optionally
  ``withdrawn``. POST bodies are passed to the fetcher as a fourth
  argument; a legacy 3-argument fetcher cannot POST and OSV package
  queries then degrade to "unknown" instead of guessing.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import threading
import time
import urllib.parse
import urllib.request

__all__ = [
    "DiskCache",
    "BaseIntelClient",
    "NvdClient",
    "EpssClient",
    "KevClient",
    "OsvClient",
    "validate_osv_id",
    "default_fetcher",
    "CVE_ID_RE",
    "validate_cve_id",
]

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

_USER_AGENT = "n0perm-sentinel-intel/3.0 (+https://n0perm.com)"


def validate_cve_id(cve_id) -> str:
    """Return the normalised (upper-case) CVE id or raise ValueError."""
    cve = str(cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cve):
        raise ValueError(f"invalid CVE id: {cve_id!r}")
    return cve


def default_fetcher(url, headers, timeout, body=None):
    """Live fetcher based on urllib. Only used when network is allowed.

    ``body`` (bytes) turns the request into a POST with a JSON body
    (OSV query API); without it the request is a plain GET.
    """
    headers = dict(headers or {})
    if body is not None:
        headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(
        url, headers=headers, data=body,
        method="POST" if body is not None else "GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _fetcher_accepts_body(fetcher) -> bool:
    try:
        params = list(inspect.signature(fetcher).parameters.values())
    except (TypeError, ValueError):
        return False
    if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params):
        return True
    positional = [p for p in params if p.kind in (
        inspect.Parameter.POSITIONAL_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    return len(positional) >= 4


class DiskCache:
    """JSON-on-disk cache: ``{key, fetched_at, payload}`` per file.

    ``clock`` returns epoch seconds (injectable for TTL tests). Corrupt
    or unreadable entries are treated as misses, never as errors.
    """

    def __init__(self, cache_dir, ttl_seconds=86400, clock=None):
        self.cache_dir = str(cache_dir) if cache_dir else None
        self.ttl_seconds = float(ttl_seconds)
        self._clock = clock or time.time
        self._lock = threading.Lock()
        if self.cache_dir:
            os.makedirs(self.cache_dir, exist_ok=True)

    def _path(self, key: str) -> str:
        digest = hashlib.sha256(str(key).encode()).hexdigest()
        return os.path.join(self.cache_dir, f"{digest}.json")

    def get(self, key, allow_stale=False):
        """Return ``(payload, fresh)`` or ``None`` on a miss.

        With ``allow_stale=False`` an expired entry is a miss; with
        ``True`` it is returned with ``fresh=False`` (offline fallback).
        """
        if not self.cache_dir:
            return None
        try:
            with open(self._path(key), "r", encoding="utf-8") as fh:
                entry = json.load(fh)
            fetched_at = float(entry["fetched_at"])
            payload = entry["payload"]
        except (OSError, ValueError, KeyError, TypeError):
            return None
        fresh = (self._clock() - fetched_at) < self.ttl_seconds
        if fresh or allow_stale:
            return payload, fresh
        return None

    def put(self, key, payload) -> None:
        if not self.cache_dir:
            return
        entry = {"key": str(key), "fetched_at": self._clock(),
                 "payload": payload}
        path = self._path(key)
        tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            with self._lock:
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(entry, fh)
                os.replace(tmp, path)  # atomic on POSIX and Windows
        except OSError:
            # Cache write failure must never break a lookup.
            try:
                os.unlink(tmp)
            except OSError:
                pass


class BaseIntelClient:
    """Shared cache / rate-limit / offline machinery for intel clients."""

    name = "base"
    default_ttl = 86400.0
    default_min_interval = 1.0

    def __init__(self, cache_dir=None, fetcher=None, ttl_seconds=None,
                 min_interval=None, clock=None, sleeper=None, timeout=15.0,
                 offline=False, api_key_env=None):
        self._clock = clock or time.time
        self._sleeper = sleeper or time.sleep
        self.cache = DiskCache(
            cache_dir,
            ttl_seconds=self.default_ttl if ttl_seconds is None
            else ttl_seconds,
            clock=self._clock,
        )
        self.fetcher = fetcher or default_fetcher
        self.min_interval = float(
            self.default_min_interval if min_interval is None
            else min_interval)
        if self.min_interval < 0:
            raise ValueError("min_interval must be >= 0")
        self.timeout = float(timeout)
        self.offline = bool(offline)
        # Only the *name* of the env var is stored; the value is read at
        # fetch time and never logged or returned.
        self.api_key_env = api_key_env
        self._last_fetch_at = None
        self._lock = threading.Lock()
        self.last_source = None  # cache|live|stale-cache|offline|unavailable

    # -- internals ----------------------------------------------------------

    def _headers(self) -> dict:
        headers = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
        if self.api_key_env:
            key = os.environ.get(self.api_key_env)
            if key:
                headers["apiKey"] = key
        return headers

    def _respect_rate_limit(self) -> None:
        if self.min_interval <= 0:
            self._last_fetch_at = self._clock()
            return
        now = self._clock()
        if self._last_fetch_at is not None:
            wait = self._last_fetch_at + self.min_interval - now
            if wait > 0:
                self._sleeper(wait)
                now = self._clock()
        self._last_fetch_at = now

    def _fetch_json(self, url, cache_key, body=None):
        """Return ``(payload, source)``; payload is None when unknown.

        source is one of ``cache``, ``live``, ``stale-cache``,
        ``offline`` or ``unavailable``. Never raises for network or
        parse failures.
        """
        hit = self.cache.get(cache_key)
        if hit is not None:
            self.last_source = "cache"
            return hit[0], "cache"
        if self.offline:
            stale = self.cache.get(cache_key, allow_stale=True)
            if stale is not None:
                self.last_source = "stale-cache"
                return stale[0], "stale-cache"
            self.last_source = "offline"
            return None, "offline"
        with self._lock:
            # Another thread may have populated the cache while we waited.
            hit = self.cache.get(cache_key)
            if hit is not None:
                self.last_source = "cache"
                return hit[0], "cache"
            self._respect_rate_limit()
            try:
                if body is None:
                    raw = self.fetcher(url, self._headers(), self.timeout)
                elif _fetcher_accepts_body(self.fetcher):
                    raw = self.fetcher(url, self._headers(),
                                       self.timeout, body)
                else:
                    # Legacy 3-arg fetcher cannot POST; unknown, never
                    # a fabricated empty result.
                    raw = None
                payload = self._coerce_json(raw)
            except Exception:
                payload = None
            if payload is not None:
                self.cache.put(cache_key, payload)
                self.last_source = "live"
                return payload, "live"
        stale = self.cache.get(cache_key, allow_stale=True)
        if stale is not None:
            self.last_source = "stale-cache"
            return stale[0], "stale-cache"
        self.last_source = "unavailable"
        return None, "unavailable"

    @staticmethod
    def _coerce_json(raw):
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", errors="replace")
        if isinstance(raw, str):
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        return None


class NvdClient(BaseIntelClient):
    """NVD API 2.0 CVE lookup.

    Rate limits (NVD documented): 5 requests / 30s without an API key
    (=> 6s minimum interval), 50 / 30s with one (=> 0.6s). The interval
    is chosen from whether the key env var is set, unless overridden.
    """

    name = "nvd"
    default_ttl = 7 * 86400.0
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, *args, api_key_env="NVD_API_KEY",
                 min_interval=None, **kwargs):
        if min_interval is None:
            min_interval = 0.6 if (api_key_env
                                   and os.environ.get(api_key_env)) else 6.0
        super().__init__(*args, api_key_env=api_key_env,
                         min_interval=min_interval, **kwargs)

    def get_cve(self, cve_id):
        """Normalised CVE record dict, or None when unknown/unavailable."""
        cve = validate_cve_id(cve_id)
        url = f"{self.BASE_URL}?cveId={urllib.parse.quote(cve)}"
        payload, source = self._fetch_json(url, f"nvd:{cve}")
        if payload is None:
            return None
        record = self.parse(payload, cve)
        if record is not None:
            record["source"] = source
        return record

    @staticmethod
    def parse(payload, cve_id=None):
        """Parse an NVD API 2.0 response into a normalised dict/None."""
        try:
            vulns = payload.get("vulnerabilities") or []
            if not vulns:
                return None
            cve = vulns[0].get("cve") or {}
        except AttributeError:
            return None
        description = ""
        for desc in cve.get("descriptions") or []:
            if desc.get("lang") == "en":
                description = str(desc.get("value") or "")
                break
        score = vector = severity = version = None
        metrics = cve.get("metrics") or {}
        # Prefer CVSS v3.1, then v3.0, then v2.
        for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                         ("cvssMetricV2", "2.0")):
            entries = metrics.get(key) or []
            if not entries:
                continue
            # Prefer the Primary entry when several sources report.
            entry = next((e for e in entries
                          if e.get("type") == "Primary"), entries[0])
            data = entry.get("cvssData") or {}
            if data.get("baseScore") is not None:
                score = float(data["baseScore"])
                vector = str(data.get("vectorString") or "")
                severity = str(data.get("baseSeverity")
                               or entry.get("baseSeverity") or "").lower()
                version = ver
                break
        cwe_ids = []
        for weakness in cve.get("weaknesses") or []:
            for desc in weakness.get("description") or []:
                value = str(desc.get("value") or "").upper()
                # Skip placeholders like NVD-CWE-noinfo / NVD-CWE-Other.
                if re.fullmatch(r"CWE-\d+", value) and value not in cwe_ids:
                    cwe_ids.append(value)
        references = [str(r.get("url")) for r in cve.get("references") or []
                      if r.get("url")]
        return {
            "cve_id": str(cve.get("id") or cve_id or "").upper(),
            "description": description,
            "cvss_score": score,
            "cvss_vector": vector or "",
            "cvss_severity": severity or "",
            "cvss_version": version or "",
            "cwe_ids": cwe_ids,
            "references": references,
            "published": str(cve.get("published") or ""),
            "last_modified": str(cve.get("lastModified") or ""),
        }


class EpssClient(BaseIntelClient):
    """FIRST.org EPSS lookup (single CVE or comma-separated batch)."""

    name = "epss"
    default_ttl = 86400.0
    default_min_interval = 1.0
    BASE_URL = "https://api.first.org/data/v1/epss"

    def get_epss(self, cve_id):
        """``{cve_id, epss, percentile, date, source}`` or None."""
        cve = validate_cve_id(cve_id)
        return self.get_epss_many([cve]).get(cve)

    def get_epss_many(self, cve_ids):
        """Batch lookup -> ``{CVE_ID: record}`` (missing = unknown)."""
        cves = []
        for cve_id in cve_ids or []:
            cve = validate_cve_id(cve_id)
            if cve not in cves:
                cves.append(cve)
        if not cves:
            return {}
        query = urllib.parse.quote(",".join(cves), safe=",")
        url = f"{self.BASE_URL}?cve={query}"
        cache_key = "epss:" + ",".join(sorted(cves))
        payload, source = self._fetch_json(url, cache_key)
        if payload is None:
            return {}
        records = self.parse(payload)
        for record in records.values():
            record["source"] = source
        return records

    @staticmethod
    def parse(payload):
        """Parse an EPSS response into ``{CVE_ID: record}``."""
        records = {}
        if not isinstance(payload, dict):
            return records
        for row in payload.get("data") or []:
            try:
                cve = str(row.get("cve") or "").upper()
                if not CVE_ID_RE.match(cve):
                    continue
                records[cve] = {
                    "cve_id": cve,
                    "epss": float(row["epss"]),
                    "percentile": float(row["percentile"]),
                    "date": str(row.get("date") or ""),
                }
            except (KeyError, TypeError, ValueError):
                continue
        return records


class KevClient(BaseIntelClient):
    """CISA Known Exploited Vulnerabilities catalog.

    The whole catalog is one JSON feed, cached as a unit (default TTL
    24h). ``get_kev`` returns a record only when the CVE is listed;
    ``is_kev`` returns True/False when the catalog could be read and
    ``None`` when it could not (unknown -- never guess).
    """

    name = "kev"
    default_ttl = 86400.0
    default_min_interval = 1.0
    FEED_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json")

    def catalog(self):
        """``{CVE_ID: record}`` for the whole catalog, or None."""
        payload, source = self._fetch_json(self.FEED_URL, "kev:catalog")
        if payload is None:
            return None
        records = self.parse(payload)
        for record in records.values():
            record["source"] = source
        return records

    def get_kev(self, cve_id):
        """KEV record dict if listed, else None (absent *or* unknown).

        Use :meth:`is_kev` when the distinction matters.
        """
        cve = validate_cve_id(cve_id)
        catalog = self.catalog()
        if catalog is None:
            return None
        return catalog.get(cve)

    def is_kev(self, cve_id):
        """True/False if the catalog was readable, else None."""
        cve = validate_cve_id(cve_id)
        catalog = self.catalog()
        if catalog is None:
            return None
        return cve in catalog

    @staticmethod
    def parse(payload):
        """Parse the KEV feed into ``{CVE_ID: record}``."""
        records = {}
        if not isinstance(payload, dict):
            return records
        for row in payload.get("vulnerabilities") or []:
            cve = str(row.get("cveID") or "").upper()
            if not CVE_ID_RE.match(cve):
                continue
            ransomware = str(
                row.get("knownRansomwareCampaignUse") or "").strip().lower()
            records[cve] = {
                "cve_id": cve,
                "listed": True,
                "date_added": str(row.get("dateAdded") or ""),
                "due_date": str(row.get("dueDate") or ""),
                "ransomware": ransomware == "known",
                "vendor_project": str(row.get("vendorProject") or ""),
                "product": str(row.get("product") or ""),
                "vulnerability_name": str(row.get("vulnerabilityName") or ""),
                "required_action": str(row.get("requiredAction") or ""),
            }
        return records


# ---------------------------------------------------------------------------
# OSV (api.osv.dev)
# ---------------------------------------------------------------------------

# OSV record ids across ecosystems: CVE/GHSA plus the common native
# schemes. Deliberately strict: ids go into a URL path.
_OSV_ID_RE = re.compile(
    r"^(?:CVE-\d{4}-\d{4,}"
    r"|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
    r"|PYSEC-\d{4}-\d+"
    r"|GO-\d{4}-\d+"
    r"|RUSTSEC-\d{4}-\d+"
    r"|OSV-\d{4}-\d+"
    r"|MAL-\d{4}-\d+"
    r"|BIT-[A-Z]+-\d{4}-\d+"
    r"|DLA-\d+-\d+"
    r"|DSA-\d+-\d+"
    r"|USN-\d+-\d+)$",
    re.IGNORECASE)

# Canonical OSV ecosystem spellings for the names findings commonly use.
_ECOSYSTEM_ALIASES = {
    "npm": "npm", "node": "npm", "nodejs": "npm",
    "pypi": "PyPI", "python": "PyPI", "pip": "PyPI",
    "maven": "Maven", "java": "Maven",
    "go": "Go", "golang": "Go",
    "cargo": "crates.io", "crates.io": "crates.io", "rust": "crates.io",
    "nuget": "NuGet", ".net": "NuGet", "dotnet": "NuGet",
    "rubygems": "RubyGems", "gem": "RubyGems", "ruby": "RubyGems",
    "packagist": "Packagist", "composer": "Packagist", "php": "Packagist",
    "pub": "Pub", "dart": "Pub",
    "hex": "Hex", "elixir": "Hex",
    "debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine",
    "android": "Android", "linux": "Linux", "oss-fuzz": "OSS-Fuzz",
    "github actions": "GitHub Actions", "hackage": "Hackage",
    "conan": "ConanCenter", "cran": "CRAN", "swifturl": "SwiftURL",
}


def validate_osv_id(osv_id) -> str:
    """Return the normalised OSV id or raise ValueError.

    CVE ids are upper-cased; GHSA ids keep the canonical
    ``GHSA-xxxx-xxxx-xxxx`` lower-case suffix form OSV uses.
    """
    text = str(osv_id or "").strip()
    if not _OSV_ID_RE.match(text):
        raise ValueError(f"invalid OSV id: {osv_id!r}")
    upper = text.upper()
    if upper.startswith("GHSA-"):
        return "GHSA-" + text[5:].lower()
    return upper


def normalise_ecosystem(ecosystem) -> str:
    text = str(ecosystem or "").strip()
    return _ECOSYSTEM_ALIASES.get(text.lower(), text)


class OsvClient(BaseIntelClient):
    """OSV vulnerability database client (api.osv.dev, no key needed).

    Same contract as the other intel clients: injectable fetcher,
    disk cache with TTL, minimum-interval rate limiting, offline
    (cache-only) mode, and ``None``/unknown instead of fabricated
    answers when a lookup cannot be completed. The one distinction
    that matters: a successful package query with no matches returns
    ``[]`` (known: OSV has no record for that exact version), while
    an unavailable lookup returns ``None`` (unknown).
    """

    name = "osv"
    default_ttl = 86400.0
    default_min_interval = 1.0
    BASE_URL = "https://api.osv.dev/v1"

    def get_vuln(self, osv_id):
        """One normalised OSV record by id/alias, or None if unknown."""
        vid = validate_osv_id(osv_id)
        url = f"{self.BASE_URL}/vulns/{urllib.parse.quote(vid, safe='')}"
        payload, source = self._fetch_json(url, f"osv:vuln:{vid}")
        if payload is None:
            return None
        record = self.parse_record(payload)
        if record is not None:
            record["source"] = source
            record["known"] = True
        return record

    def query_package(self, name, ecosystem, version=None):
        """Records affecting ``name``@``version`` in ``ecosystem``.

        Returns a list (possibly empty = checked, no OSV record) or
        ``None`` when the lookup could not be completed (offline with
        no cache, network/parse failure, legacy fetcher).
        """
        package = str(name or "").strip()
        eco = normalise_ecosystem(ecosystem)
        if not package or not eco:
            raise ValueError("package name and ecosystem are required")
        if any(c in package for c in " \t\n\r;|&$`\\\"'<>"):
            raise ValueError(f"invalid package name: {name!r}")
        query = {"package": {"name": package, "ecosystem": eco}}
        if version:
            query["version"] = str(version).strip()
        body = json.dumps(query, sort_keys=True).encode("utf-8")
        cache_key = "osv:query:" + hashlib.sha256(body).hexdigest()
        payload, source = self._fetch_json(
            f"{self.BASE_URL}/query", cache_key, body=body)
        if payload is None:
            return None
        records = []
        for row in payload.get("vulns") or []:
            record = self.parse_record(row)
            if record is not None:
                record["source"] = source
                record["known"] = True
                records.append(record)
        return records

    @staticmethod
    def parse_record(payload):
        """Normalise one OSV record dict, or None when malformed."""
        if not isinstance(payload, dict) or not payload.get("id"):
            return None
        aliases = [str(a) for a in payload.get("aliases") or [] if a]
        cve_ids = [a.upper() for a in aliases if CVE_ID_RE.match(a)]
        if CVE_ID_RE.match(str(payload["id"])):
            cve_ids.insert(0, str(payload["id"]).upper())
        db = payload.get("database_specific")
        db = db if isinstance(db, dict) else {}
        cwe_ids = []
        for value in db.get("cwe_ids") or []:
            match = re.fullmatch(r"CWE-(\d+)", str(value).strip(),
                                 re.IGNORECASE)
            if match:
                cwe = f"CWE-{int(match.group(1))}"
                if cwe not in cwe_ids:
                    cwe_ids.append(cwe)
        # Severity entries carry CVSS vectors (score field) in OSV.
        cvss_vector = ""
        for entry in payload.get("severity") or []:
            if not isinstance(entry, dict):
                continue
            score = str(entry.get("score") or "")
            if score.upper().startswith("CVSS:"):
                cvss_vector = score.upper()
                if str(entry.get("type") or "").upper() == "CVSS_V3":
                    break
        affected, fixed_versions = [], []
        for item in payload.get("affected") or []:
            if not isinstance(item, dict):
                continue
            package = item.get("package") or {}
            entry = {
                "ecosystem": normalise_ecosystem(
                    package.get("ecosystem") or ""),
                "name": str(package.get("name") or ""),
                "purl": str(package.get("purl") or ""),
                "versions": [str(v) for v in item.get("versions") or []],
                "fixed_versions": [],
                "introduced_versions": [],
            }
            for range_ in item.get("ranges") or []:
                if not isinstance(range_, dict):
                    continue
                for event in range_.get("events") or []:
                    if not isinstance(event, dict):
                        continue
                    if event.get("fixed"):
                        fixed = str(event["fixed"])
                        entry["fixed_versions"].append(fixed)
                        if fixed not in fixed_versions:
                            fixed_versions.append(fixed)
                    if event.get("introduced"):
                        entry["introduced_versions"].append(
                            str(event["introduced"]))
            affected.append(entry)
        references = [str(r.get("url")) for r in
                      payload.get("references") or []
                      if isinstance(r, dict) and r.get("url")]
        return {
            "osv_id": str(payload["id"]),
            "aliases": aliases,
            "cve_ids": cve_ids,
            "cwe_ids": cwe_ids,
            "summary": str(payload.get("summary") or ""),
            "details": str(payload.get("details") or "")[:2000],
            "severity_label": str(db.get("severity") or "").lower(),
            "cvss_vector": cvss_vector,
            "affected": affected,
            "fixed_versions": fixed_versions,
            "references": references,
            "published": str(payload.get("published") or ""),
            "modified": str(payload.get("modified") or ""),
            "withdrawn": str(payload.get("withdrawn") or ""),
            "known": True,
            "source": "",
        }
