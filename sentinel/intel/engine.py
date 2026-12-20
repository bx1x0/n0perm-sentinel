"""Vulnerability intelligence engine: enrich core Findings with intel.

Pipeline (:meth:`VulnIntelEngine.enrich`):

1. Extract CVE/CWE/OSV ids and package coordinates (name, ecosystem,
   version) from title, description, evidence and references.
2. Dedupe: findings on the same asset sharing a CVE or OSV id (alias
   sets are unioned, so a GHSA report and a CVE report of the same
   flaw merge), or the same normalised title when there is no id,
   merge into one enriched finding; provenance, evidence, CWE/tech
   unions and the merged finding ids are preserved, highest severity
   wins as primary.
3. Identify affected asset (normalised host[:port]) and technology /
   service from evidence keywords (with versions when present).
4. Look up NVD (CVSS/CWE), EPSS, CISA KEV and OSV through the
   injectable clients. OSV is queried by OSV/GHSA id and by exact
   package@version (a bare CVE with no package coordinate is not
   guessed at: OSV alias lookup by CVE is not a documented guarantee,
   so OSV stays *unknown* for those). OSV aliases map back to
   CVE/CWE, its CVSS vector can supply the score, and its fixed
   versions drive remediation actions. A CVSS vector/score stated in
   the finding itself is parsed first and used when intel is absent.
5. Classify confidence (confirmed vs suspected -- an exact
   package@version OSV match confirms presence; a checked OSV lookup
   with no match for the claimed flaw is a false-positive indicator
   and forces suspected), collect false-positive indicators,
   evaluate exploitability, compute the contextual risk score and a
   remediation priority (P1-immediate .. P4-monitor) with concrete
   actions. Output is sorted by risk, highest first.
6. Correlate: enriched findings sharing an asset host, technology,
   CVE, OSV id or package list each other in
   ``related_finding_ids`` with reasons in ``correlation``.

Offline behaviour (deliberate, no bundled sample data): by default the
engine makes **no network calls at all**. Lookups are served from the
local JSON cache under ``cache_dir`` (stale entries included) or return
"unknown". Network access happens only when the caller injects fetchers
/ clients, or passes ``allow_network=True`` (the CLI's explicit online
mode). Enrichment is fully functional offline -- extraction, dedupe,
correlation, tech identification, CVSS-vector scoring, confidence,
FP indicators and risk scoring all work with zero intel data; EPSS/KEV
components simply contribute 0 and KEV is reported as *unknown*
(``kev.known=False``), never as "not listed".

Contextual risk formula (0-100, additive, documented weights):

===========================  ==========================================
component                    points
===========================  ==========================================
CVSS base score              ``40 * cvss / 10`` (severity-derived
                             pseudo-score when CVSS is unknown:
                             info 0.5, low 3, medium 5.5, high 7.5,
                             critical 9.5)
EPSS                         ``25 * epss`` (0 when unknown)
CISA KEV                     ``20`` when listed (0 otherwise/unknown)
Exposure                     ``10 * exposure`` where exposure is 1.0
                             internet-facing, 0.6 default/unknown,
                             0.3 internal/private/localhost
Confidence                   ``5`` confirmed, ``2`` suspected
False-positive indicators    ``-5`` each, capped at ``-15``
===========================  ==========================================

Total is clamped to 0-100. The per-component breakdown is stored in
``EnrichedFinding.risk_factors`` so reports can explain every score.
Consequence: a KEV-listed, high-EPSS critical outranks a plain medium
by a wide margin, and version-only banner matches are discounted.
"""
from __future__ import annotations

import math
import re
from urllib.parse import urlparse

from sentinel.core.models import Finding, Severity
from sentinel.intel.clients import (
    EpssClient,
    KevClient,
    NvdClient,
    OsvClient,
    normalise_ecosystem,
)
from sentinel.intel.models import (
    Confidence,
    CvssInfo,
    EnrichedFinding,
    EpssInfo,
    KevInfo,
    OsvInfo,
)

__all__ = [
    "VulnIntelEngine",
    "extract_cve_ids",
    "extract_cwe_ids",
    "extract_osv_ids",
    "extract_package_coordinate",
    "parse_cvss_vector",
    "cvss31_base_score",
    "cvss_severity",
    "identify_tech",
    "normalise_asset",
    "RISK_WEIGHTS",
]

_CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,})\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)
_CVSS_VECTOR_RE = re.compile(
    r"CVSS:3\.[01]/(?:AV|AC|PR|UI|S|C|I|A):[A-Z](?:/(?:AV|AC|PR|UI|S|C|I|A):[A-Z]){7}",
    re.IGNORECASE)
_CVSS_SCORE_RE = re.compile(
    r"\bCVSS(?:\s*v?3(?:\.\d)?)?(?:\s*base)?\s*(?:score)?\s*[:=]?\s*"
    r"(10(?:\.0)?|\d(?:\.\d)?)\b", re.IGNORECASE)

RISK_WEIGHTS = {
    "cvss": 40.0,
    "epss": 25.0,
    "kev": 20.0,
    "exposure": 10.0,
    "confidence_confirmed": 5.0,
    "confidence_suspected": 2.0,
    "false_positive_each": -5.0,
    "false_positive_cap": -15.0,
}

_SEVERITY_PSEUDO_CVSS = {
    Severity.INFO: 0.5, Severity.LOW: 3.0, Severity.MEDIUM: 5.5,
    Severity.HIGH: 7.5, Severity.CRITICAL: 9.5,
}


# ---------------------------------------------------------------------------
# Identifier extraction
# ---------------------------------------------------------------------------

def extract_cve_ids(text) -> list:
    """All CVE ids in ``text``, upper-cased, deduped, order preserved."""
    seen, out = set(), []
    for match in _CVE_RE.finditer(str(text or "")):
        cve = f"CVE-{match.group(1)}-{match.group(2)}"
        if cve not in seen:
            seen.add(cve)
            out.append(cve)
    return out


def extract_cwe_ids(text) -> list:
    """All CWE ids in ``text`` (``CWE-79`` form), deduped, order kept."""
    seen, out = set(), []
    for match in _CWE_RE.finditer(str(text or "")):
        cwe = f"CWE-{int(match.group(1))}"
        if cwe not in seen:
            seen.add(cwe)
            out.append(cwe)
    return out


_OSV_ID_RE = re.compile(
    r"\b(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
    r"|PYSEC-\d{4}-\d+|GO-\d{4}-\d+|RUSTSEC-\d{4}-\d+"
    r"|OSV-\d{4}-\d+|MAL-\d{4}-\d+)\b", re.IGNORECASE)


def extract_osv_ids(text) -> list:
    """All OSV-native ids (GHSA/PYSEC/GO/RUSTSEC/...) in ``text``."""
    seen, out = set(), []
    for match in _OSV_ID_RE.finditer(str(text or "")):
        raw = match.group(0)
        osv_id = ("GHSA-" + raw[5:].lower()
                  if raw.upper().startswith("GHSA-") else raw.upper())
        if osv_id not in seen:
            seen.add(osv_id)
            out.append(osv_id)
    return out


_ECOSYSTEM_WORDS = (
    "npm", "PyPI", "Maven", "Go", "crates.io", "NuGet", "RubyGems",
    "Packagist", "Pub", "Hex", "Debian", "Ubuntu", "Alpine",
)
_PURL_RE = re.compile(
    r"pkg:([a-zA-Z][\w.-]*)/([@\w./%:-]+)@(\d[\w.+-]*)")
_PKG_AT_RE = re.compile(
    r"([@\w][\w./:-]*)@(\d+\.\d+[\w.+-]*)\s*\(("
    + "|".join(re.escape(e) for e in _ECOSYSTEM_WORDS) + r")\)",
    re.IGNORECASE)
_PKG_LABEL_RE = re.compile(
    r"\b(?:package|dependency|library)\s*[:=]?\s*"
    r"([@\w][\w./:-]*)@?(\d+\.\d+[\w.+-]*)?", re.IGNORECASE)
_ECOSYSTEM_HINT_RE = re.compile(
    r"\becosystem\s*[:=]\s*([A-Za-z][\w. -]*)", re.IGNORECASE)
_REQUIREMENTS_RE = re.compile(
    r"^\s*([A-Za-z][\w.-]*)==([\w.+-]+)\s*$", re.MULTILINE)


def extract_package_coordinate(text):
    """Extract ``{name, ecosystem, version}`` from finding text, or None.

    Recognises package URLs (``pkg:npm/lodash@4.17.20``), the
    osv-scanner title shape (``GHSA-... in lodash@4.17.20 (npm)``),
    labelled packages with an ecosystem hint, and ``name==version``
    pins when the text says requirements/PyPI. A bare ``name@version``
    with no ecosystem evidence is *not* enough -- guessing an
    ecosystem would query OSV for the wrong package.
    """
    haystack = str(text or "")
    match = _PURL_RE.search(haystack)
    if match:
        from urllib.parse import unquote
        return {"name": unquote(match.group(2)),
                "ecosystem": normalise_ecosystem(match.group(1)),
                "version": match.group(3)}
    match = _PKG_AT_RE.search(haystack)
    if match:
        return {"name": match.group(1),
                "ecosystem": normalise_ecosystem(match.group(3)),
                "version": match.group(2)}
    hint = _ECOSYSTEM_HINT_RE.search(haystack)
    match = _PKG_LABEL_RE.search(haystack)
    if match and match.group(2) and hint:
        return {"name": match.group(1),
                "ecosystem": normalise_ecosystem(
                    hint.group(1).strip().split()[0]),
                "version": match.group(2)}
    if "requirements" in haystack.lower() or \
            "pypi" in haystack.lower():
        match = _REQUIREMENTS_RE.search(haystack)
        if match:
            return {"name": match.group(1), "ecosystem": "PyPI",
                    "version": match.group(2)}
    # One well-known tech->package mapping: a Log4j version in evidence
    # is the Maven log4j-core artifact. Nothing else is guessed.
    techs, versions = identify_tech(haystack)
    if "log4j" in versions:
        return {"name": "org.apache.logging.log4j:log4j-core",
                "ecosystem": "Maven", "version": versions["log4j"]}
    return None


def _version_tuple(version):
    parts = []
    for piece in re.split(r"[.\-_+]", str(version or "")):
        match = re.match(r"\d+", piece)
        parts.append(int(match.group(0)) if match else 0)
    return tuple(parts) or (0,)


def _finding_text(finding: Finding) -> str:
    refs = " ".join(str(r) for r in finding.references or [])
    return "\n".join([finding.title or "", finding.description or "",
                      finding.evidence or "", refs])


# ---------------------------------------------------------------------------
# CVSS v3.1 base score (FIRST specification, implemented exactly)
# ---------------------------------------------------------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
_METRIC_VALUES = {
    "AV": _AV, "AC": _AC, "PR": _PR_UNCHANGED, "UI": _UI,
    "S": {"U": 0, "C": 1}, "C": _CIA, "I": _CIA, "A": _CIA,
}


def parse_cvss_vector(vector) -> dict:
    """Parse a CVSS v3.x vector into ``{metric: letter}``.

    Accepts ``CVSS:3.1/AV:N/...``, ``CVSS:3.0/...`` and bare
    ``AV:N/AC:L/...`` forms. Raises ValueError on anything malformed,
    incomplete, duplicated or with an unknown metric value.
    """
    text = str(vector or "").strip().upper()
    if text.startswith("CVSS:"):
        head, _, rest = text.partition("/")
        if head not in ("CVSS:3.0", "CVSS:3.1"):
            raise ValueError(f"unsupported CVSS version in vector: {vector!r}")
        text = rest
    metrics = {}
    for part in text.split("/"):
        if not part:
            continue
        name, sep, value = part.partition(":")
        if not sep or name not in _METRIC_VALUES:
            raise ValueError(f"invalid CVSS vector component: {part!r}")
        if name in metrics:
            raise ValueError(f"duplicate CVSS metric: {name}")
        if value not in _METRIC_VALUES[name]:
            raise ValueError(f"invalid value {value!r} for CVSS metric {name}")
        metrics[name] = value
    missing = set(_METRIC_VALUES) - set(metrics)
    if missing:
        raise ValueError(
            f"incomplete CVSS vector, missing: {', '.join(sorted(missing))}")
    return metrics


def _round_up(value: float) -> float:
    """CVSS v3.1 round-up (5-decimal precision rule from the spec)."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss31_base_score(vector) -> float:
    """CVSS v3.1 (and v3.0, same formula) base score for ``vector``.

    Implements the FIRST CVSS v3.1 specification exactly, including the
    scope-dependent PR weights, the changed-scope impact formula and
    the specified round-up. Raises ValueError for invalid vectors.
    """
    m = parse_cvss_vector(vector)
    scope_changed = m["S"] == "C"
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
    c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _round_up(min(1.08 * (impact + exploitability), 10.0))
    return _round_up(min(impact + exploitability, 10.0))


def cvss_severity(score) -> str:
    """CVSS qualitative severity rating for a base score."""
    if score is None:
        return ""
    score = float(score)
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


# ---------------------------------------------------------------------------
# Asset / technology identification
# ---------------------------------------------------------------------------

def normalise_asset(target) -> str:
    """Normalise a target to ``host`` or ``host:port`` (lower-case).

    URLs reduce to their host (non-default explicit port kept),
    ``host:port`` and bare hosts pass through normalised, paths and
    trailing dots are stripped. Unparseable input is returned stripped
    and lower-cased rather than raising.
    """
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return text.lower()
        try:
            port = parsed.port
        except ValueError:
            port = None
        default = {"http": 80, "https": 443}.get(parsed.scheme.lower())
        if port and port != default:
            return f"{host}:{port}"
        return host
    host = text.split("/", 1)[0].strip().lower().rstrip(".")
    return host


def _asset_host(asset: str) -> str:
    if asset.count(":") == 1 and asset.rpartition(":")[2].isdigit():
        return asset.rpartition(":")[0]
    return asset.strip("[]")


# keyword -> canonical tech name. Ordered: specific before generic.
_TECH_KEYWORDS = [
    ("microsoft exchange", "microsoft-exchange"),
    ("exchange server", "microsoft-exchange"),
    ("apache tomcat", "tomcat"),
    ("tomcat", "tomcat"),
    ("apache httpd", "apache"),
    ("apache/", "apache"),
    ("apache ", "apache"),
    ("nginx", "nginx"),
    ("openssh", "openssh"),
    ("openssl", "openssl"),
    ("wordpress", "wordpress"),
    ("log4j", "log4j"),
    ("spring framework", "spring"),
    ("spring boot", "spring"),
    ("microsoft-iis", "iis"),
    ("iis/", "iis"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("postgresql", "postgresql"),
    ("postgres", "postgresql"),
    ("mongodb", "mongodb"),
    ("redis", "redis"),
    ("elasticsearch", "elasticsearch"),
    ("jenkins", "jenkins"),
    ("gitlab", "gitlab"),
    ("kubernetes", "kubernetes"),
    ("docker", "docker"),
    ("node.js", "nodejs"),
    ("nodejs", "nodejs"),
    ("php/", "php"),
    ("php ", "php"),
    ("citrix", "citrix"),
    ("fortinet", "fortinet"),
    ("fortigate", "fortinet"),
    ("vmware", "vmware"),
    ("cisco", "cisco"),
    ("palo alto", "palo-alto"),
    ("globalprotect", "palo-alto"),
    ("ivanti", "ivanti"),
    ("confluence", "confluence"),
    ("jira", "jira"),
    ("drupal", "drupal"),
    ("joomla", "joomla"),
    ("laravel", "laravel"),
    ("django", "django"),
    ("flask", "flask"),
    ("express", "express"),
    ("samba", "samba"),
    ("proftpd", "proftpd"),
    ("vsftpd", "vsftpd"),
    ("exim", "exim"),
    ("postfix", "postfix"),
    ("bind9", "bind"),
    ("cloudflare", "cloudflare"),
]

# Version directly after the product keyword: "Apache/2.4.49" (keyword
# already consumed the slash), "nginx/1.18.0", "OpenSSH_8.9", "Log4j 2.14".
_VERSION_RE = re.compile(r"^[/\s_]?v?(\d+\.\d+(?:\.\d+)?(?:[._-][\w.]+)?)")


def identify_tech(text):
    """Identify technologies/services named in ``text``.

    Returns ``(tech_names, {tech: version})``. Versions are captured
    when they directly follow the product name (``Apache/2.4.49``,
    ``OpenSSH 8.9``, ``nginx/1.18.0``).
    """
    haystack = str(text or "")
    lowered = haystack.lower()
    techs, versions = [], {}
    for keyword, tech in _TECH_KEYWORDS:
        idx = lowered.find(keyword)
        if idx == -1:
            continue
        if tech not in techs:
            techs.append(tech)
        if tech not in versions:
            tail = haystack[idx + len(keyword):idx + len(keyword) + 24]
            match = _VERSION_RE.match(tail)
            if match:
                versions[tech] = match.group(1)
    return techs, versions


# ---------------------------------------------------------------------------
# Confidence / false-positive / exposure heuristics
# ---------------------------------------------------------------------------

_VERIFIED_MARKERS = (
    "confirmed", "verified", "exploit succeeded", "exploited",
    "proof of concept", "poc verified", "actively exploited",
    "authenticated check", "vulnerability confirmed", "successfully exploited",
)
_VERSION_ONLY_MARKERS = (
    "version", "banner", "based on the version", "version check",
    "may be vulnerable", "might be vulnerable", "potentially vulnerable",
    "could be vulnerable", "appears to be running",
)
_NEGATIVE_MARKERS = (
    "not vulnerable", "not affected", "patched", "false positive",
    "no vulnerability", "not exploitable",
)
_EXPLOIT_MARKERS = (
    "exploit available", "public exploit", "exploit code", "metasploit",
    "actively exploited", "exploited in the wild", "known exploited",
)
_INTERNAL_MARKERS = (
    "internal", "intranet", "localhost", "private network", "lan only",
)
_PUBLIC_MARKERS = (
    "internet-facing", "internet facing", "publicly accessible",
    "public-facing", "externally accessible", "exposed to the internet",
)
_PRIVATE_IP_RE = re.compile(
    r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1$|localhost$)")
_PUBLIC_PORT_RE = re.compile(r"\b(?:port\s*)?(80|443|22|3389|8080|8443)\b"
                             r"[^\n]{0,24}\bopen\b", re.IGNORECASE)


def _contains(text: str, markers) -> bool:
    return any(marker in text for marker in markers)


def _exposure(asset: str, text_lower: str) -> float:
    host = _asset_host(asset)
    if _contains(text_lower, _INTERNAL_MARKERS) or _PRIVATE_IP_RE.match(host):
        return 0.3
    if _contains(text_lower, _PUBLIC_MARKERS) or _PUBLIC_PORT_RE.search(text_lower):
        return 1.0
    return 0.6


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class VulnIntelEngine:
    """Enrich findings with CVE/CWE/CVSS/EPSS/KEV/OSV intelligence.

    Parameters:
        cache_dir: directory for the clients' local JSON cache.
        fetchers: ``{"nvd": fn, "epss": fn, "kev": fn, "osv": fn}``
            or a single fetcher callable used for all four (tests
            inject fakes; OSV package queries need a 4-argument
            fetcher that accepts a POST body, otherwise they degrade
            to unknown).
        clients: ``{"nvd": NvdClient, "epss": ..., "kev": ...,
            "osv": OsvClient}`` pre-built clients (takes precedence
            over fetchers).
        allow_network: when False (default) and no fetchers/clients are
            injected, clients run cache-only/offline. Set True only for
            an explicit online mode (e.g. a CLI ``--online`` flag).
        clock/sleeper: injectable time functions passed to clients.
    """

    def __init__(self, cache_dir=None, fetchers=None, clients=None,
                 allow_network=False, clock=None, sleeper=None):
        clients = dict(clients or {})
        if isinstance(fetchers, dict):
            fetcher_map = dict(fetchers)
        elif fetchers is not None:
            fetcher_map = {"nvd": fetchers, "epss": fetchers,
                           "kev": fetchers, "osv": fetchers}
        else:
            fetcher_map = {}
        def _common(name):
            # Offline unless network is explicitly allowed or this
            # specific client was injected: injecting an OSV fetcher
            # must not silently enable live NVD/EPSS/KEV lookups.
            injected = name in clients or name in fetcher_map
            return {"cache_dir": cache_dir, "clock": clock,
                    "sleeper": sleeper,
                    "offline": not allow_network and not injected}
        self.nvd = clients.get("nvd") or NvdClient(
            fetcher=fetcher_map.get("nvd"), **_common("nvd"))
        self.epss = clients.get("epss") or EpssClient(
            fetcher=fetcher_map.get("epss"), **_common("epss"))
        self.kev = clients.get("kev") or KevClient(
            fetcher=fetcher_map.get("kev"), **_common("kev"))
        self.osv = clients.get("osv") or OsvClient(
            fetcher=fetcher_map.get("osv"), **_common("osv"))
        self.offline = not allow_network and not (clients or fetcher_map)

    # -- public API ---------------------------------------------------------

    def enrich(self, findings, lifecycle=None) -> list:
        """Enrich ``findings`` -> list[EnrichedFinding], risk-sorted.

        When ``lifecycle`` (a FindingLifecycle) is given, enriched
        findings are registered there and their stored lifecycle
        status is applied, so remediated/false-positive findings keep
        that status (and drop to P4-monitor) across rescans.
        """
        groups = self._dedupe(list(findings or []))
        # OSV first: alias expansion (GHSA -> CVE) must happen before
        # the EPSS/KEV lookups so they see the resolved CVE ids.
        for group in groups:
            self._resolve_osv(group)
        groups = self._merge_resolved_groups(groups)
        # EPSS batch + KEV catalog are fetched once for the whole run.
        all_cves = sorted({cve for g in groups for cve in g["cve_ids"]})
        epss_records = {}
        if all_cves:
            try:
                epss_records = self.epss.get_epss_many(all_cves)
            except Exception:
                epss_records = {}
        kev_catalog = None
        if all_cves:
            try:
                kev_catalog = self.kev.catalog()
            except Exception:
                kev_catalog = None
        enriched = [
            self._enrich_group(group, epss_records, kev_catalog)
            for group in groups
        ]
        self._correlate(enriched)
        if lifecycle is not None:
            try:
                lifecycle.register_many(enriched)
                for item in enriched:
                    status = lifecycle.status_of(item.id)
                    if status is not None:
                        item.status = status
                        if status.value in ("remediated",
                                            "false_positive"):
                            item.remediation_priority = "P4-monitor"
            except Exception:
                pass  # lifecycle is advisory; enrichment still stands
        enriched.sort(key=lambda e: (-e.contextual_risk,
                                     -e.severity.rank, e.title))
        return enriched

    @staticmethod
    def remediation_queue(enriched) -> list:
        """Open findings in remediation order (P1 first, then risk).

        Remediated / false-positive findings are excluded.
        """
        order = {"P1-immediate": 0, "P2-high": 1, "P3-medium": 2,
                  "P4-monitor": 3}
        open_items = [e for e in enriched or []
                      if e.status.value not in ("remediated",
                                                "false_positive")]
        return sorted(open_items, key=lambda e: (
            order.get(e.remediation_priority, 3),
            -e.contextual_risk, e.title))

    @staticmethod
    def group_by_asset(enriched) -> dict:
        """``{asset_host: [EnrichedFinding, ...]}`` correlation view."""
        groups = {}
        for item in enriched or []:
            groups.setdefault(_asset_host(item.affected_asset),
                              []).append(item)
        return groups

    @staticmethod
    def group_by_package(enriched) -> dict:
        """``{"ecosystem:name": [EnrichedFinding, ...]}`` view."""
        groups = {}
        for item in enriched or []:
            if item.package_name:
                key = (f"{item.package_ecosystem}:{item.package_name}"
                       if item.package_ecosystem else item.package_name)
                groups.setdefault(key, []).append(item)
        return groups

    @staticmethod
    def group_by_tech(enriched) -> dict:
        """``{tech: [EnrichedFinding, ...]}`` correlation view."""
        groups = {}
        for item in enriched or []:
            for tech in item.affected_tech:
                groups.setdefault(tech, []).append(item)
        return groups

    # -- dedupe ---------------------------------------------------------------

    def _dedupe(self, findings) -> list:
        items = []
        for finding in findings:
            if not isinstance(finding, Finding):
                finding = Finding.from_dict(finding)
            text = _finding_text(finding)
            items.append({
                "finding": finding, "text": text,
                "asset": normalise_asset(finding.target),
                "cve_ids": extract_cve_ids(text),
                "osv_ids": extract_osv_ids(text),
                "cwe_ids": extract_cwe_ids(text),
                "package": extract_package_coordinate(text),
            })
        # Union-find: same asset host + a shared CVE/OSV id is the same
        # flaw even when scanners name it differently (GHSA vs CVE
        # alias reports merge). Id-less findings merge only on the
        # same normalised title + asset, as before.
        parent = list(range(len(items)))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(i, j):
            ri, rj = find(i), find(j)
            if ri != rj:
                parent[max(ri, rj)] = min(ri, rj)

        seen = {}
        for i, item in enumerate(items):
            host = _asset_host(item["asset"])
            keys = [(host, "cve", cve) for cve in item["cve_ids"]]
            keys += [(host, "osv", osv) for osv in item["osv_ids"]]
            if not keys:
                keys = [(host, "title", re.sub(
                    r"\s+", " ",
                    item["finding"].title.strip().lower()))]
            for key in keys:
                if key in seen:
                    union(i, seen[key])
                else:
                    seen[key] = i
        groups, order = {}, []
        for i, item in enumerate(items):
            root = find(i)
            group = groups.get(root)
            if group is None:
                group = {
                    "asset": item["asset"], "cve_ids": [], "osv_ids": [],
                    "cwe_ids": [], "findings": [], "texts": [],
                    "package": None,
                }
                groups[root] = group
                order.append(group)
            group["findings"].append(item["finding"])
            group["texts"].append(item["text"])
            for field_name in ("cve_ids", "osv_ids", "cwe_ids"):
                for value in item[field_name]:
                    if value not in group[field_name]:
                        group[field_name].append(value)
            if group["package"] is None and item["package"]:
                group["package"] = item["package"]
        # Scanner disagreement: a negative claim about the same CVE+asset
        # (or same asset+tech) as a positive claim. Recorded per group so
        # the positive finding carries the FP indicator.
        self._mark_disagreements(order)
        return order

    @staticmethod
    def _mark_disagreements(groups) -> None:
        negatives = []
        for group in groups:
            text_lower = "\n".join(group["texts"]).lower()
            group["negative"] = _contains(text_lower, _NEGATIVE_MARKERS)
            if group["negative"]:
                techs, _ = identify_tech(text_lower)
                negatives.append((group, set(techs)))
        for group in groups:
            group["disagreement"] = False
            if group["negative"]:
                continue
            techs, _ = identify_tech("\n".join(group["texts"]).lower())
            for neg_group, neg_techs in negatives:
                if neg_group is group:
                    continue
                if _asset_host(neg_group["asset"]) != _asset_host(group["asset"]):
                    continue
                shared_cve = set(neg_group["cve_ids"]) & set(group["cve_ids"])
                shared_tech = neg_techs & set(techs)
                if shared_cve or shared_tech:
                    group["disagreement"] = True
                    break

    # -- per-group enrichment -------------------------------------------------

    def _resolve_osv(self, group) -> None:
        """OSV lookup for one dedupe group; expands CVE/CWE aliases.

        Queries by OSV-native id and by exact package@version only.
        Sets ``group["osv_info"]`` (OsvInfo), ``group["osv_records"]``
        (matched normalised records) and ``group["osv_fp"]``
        (false-positive indicators from a checked lookup). Offline /
        unavailable lookups leave ``known=False`` and add nothing --
        unknown is never reported as "not in OSV".
        """
        package = group.get("package")
        claimed = set(group["cve_ids"]) | set(group["osv_ids"])
        records, known, source = [], False, ""
        for osv_id in group["osv_ids"]:
            try:
                record = self.osv.get_vuln(osv_id)
            except Exception:
                record = None
            if record:
                known = True
                source = record.get("source") or source
                records.append(record)
        fp_indicators = []
        package_records = None
        if package:
            try:
                package_records = self.osv.query_package(
                    package["name"], package["ecosystem"],
                    package.get("version"))
            except Exception:
                package_records = None
        matched = list(records)
        if package_records is not None:
            known = True
            source = source or getattr(self.osv, "last_source", "") or ""
            package_matched = []
            for record in package_records:
                record_ids = {record.get("osv_id")} | \
                    set(record.get("cve_ids") or []) | \
                    set(record.get("aliases") or [])
                if not claimed or record_ids & claimed:
                    package_matched.append(record)
            if claimed and not package_matched:
                fp_indicators.append(
                    "OSV checked exact package version "
                    f"{package['name']}@{package.get('version')} "
                    f"({package['ecosystem']}) and has no record "
                    "matching the claimed "
                    + "/".join(sorted(claimed)))
            for record in package_matched:
                if record.get("osv_id") not in {
                        r.get("osv_id") for r in matched}:
                    matched.append(record)
        withdrawn = any(r.get("withdrawn") for r in matched)
        if withdrawn:
            fp_indicators.append(
                "OSV record is withdrawn; the advisory was retracted")
        fixed_versions = []
        for record in matched:
            for fixed in record.get("fixed_versions") or []:
                if fixed not in fixed_versions:
                    fixed_versions.append(fixed)
        if package and package.get("version") and \
                len(fixed_versions) == 1 and _version_tuple(
                    package["version"]) >= _version_tuple(
                        fixed_versions[0]):
            fp_indicators.append(
                f"installed version {package['version']} is at or "
                f"above the OSV fixed version {fixed_versions[0]}")
        # Alias expansion: OSV -> CVE/CWE for downstream intel.
        for record in matched:
            for cve in record.get("cve_ids") or []:
                if cve not in group["cve_ids"]:
                    group["cve_ids"].append(cve)
            for cwe in record.get("cwe_ids") or []:
                if cwe not in group["cwe_ids"]:
                    group["cwe_ids"].append(cwe)
        aliases = []
        for record in matched:
            for alias in record.get("aliases") or []:
                if alias not in aliases:
                    aliases.append(alias)
        osv_ids = list(group["osv_ids"])
        for record in matched:
            if record.get("osv_id") and \
                    record["osv_id"] not in osv_ids:
                osv_ids.append(record["osv_id"])
        group["osv_records"] = matched
        group["osv_fp"] = fp_indicators
        group["osv_info"] = OsvInfo(
            known=known, matched=bool(matched), osv_ids=osv_ids,
            aliases=aliases,
            summary=next((r.get("summary") for r in matched
                          if r.get("summary")), "") or "",
            severity_label=next(
                (r.get("severity_label") for r in matched
                 if r.get("severity_label")), "") or "",
            fixed_versions=fixed_versions,
            affected_packages=[entry for r in matched
                               for entry in r.get("affected") or []],
            references=[ref for r in matched
                        for ref in r.get("references") or []],
            published=next((r.get("published") for r in matched
                            if r.get("published")), "") or "",
            modified=next((r.get("modified") for r in matched
                           if r.get("modified")), "") or "",
            withdrawn=withdrawn,
            source=source or (getattr(self.osv, "last_source", "")
                              or "") if (group["osv_ids"] or package)
            else "",
        )

    def _merge_resolved_groups(self, groups) -> list:
        """Merge groups that OSV alias expansion proved identical.

        A GHSA report and a CVE report of the same flaw share no id
        until OSV maps GHSA -> CVE; after resolution they are one
        finding on the same asset and must not double-count.
        """
        parent = list(range(len(groups)))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        seen = {}
        for i, group in enumerate(groups):
            host = _asset_host(group["asset"])
            keys = [(host, "cve", c) for c in group["cve_ids"]]
            keys += [(host, "osv", o) for o in group["osv_ids"]]
            for key in keys:
                if key in seen:
                    ri, rj = find(i), find(seen[key])
                    if ri != rj:
                        parent[max(ri, rj)] = min(ri, rj)
                else:
                    seen[key] = i
        merged, order = {}, []
        for i, group in enumerate(groups):
            root = find(i)
            target = merged.get(root)
            if target is None:
                merged[root] = group
                order.append(group)
                continue
            target["findings"].extend(group["findings"])
            target["texts"].extend(group["texts"])
            for field_name in ("cve_ids", "osv_ids", "cwe_ids"):
                for value in group[field_name]:
                    if value not in target[field_name]:
                        target[field_name].append(value)
            if target.get("package") is None:
                target["package"] = group.get("package")
            records = target.get("osv_records") or []
            known_ids = {r.get("osv_id") for r in records}
            for record in group.get("osv_records") or []:
                if record.get("osv_id") not in known_ids:
                    records.append(record)
            target["osv_records"] = records
            for indicator in group.get("osv_fp") or []:
                if indicator not in target["osv_fp"]:
                    target["osv_fp"].append(indicator)
            left, right = target.get("osv_info"), group.get("osv_info")
            if left is not None and right is not None:
                left.known = left.known or right.known
                left.matched = left.matched or right.matched
                left.withdrawn = left.withdrawn or right.withdrawn
                for attr in ("osv_ids", "aliases", "fixed_versions",
                             "references"):
                    for value in getattr(right, attr):
                        if value not in getattr(left, attr):
                            getattr(left, attr).append(value)
                left.affected_packages.extend(right.affected_packages)
                left.summary = left.summary or right.summary
                left.severity_label = (left.severity_label
                                       or right.severity_label)
        self._mark_disagreements(order)
        return order

    def _enrich_group(self, group, epss_records, kev_catalog):
        findings = group["findings"]
        primary = max(findings, key=lambda f: f.severity.rank)
        text = "\n".join(group["texts"])
        text_lower = text.lower()
        provenance = []
        for finding in findings:
            if finding.tool and finding.tool not in provenance:
                provenance.append(finding.tool)
        tools = {f.tool for f in findings if f.tool}

        # CVSS: finding-stated vector/score first, then NVD per CVE.
        cvss = self._cvss_from_text(text)
        if cvss.score is not None:
            provenance.append("finding-evidence")
        cwe_ids = list(group["cwe_ids"])
        for cve in group["cve_ids"]:
            record = None
            try:
                record = self.nvd.get_cve(cve)
            except Exception:
                record = None
            if not record:
                continue
            if "nvd" not in provenance:
                provenance.append("nvd")
            for cwe in record.get("cwe_ids") or []:
                if cwe not in cwe_ids:
                    cwe_ids.append(cwe)
            score = record.get("cvss_score")
            if score is not None and (cvss.score is None
                                      or float(score) > cvss.score):
                vector = record.get("cvss_vector") or ""
                cvss = CvssInfo(
                    score=float(score), vector=vector,
                    severity=record.get("cvss_severity")
                    or cvss_severity(score),
                    version=record.get("cvss_version") or "")
        # OSV: alias/CWE expansion already happened in _resolve_osv;
        # its CVSS vector can supply or raise the score.
        osv_info = group.get("osv_info")
        if osv_info is None:  # OsvInfo.__bool__ is matched-only
            osv_info = OsvInfo()
        if osv_info.matched:
            provenance.append("osv.dev")
            for record in group.get("osv_records") or []:
                vector = record.get("cvss_vector") or ""
                if not vector:
                    continue
                try:
                    score = cvss31_base_score(vector)
                except ValueError:
                    continue
                if cvss.score is None or score > cvss.score:
                    cvss = CvssInfo(
                        score=score, vector=vector,
                        severity=cvss_severity(score),
                        version="3.1" if "CVSS:3.1" in vector else "3.0")
        if cvss.score is not None and not cvss.severity:
            cvss.severity = cvss_severity(cvss.score)

        # EPSS: highest score across the group's CVEs wins.
        epss = EpssInfo()
        for cve in group["cve_ids"]:
            record = epss_records.get(cve)
            if record and (epss.score is None
                           or record["epss"] > epss.score):
                epss = EpssInfo(score=record["epss"],
                                percentile=record["percentile"],
                                date=record.get("date") or "")
        if epss.score is not None:
            provenance.append("epss:first.org")

        # KEV: listed if any CVE is in the catalog; known=False when the
        # catalog could not be read at all.
        kev = KevInfo(known=kev_catalog is not None)
        if kev_catalog:
            for cve in group["cve_ids"]:
                record = kev_catalog.get(cve)
                if record:
                    kev = KevInfo(
                        listed=True, known=True,
                        date_added=record.get("date_added") or "",
                        due_date=record.get("due_date") or "",
                        ransomware=bool(record.get("ransomware")),
                        vendor_project=record.get("vendor_project") or "",
                        product=record.get("product") or "",
                        vulnerability_name=record.get(
                            "vulnerability_name") or "",
                        required_action=record.get("required_action") or "")
                    provenance.append("cisa-kev")
                    break

        techs, versions = identify_tech(text)
        evidence = self._merged_evidence(findings, primary)
        fp_indicators = self._false_positive_indicators(
            group, text_lower, evidence, tools)
        for indicator in group.get("osv_fp") or []:
            if indicator not in fp_indicators:
                fp_indicators.append(indicator)
        confidence = self._classify_confidence(
            group, text_lower, evidence, tools, fp_indicators)
        exposure = _exposure(group["asset"], text_lower)
        risk, factors = self._contextual_risk(
            primary, cvss, epss, kev, exposure, confidence, fp_indicators)
        factors["osv_known"] = osv_info.known
        factors["osv_matched"] = osv_info.matched
        exploitability = self._exploitability(
            kev, epss, cvss, text_lower)
        package = group.get("package") or {}
        priority, actions = self._remediation(
            risk, kev, epss, confidence, osv_info, package,
            group["cve_ids"], cvss_score=cvss.score)

        merged = Finding(
            tool=primary.tool, target=primary.target, title=primary.title,
            severity=primary.severity, description=primary.description,
            evidence=evidence, references=list(primary.references or []),
            id=primary.id, created_at=primary.created_at)
        return EnrichedFinding(
            finding=merged,
            cve_ids=list(group["cve_ids"]),
            cwe_ids=cwe_ids,
            cvss=cvss, epss=epss, kev=kev, osv=osv_info,
            osv_ids=list(osv_info.osv_ids),
            package_name=package.get("name", ""),
            package_ecosystem=package.get("ecosystem", ""),
            package_version=package.get("version", "") or "",
            remediation_priority=priority,
            remediation_actions=actions,
            confidence=confidence,
            provenance=provenance,
            contextual_risk=risk,
            false_positive_indicators=fp_indicators,
            affected_asset=group["asset"],
            affected_tech=techs,
            tech_versions=versions,
            exploitability=exploitability,
            merged_finding_ids=[f.id for f in findings],
            risk_factors=factors,
        )

    @staticmethod
    def _merged_evidence(findings, primary) -> str:
        parts = []
        for finding in [primary] + [f for f in findings if f is not primary]:
            ev = (finding.evidence or "").strip()
            if ev and ev not in parts:
                parts.append(ev)
        return "\n---\n".join(parts)[:8000]

    @staticmethod
    def _cvss_from_text(text) -> CvssInfo:
        match = _CVSS_VECTOR_RE.search(text)
        if match:
            vector = match.group(0).upper()
            # Normalise metric order/casing via the parser round-trip.
            try:
                score = cvss31_base_score(vector)
            except ValueError:
                score = None
            if score is not None:
                version = "3.1" if "CVSS:3.1" in vector else "3.0"
                return CvssInfo(score=score, vector=vector,
                                severity=cvss_severity(score),
                                version=version)
        match = _CVSS_SCORE_RE.search(text)
        if match:
            score = float(match.group(1))
            if 0.0 <= score <= 10.0:
                return CvssInfo(score=score, severity=cvss_severity(score))
        return CvssInfo()

    # -- classification ---------------------------------------------------------

    @staticmethod
    def _false_positive_indicators(group, text_lower, evidence, tools):
        indicators = []
        has_cve = bool(group["cve_ids"])
        version_only = (
            _contains(text_lower, _VERSION_ONLY_MARKERS)
            and not _contains(text_lower, _VERIFIED_MARKERS))
        if has_cve and version_only:
            indicators.append(
                "version-only detection: banner/version match without "
                "active verification")
        if not evidence.strip():
            indicators.append("no supporting evidence recorded")
        if has_cve and len(tools) <= 1 and len(group["findings"]) <= 1:
            indicators.append(
                "single-source uncorroborated CVE claim")
        if group.get("disagreement"):
            indicators.append(
                "scanner disagreement: another finding reports this "
                "asset as not vulnerable/patched")
        if _contains(text_lower, _NEGATIVE_MARKERS) and has_cve:
            indicators.append(
                "evidence contains a negative verdict (not "
                "vulnerable/patched) for a claimed CVE")
        return indicators

    @staticmethod
    def _classify_confidence(group, text_lower, evidence, tools,
                             fp_indicators):
        """Confirmed vs suspected rules (documented, deterministic):

        * Confirmed when the evidence states verification/exploitation,
          or when >=2 distinct tools independently report the same
          CVE+asset (corroboration), or when a non-CVE observation
          (e.g. a directly observed missing header) carries concrete
          evidence.
        * Suspected otherwise -- in particular version/banner-only CVE
          matches and single-scanner CVE claims with no verification.
        * A scanner disagreement forces suspected.
        * OSV: an exact package@version match (concrete dependency
          presence, not a banner guess) confirms; a checked OSV
          lookup with no match for the claimed flaw, or a withdrawn
          record, forces suspected.
        """
        if group.get("disagreement"):
            return Confidence.SUSPECTED
        osv_info = group.get("osv_info")
        if osv_info is not None and osv_info.known:
            if osv_info.withdrawn or group.get("osv_fp"):
                return Confidence.SUSPECTED
            if osv_info.matched and group.get("package"):
                return Confidence.CONFIRMED
        if _contains(text_lower, _VERIFIED_MARKERS):
            return Confidence.CONFIRMED
        if group["cve_ids"] and len(tools) >= 2:
            return Confidence.CONFIRMED
        if not group["cve_ids"] and evidence.strip():
            return Confidence.CONFIRMED
        return Confidence.SUSPECTED

    @staticmethod
    def _remediation(risk, kev, epss, confidence, osv_info, package,
                     cve_ids, cvss_score=None):
        """Remediation priority + concrete actions (no invented fixes)."""
        if kev.listed or risk >= 85 or (
                epss.score is not None and epss.score >= 0.5
                and risk >= 60):
            priority = "P1-immediate"
        elif risk >= 65 or (epss.score is not None
                            and epss.score >= 0.1) or (
                cvss_score is not None and cvss_score >= 9.0) or (
                osv_info.matched and cvss_score is not None
                and cvss_score >= 7.0
                and confidence is Confidence.CONFIRMED):
            priority = "P2-high"
        elif risk >= 40:
            priority = "P3-medium"
        else:
            priority = "P4-monitor"
        actions = []
        if package and osv_info.fixed_versions:
            fixed = ", ".join(osv_info.fixed_versions)
            actions.append(
                f"upgrade {package['name']} "
                f"({package['ecosystem']}) from "
                f"{package.get('version') or 'the affected version'} "
                f"to a fixed version ({fixed}) per OSV")
        elif package and osv_info.matched:
            actions.append(
                f"upgrade {package['name']} ({package['ecosystem']}) "
                "past the affected range in the OSV record; no fixed "
                "version is published yet")
        if kev.listed:
            action = kev.required_action or "apply the vendor fix"
            due = f" by {kev.due_date}" if kev.due_date else ""
            actions.append(
                f"CISA KEV listed (known exploited): {action}{due}")
        if not actions and cve_ids:
            actions.append(
                "apply the vendor fix for "
                + ", ".join(cve_ids)
                + " (fixed version not in intel data; check the "
                  "advisory references)")
        if confidence is Confidence.SUSPECTED:
            actions.append(
                "verify presence before/while fixing: confidence is "
                "suspected, not confirmed")
        actions.append(
            "rescan after remediation and record the lifecycle "
            "transition (triaged -> confirmed -> remediated)")
        return priority, actions

    @staticmethod
    def _exploitability(kev, epss, cvss, text_lower) -> str:
        if kev.listed or _contains(text_lower, _EXPLOIT_MARKERS):
            return "known_exploited"
        if epss.score is not None:
            if epss.score >= 0.5:
                return "likely"
            if epss.score >= 0.1:
                return "possible"
            if epss.score < 0.01:
                return "unlikely"
            return "possible"
        if cvss.score is not None and cvss.score >= 9.0:
            return "possible"
        return "unknown"

    @staticmethod
    def _contextual_risk(primary, cvss, epss, kev, exposure, confidence,
                         fp_indicators):
        cvss_value = cvss.score if cvss.score is not None else \
            _SEVERITY_PSEUDO_CVSS[Severity.coerce(primary.severity)]
        factors = {
            "cvss": round(RISK_WEIGHTS["cvss"] * cvss_value / 10.0, 2),
            "cvss_value_used": cvss_value,
            "cvss_known": cvss.score is not None,
            "epss": round(RISK_WEIGHTS["epss"] * (epss.score or 0.0), 2),
            "kev": RISK_WEIGHTS["kev"] if kev.listed else 0.0,
            "exposure": round(RISK_WEIGHTS["exposure"] * exposure, 2),
            "exposure_value": exposure,
            "confidence": RISK_WEIGHTS[
                "confidence_confirmed" if confidence is Confidence.CONFIRMED
                else "confidence_suspected"],
            "false_positive_penalty": max(
                RISK_WEIGHTS["false_positive_cap"],
                RISK_WEIGHTS["false_positive_each"] * len(fp_indicators)),
        }
        total = (factors["cvss"] + factors["epss"] + factors["kev"]
                 + factors["exposure"] + factors["confidence"]
                 + factors["false_positive_penalty"])
        return max(0.0, min(100.0, total)), factors

    # -- correlation ------------------------------------------------------------

    @staticmethod
    def _correlate(enriched) -> None:
        for item in enriched:
            related, correlation = [], {}
            for other in enriched:
                if other is item:
                    continue
                reasons = []
                if item.affected_asset and _asset_host(
                        other.affected_asset) == _asset_host(
                        item.affected_asset):
                    reasons.append("same asset")
                shared_tech = sorted(set(other.affected_tech)
                                     & set(item.affected_tech))
                reasons += [f"shared tech: {t}" for t in shared_tech]
                reasons += [f"shared {cve}" for cve in sorted(
                    set(other.cve_ids) & set(item.cve_ids))]
                reasons += [f"shared {osv}" for osv in sorted(
                    set(other.osv_ids) & set(item.osv_ids))]
                if item.package_name and \
                        other.package_name == item.package_name and \
                        other.package_ecosystem == \
                        item.package_ecosystem:
                    reasons.append(
                        f"same package: {item.package_ecosystem}:"
                        f"{item.package_name}")
                if reasons:
                    related.append(other.id)
                    correlation[other.id] = reasons
            item.related_finding_ids = related
            item.correlation = correlation
