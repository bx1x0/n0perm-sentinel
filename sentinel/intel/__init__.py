"""N0PERM SENTINEL vulnerability intelligence engine (Phase 5).

Public API for coordinator integration (CLI / dashboard / reporting):

* :class:`VulnIntelEngine` -- ``enrich(findings) -> list[EnrichedFinding]``
  (risk-sorted). Offline/cache-only by default; network only via
  injected fetchers/clients or ``allow_network=True``.
* :class:`EnrichedFinding` (+ ``CvssInfo``/``EpssInfo``/``KevInfo``/
  ``OsvInfo``, ``Confidence``, ``FindingStatus``) --
  ``to_dict``/``from_dict``; carries remediation priority/actions.
* :class:`NvdClient`, :class:`EpssClient`, :class:`KevClient`,
  :class:`OsvClient` --
  injectable-fetcher intel clients with disk cache + rate limiting.
* :class:`FindingLifecycle` -- SQLite status store with validated
  transitions and audit history.
* Helpers: ``extract_cve_ids``, ``extract_cwe_ids``,
  ``extract_osv_ids``, ``extract_package_coordinate``,
  ``cvss31_base_score``, ``parse_cvss_vector``, ``cvss_severity``,
  ``identify_tech``, ``normalise_asset``.
"""
from sentinel.intel.clients import (
    BaseIntelClient,
    DiskCache,
    EpssClient,
    KevClient,
    NvdClient,
    OsvClient,
    normalise_ecosystem,
    validate_osv_id,
)
from sentinel.intel.engine import (
    RISK_WEIGHTS,
    VulnIntelEngine,
    cvss31_base_score,
    cvss_severity,
    extract_cve_ids,
    extract_cwe_ids,
    extract_osv_ids,
    extract_package_coordinate,
    identify_tech,
    normalise_asset,
    parse_cvss_vector,
)
from sentinel.intel.lifecycle import (
    ALLOWED_TRANSITIONS,
    FindingLifecycle,
    InvalidTransitionError,
)
from sentinel.intel.models import (
    Confidence,
    CvssInfo,
    EnrichedFinding,
    EpssInfo,
    FindingStatus,
    KevInfo,
    OsvInfo,
)

__all__ = [
    "VulnIntelEngine",
    "EnrichedFinding",
    "CvssInfo",
    "EpssInfo",
    "KevInfo",
    "OsvInfo",
    "Confidence",
    "FindingStatus",
    "NvdClient",
    "EpssClient",
    "KevClient",
    "OsvClient",
    "validate_osv_id",
    "normalise_ecosystem",
    "BaseIntelClient",
    "DiskCache",
    "FindingLifecycle",
    "InvalidTransitionError",
    "ALLOWED_TRANSITIONS",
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
