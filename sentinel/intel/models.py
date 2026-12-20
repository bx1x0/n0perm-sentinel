"""Enriched-finding data model for the vulnerability intelligence engine.

An :class:`EnrichedFinding` wraps a core :class:`~sentinel.core.models.Finding`
and adds vulnerability-intelligence context: CVE/CWE/OSV identifiers,
CVSS, EPSS, CISA KEV and OSV data, a confidence classification, a
lifecycle status, remediation prioritisation,
provenance, a contextual risk score (0-100) and false-positive indicators.

Everything here is plain dataclasses with ``to_dict``/``from_dict`` so the
coordinator can serialise enriched findings into CLI JSON, the dashboard
and reports without this package knowing about any of those surfaces.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from sentinel.core.models import Finding, Severity

__all__ = [
    "Confidence",
    "FindingStatus",
    "CvssInfo",
    "EpssInfo",
    "KevInfo",
    "OsvInfo",
    "EnrichedFinding",
]


class Confidence(str, Enum):
    """How sure we are the vulnerability is actually present."""

    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"

    @classmethod
    def coerce(cls, value) -> "Confidence":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            return cls.SUSPECTED


class FindingStatus(str, Enum):
    """Lifecycle status of an enriched finding.

    Allowed transitions are enforced by
    :class:`sentinel.intel.lifecycle.FindingLifecycle`; see
    ``ALLOWED_TRANSITIONS`` there.
    """

    NEW = "new"
    TRIAGED = "triaged"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED = "accepted"
    REMEDIATED = "remediated"

    @classmethod
    def coerce(cls, value) -> "FindingStatus":
        if isinstance(value, cls):
            return value
        # Accept a few human spellings ("false positive", "false-positive").
        norm = str(value).strip().lower().replace(" ", "_").replace("-", "_")
        return cls(norm)  # raises ValueError for unknown statuses


@dataclass
class CvssInfo:
    """CVSS base score data. ``score`` is None when unknown."""

    score: float | None = None
    vector: str = ""
    severity: str = ""  # none|low|medium|high|critical (CVSS qualitative)
    version: str = ""  # e.g. "3.1"

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "vector": self.vector,
            "severity": self.severity,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, d) -> "CvssInfo":
        if not isinstance(d, dict):
            return cls()
        score = d.get("score")
        return cls(
            score=float(score) if score is not None else None,
            vector=str(d.get("vector") or ""),
            severity=str(d.get("severity") or ""),
            version=str(d.get("version") or ""),
        )


@dataclass
class EpssInfo:
    """FIRST.org EPSS data. ``score``/``percentile`` are 0-1 or None."""

    score: float | None = None
    percentile: float | None = None
    date: str = ""

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "percentile": self.percentile,
            "date": self.date,
        }

    @classmethod
    def from_dict(cls, d) -> "EpssInfo":
        if not isinstance(d, dict):
            return cls()
        score, pct = d.get("score"), d.get("percentile")
        return cls(
            score=float(score) if score is not None else None,
            percentile=float(pct) if pct is not None else None,
            date=str(d.get("date") or ""),
        )


@dataclass
class KevInfo:
    """CISA Known Exploited Vulnerabilities catalog data.

    ``listed`` is True only when the CVE was positively found in the
    catalog. ``known`` distinguishes "checked, not listed" (known=True,
    listed=False) from "catalog unavailable, never checked"
    (known=False) -- the engine must not claim a CVE is absent from KEV
    when it simply could not look.
    """

    listed: bool = False
    known: bool = False
    date_added: str = ""
    due_date: str = ""
    ransomware: bool = False
    vendor_project: str = ""
    product: str = ""
    vulnerability_name: str = ""
    required_action: str = ""

    @property
    def in_kev(self) -> bool:
        return self.listed

    def __bool__(self) -> bool:
        return self.listed

    def to_dict(self) -> dict:
        return {
            "listed": self.listed,
            "in_kev": self.listed,
            "known": self.known,
            "date_added": self.date_added,
            "due_date": self.due_date,
            "ransomware": self.ransomware,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "vulnerability_name": self.vulnerability_name,
            "required_action": self.required_action,
        }

    @classmethod
    def from_dict(cls, d) -> "KevInfo":
        if isinstance(d, bool):  # tolerate a bare bool
            return cls(listed=d, known=True)
        if not isinstance(d, dict):
            return cls()
        listed = d.get("listed", d.get("in_kev", False))
        return cls(
            listed=bool(listed),
            known=bool(d.get("known", listed)),
            date_added=str(d.get("date_added") or ""),
            due_date=str(d.get("due_date") or ""),
            ransomware=bool(d.get("ransomware", False)),
            vendor_project=str(d.get("vendor_project") or ""),
            product=str(d.get("product") or ""),
            vulnerability_name=str(d.get("vulnerability_name") or ""),
            required_action=str(d.get("required_action") or ""),
        )


@dataclass
class OsvInfo:
    """OSV (api.osv.dev) enrichment for a finding.

    ``known`` distinguishes "OSV was checked" from "never checked /
    unavailable" (offline, no cache): only a checked lookup may support
    claims such as "no OSV record for this exact package version".
    ``matched`` is True when an OSV record positively matches the
    finding's OSV id or exact package@version.
    """

    known: bool = False
    matched: bool = False
    osv_ids: list = field(default_factory=list)
    aliases: list = field(default_factory=list)
    summary: str = ""
    severity_label: str = ""
    fixed_versions: list = field(default_factory=list)
    affected_packages: list = field(default_factory=list)  # dicts
    references: list = field(default_factory=list)
    published: str = ""
    modified: str = ""
    withdrawn: bool = False
    source: str = ""  # live|cache|stale-cache|offline|unavailable

    def __bool__(self) -> bool:
        return self.matched

    def to_dict(self) -> dict:
        return {
            "known": self.known,
            "matched": self.matched,
            "osv_ids": list(self.osv_ids),
            "aliases": list(self.aliases),
            "summary": self.summary,
            "severity_label": self.severity_label,
            "fixed_versions": list(self.fixed_versions),
            "affected_packages": [dict(a) for a in self.affected_packages],
            "references": list(self.references),
            "published": self.published,
            "modified": self.modified,
            "withdrawn": self.withdrawn,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, d) -> "OsvInfo":
        if not isinstance(d, dict):
            return cls()
        return cls(
            known=bool(d.get("known", False)),
            matched=bool(d.get("matched", False)),
            osv_ids=_str_list(d.get("osv_ids")),
            aliases=_str_list(d.get("aliases")),
            summary=str(d.get("summary") or ""),
            severity_label=str(d.get("severity_label") or ""),
            fixed_versions=_str_list(d.get("fixed_versions")),
            affected_packages=[dict(a) for a in
                               d.get("affected_packages") or []
                               if isinstance(a, dict)],
            references=_str_list(d.get("references")),
            published=str(d.get("published") or ""),
            modified=str(d.get("modified") or ""),
            withdrawn=bool(d.get("withdrawn", False)),
            source=str(d.get("source") or ""),
        )


def _str_list(value) -> list:
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


@dataclass
class EnrichedFinding:
    """A core Finding plus vulnerability-intelligence enrichment."""

    finding: Finding
    cve_ids: list = field(default_factory=list)
    cwe_ids: list = field(default_factory=list)
    cvss: CvssInfo = field(default_factory=CvssInfo)
    epss: EpssInfo = field(default_factory=EpssInfo)
    kev: KevInfo = field(default_factory=KevInfo)
    osv: OsvInfo = field(default_factory=OsvInfo)
    osv_ids: list = field(default_factory=list)
    package_name: str = ""
    package_ecosystem: str = ""
    package_version: str = ""
    remediation_priority: str = "P4-monitor"
    remediation_actions: list = field(default_factory=list)
    correlation: dict = field(default_factory=dict)  # id -> [reasons]
    confidence: Confidence = Confidence.SUSPECTED
    status: FindingStatus = FindingStatus.NEW
    provenance: list = field(default_factory=list)  # tools + intel sources
    contextual_risk: float = 0.0  # 0-100, see engine.risk_breakdown weights
    false_positive_indicators: list = field(default_factory=list)
    affected_asset: str = ""  # normalised host[:port]
    affected_tech: list = field(default_factory=list)  # e.g. ["apache"]
    tech_versions: dict = field(default_factory=dict)  # {"apache": "2.4.49"}
    exploitability: str = "unknown"  # known_exploited|likely|possible|unlikely|unknown
    related_finding_ids: list = field(default_factory=list)
    merged_finding_ids: list = field(default_factory=list)  # deduped originals
    risk_factors: dict = field(default_factory=dict)  # score breakdown

    def __post_init__(self):
        self.confidence = Confidence.coerce(self.confidence)
        self.status = FindingStatus.coerce(self.status)
        if isinstance(self.cvss, dict):
            self.cvss = CvssInfo.from_dict(self.cvss)
        if isinstance(self.epss, dict):
            self.epss = EpssInfo.from_dict(self.epss)
        if isinstance(self.kev, (dict, bool)):
            self.kev = KevInfo.from_dict(self.kev)
        if isinstance(self.osv, dict):
            self.osv = OsvInfo.from_dict(self.osv)
        self.osv_ids = _str_list(self.osv_ids) or list(self.osv.osv_ids)
        self.remediation_actions = _str_list(self.remediation_actions)
        self.correlation = {
            str(k): _str_list(v)
            for k, v in dict(self.correlation or {}).items()}
        self.cve_ids = [str(c).upper() for c in _str_list(self.cve_ids)]
        self.cwe_ids = [str(c).upper() for c in _str_list(self.cwe_ids)]
        self.provenance = _str_list(self.provenance)
        self.false_positive_indicators = _str_list(self.false_positive_indicators)
        self.affected_tech = _str_list(self.affected_tech)
        self.related_finding_ids = _str_list(self.related_finding_ids)
        self.merged_finding_ids = _str_list(self.merged_finding_ids)
        try:
            risk = float(self.contextual_risk)
        except (TypeError, ValueError):
            risk = 0.0
        self.contextual_risk = max(0.0, min(100.0, risk))
        if not self.affected_asset:
            self.affected_asset = self.finding.target

    # -- convenience delegation to the wrapped finding --------------------

    @property
    def id(self) -> str:
        return self.finding.id

    @property
    def tool(self) -> str:
        return self.finding.tool

    @property
    def target(self) -> str:
        return self.finding.target

    @property
    def title(self) -> str:
        return self.finding.title

    @property
    def severity(self) -> Severity:
        return self.finding.severity

    @property
    def duplicate_count(self) -> int:
        """How many original findings were merged into this one (>=1)."""
        return max(1, len(self.merged_finding_ids))

    # -- serialisation ------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "finding": self.finding.to_dict(),
            # Flat convenience fields for report/dashboard templates.
            "id": self.finding.id,
            "tool": self.finding.tool,
            "target": self.finding.target,
            "title": self.finding.title,
            "severity": self.finding.severity.value,
            "cve_ids": list(self.cve_ids),
            "cwe_ids": list(self.cwe_ids),
            "cvss": self.cvss.to_dict(),
            "epss": self.epss.to_dict(),
            "kev": self.kev.to_dict(),
            "osv": self.osv.to_dict(),
            "osv_ids": list(self.osv_ids),
            "package_name": self.package_name,
            "package_ecosystem": self.package_ecosystem,
            "package_version": self.package_version,
            "remediation_priority": self.remediation_priority,
            "remediation_actions": list(self.remediation_actions),
            "correlation": {k: list(v)
                            for k, v in self.correlation.items()},
            "confidence": self.confidence.value,
            "status": self.status.value,
            "provenance": list(self.provenance),
            "contextual_risk": round(self.contextual_risk, 2),
            "false_positive_indicators": list(self.false_positive_indicators),
            "affected_asset": self.affected_asset,
            "affected_tech": list(self.affected_tech),
            "tech_versions": dict(self.tech_versions),
            "exploitability": self.exploitability,
            "related_finding_ids": list(self.related_finding_ids),
            "merged_finding_ids": list(self.merged_finding_ids),
            "duplicate_count": self.duplicate_count,
            "risk_factors": dict(self.risk_factors),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "EnrichedFinding":
        if not isinstance(d, dict):
            raise ValueError("EnrichedFinding.from_dict requires a dict")
        raw = d.get("finding")
        if isinstance(raw, dict):
            finding = Finding.from_dict(raw)
        else:
            # Tolerate a flat finding dict (core Finding.to_dict() shape).
            finding = Finding.from_dict({
                k: d[k] for k in
                ("tool", "target", "title", "severity", "description",
                 "evidence", "references", "id", "created_at")
                if k in d
            })
        return cls(
            finding=finding,
            cve_ids=_str_list(d.get("cve_ids")),
            cwe_ids=_str_list(d.get("cwe_ids")),
            cvss=CvssInfo.from_dict(d.get("cvss")),
            epss=EpssInfo.from_dict(d.get("epss")),
            kev=KevInfo.from_dict(d.get("kev")),
            osv=OsvInfo.from_dict(d.get("osv")),
            osv_ids=_str_list(d.get("osv_ids")),
            package_name=str(d.get("package_name") or ""),
            package_ecosystem=str(d.get("package_ecosystem") or ""),
            package_version=str(d.get("package_version") or ""),
            remediation_priority=str(
                d.get("remediation_priority") or "P4-monitor"),
            remediation_actions=_str_list(d.get("remediation_actions")),
            correlation=dict(d.get("correlation") or {}),
            confidence=Confidence.coerce(d.get("confidence", "suspected")),
            status=FindingStatus.coerce(d.get("status", "new")),
            provenance=_str_list(d.get("provenance")),
            contextual_risk=d.get("contextual_risk", 0.0),
            false_positive_indicators=_str_list(
                d.get("false_positive_indicators")),
            affected_asset=str(d.get("affected_asset") or ""),
            affected_tech=_str_list(d.get("affected_tech")),
            tech_versions=dict(d.get("tech_versions") or {}),
            exploitability=str(d.get("exploitability") or "unknown"),
            related_finding_ids=_str_list(d.get("related_finding_ids")),
            merged_finding_ids=_str_list(d.get("merged_finding_ids")),
            risk_factors=dict(d.get("risk_factors") or {}),
        )
