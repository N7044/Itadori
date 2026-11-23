"""Pydantic models for the threat-intelligence enrichment layer."""

from pydantic import Field

from challenger.models import StrictModel


class CVERecord(StrictModel):
    """One normalized CVE entry, source-agnostic."""

    cve_id: str
    description: str = ""
    cvss_score: float | None = None
    cvss_severity: str | None = None  # LOW/MEDIUM/HIGH/CRITICAL
    cwe_ids: list[str] = Field(default_factory=list)
    published: str = ""
    references: list[str] = Field(default_factory=list)
    # Enrichment overlays (filled in by enrich pipeline):
    in_kev: bool = False
    kev_due_date: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None


class TechExposure(StrictModel):
    """CVEs attached to one detected technology (via CPE or keyword match)."""

    tech_name: str
    cpe: str | None = None
    version: str | None = None
    cves: list[CVERecord] = Field(default_factory=list)
    match_method: str = ""  # "cpe" | "keyword" | "none"


class FindingEnrichment(StrictModel):
    """Threat-intel overlay for one finding."""

    finding_fingerprint: str
    rule_id: str
    cwe_ids: list[str] = Field(default_factory=list)
    related_cves: list[CVERecord] = Field(default_factory=list)
    max_cvss: float | None = None
    max_epss: float | None = None
    in_kev: bool = False
    priority: str = ""  # P1..P4 from scoring
    sla_hours: int | None = None
    compliance: dict[str, list[str]] = Field(default_factory=dict)  # framework -> controls


class IntelReport(StrictModel):
    """Enrichment output attached to a ScanReport."""

    generated_at: str
    offline: bool = False
    sources: dict[str, str] = Field(default_factory=dict)  # source -> "live"|"cache"|"unavailable"
    tech_exposures: list[TechExposure] = Field(default_factory=list)
    finding_enrichments: list[FindingEnrichment] = Field(default_factory=list)
    kev_hits: list[str] = Field(default_factory=list)  # cve ids present in KEV
    notes: list[str] = Field(default_factory=list)
