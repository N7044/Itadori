"""Threat-intelligence enrichment: NVD/CVE, known-exploited catalog, exploit
probability scoring, CWE mapping, priority/SLA scoring, compliance mapping.

All fetches are offline-capable through a TTL disk cache, and every network
call is injectable so tests never touch the network.
"""

from challenger.intel.models import (
    CVERecord,
    FindingEnrichment,
    IntelReport,
    TechExposure,
)

__all__ = ["CVERecord", "FindingEnrichment", "IntelReport", "TechExposure"]
