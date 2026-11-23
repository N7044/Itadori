"""Priority and SLA scoring for enriched findings.

Priority ladder (highest first):
  P1 — any related CVE in the known-exploited catalog (active exploitation)
  P2 — max EPSS >= 0.5 OR max CVSS >= 9.0
  P3 — max EPSS >= 0.1 OR max CVSS >= 7.0 OR confirmed finding with no intel
  P4 — everything else

SLA windows are remediation targets in hours, driven by priority.
"""

from __future__ import annotations

_SLA_HOURS = {"P1": 72, "P2": 168, "P3": 720, "P4": 2160}  # 3d/7d/30d/90d


def score_priority(
    *,
    in_kev: bool,
    max_epss: float | None,
    max_cvss: float | None,
    finding_confirmed: bool,
) -> tuple[str, int]:
    if in_kev:
        priority = "P1"
    elif (max_epss is not None and max_epss >= 0.5) or (
        max_cvss is not None and max_cvss >= 9.0
    ):
        priority = "P2"
    elif (
        (max_epss is not None and max_epss >= 0.1)
        or (max_cvss is not None and max_cvss >= 7.0)
        or finding_confirmed
    ):
        priority = "P3"
    else:
        priority = "P4"
    return priority, _SLA_HOURS[priority]
