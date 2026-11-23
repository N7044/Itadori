"""Enrichment pipeline: ScanReport + intel sources -> IntelReport.

Flow:
  1. Collect detected technologies from fingerprint/js-dependency observations.
  2. For each tech: CPE match (or keyword fallback) -> NVD CVE list (cached).
  3. Fetch the known-exploited catalog once; flag matching CVEs.
  4. Batch-fetch exploit-probability scores for all collected CVEs.
  5. For each finding: CWE ids from the taxonomy, compliance controls from the
     OWASP mapping, related CVEs via CWE search, then priority + SLA scoring.

Offline mode (`offline=True`) reads only the cache (stale allowed) and never
performs network calls. All functions degrade to empty results on failure —
enrichment must never break a scan.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from challenger.fingerprint import fingerprint as finding_fingerprint
from challenger.intel import client as intel_client
from challenger.intel.cache import IntelCache
from challenger.intel.cpe import cpe_for_tech, extract_version, keyword_for_tech
from challenger.intel.compliance import compliance_for_owasp
from challenger.intel.models import (
    CVERecord,
    FindingEnrichment,
    IntelReport,
    TechExposure,
)
from challenger.intel.scoring import score_priority
from challenger.report import ScanReport
from challenger.taxonomy import get_rule_definition

_CWE_RE = re.compile(r"CWE-\d+")


def _extract_technologies(report: ScanReport) -> dict[str, str | None]:
    """Unique tech name -> version (None when unknown) from scan observations."""
    techs: dict[str, str | None] = {}
    for obs in report.observations:
        if obs.kind == "technology_fingerprint":
            categories = obs.evidence.get("categories") or {}
            for names in categories.values():
                for name in names or []:
                    techs.setdefault(str(name), extract_version(str(name)))
        elif obs.kind == "vulnerable_js_library":
            lib = obs.evidence.get("library")
            ver = obs.evidence.get("version")
            if lib:
                techs[str(lib)] = str(ver) if ver else None
        elif obs.kind == "dependency_manifest":
            for dep in obs.evidence.get("dependencies") or []:
                name = dep.get("name")
                if name:
                    ver = dep.get("version")
                    techs[str(name)] = str(ver) if ver else None
    return techs


def _cwe_ids_for_finding(rule_id: str) -> list[str]:
    defn = get_rule_definition(rule_id)
    if defn is None:
        return []
    return sorted(set(_CWE_RE.findall(defn.cwe)))


def _owasp_for_finding(rule_id: str) -> str:
    defn = get_rule_definition(rule_id)
    return defn.owasp if defn else ""


def _to_cve_record(raw: dict) -> CVERecord:
    return CVERecord(
        cve_id=raw.get("cve_id", ""),
        description=raw.get("description", ""),
        cvss_score=raw.get("cvss_score"),
        cvss_severity=raw.get("cvss_severity"),
        cwe_ids=raw.get("cwe_ids", []),
        published=raw.get("published", ""),
        references=raw.get("references", []),
    )


class Enricher:
    def __init__(
        self,
        *,
        cache_dir: Path,
        cache_ttl_hours: float = 24.0,
        offline: bool = False,
        api_key: str | None = None,
        max_results_per_query: int = 10,
        request_interval_seconds: float = 0.0,
        fetch: intel_client.FetchFn | None = None,
        sleep: Any = time.sleep,
    ) -> None:
        self.cache = IntelCache(cache_dir, ttl_hours=cache_ttl_hours)
        self.offline = offline
        self.api_key = api_key
        self.max_results = max_results_per_query
        self.interval = request_interval_seconds
        self.fetch = fetch or intel_client.default_fetch
        self.sleep = sleep
        self.sources: dict[str, str] = {}
        self.notes: list[str] = []
        self._nvd_calls = 0

    def _cached_call(self, source: str, key: str, fn: Any) -> Any:
        """Cache-first call wrapper. Returns None on failure/offline-miss."""
        cached = self.cache.get(key, allow_stale=self.offline)
        if cached is not None:
            if self.sources.get(source) != "live":
                self.sources[source] = "cache"
            return cached
        if self.offline:
            self.sources.setdefault(source, "unavailable")
            return None
        if source == "nvd" and self._nvd_calls and self.interval > 0:
            self.sleep(self.interval)
        try:
            payload = fn()
        except Exception as exc:  # network/parse failure -> degrade
            self.sources[source] = "unavailable"
            self.notes.append(f"{source} query failed: {type(exc).__name__}")
            stale = self.cache.get(key, allow_stale=True)
            if stale is not None:
                self.notes.append(f"{source}: fell back to stale cache entry")
                return stale
            return None
        if source == "nvd":
            self._nvd_calls += 1
        self.cache.put(key, payload)
        self.sources[source] = "live"
        return payload

    def _cves_for_tech(self, name: str, version: str | None) -> TechExposure:
        cpe = cpe_for_tech(name, version)
        if cpe:
            raw = self._cached_call(
                "nvd",
                f"nvd:cpe:{cpe}",
                lambda: intel_client.nvd_search_by_cpe(
                    self.fetch, cpe, self.api_key, self.max_results
                ),
            )
            if raw is not None:
                return TechExposure(
                    tech_name=name,
                    cpe=cpe,
                    version=version,
                    cves=[_to_cve_record(r) for r in raw],
                    match_method="cpe",
                )
        keyword = keyword_for_tech(name, version)
        raw = self._cached_call(
            "nvd",
            f"nvd:kw:{keyword}",
            lambda: intel_client.nvd_search_by_keyword(
                self.fetch, keyword, self.api_key, self.max_results
            ),
        )
        if raw is None:
            return TechExposure(
                tech_name=name, cpe=cpe, version=version, match_method="none"
            )
        return TechExposure(
            tech_name=name,
            cpe=cpe,
            version=version,
            cves=[_to_cve_record(r) for r in raw],
            match_method="keyword",
        )

    def _kev(self) -> dict[str, dict]:
        raw = self._cached_call("kev", "kev:catalog", lambda: intel_client.kev_catalog(self.fetch))
        return raw or {}

    def _epss(self, cve_ids: list[str]) -> dict[str, dict]:
        if not cve_ids:
            return {}
        raw = self._cached_call(
            "epss",
            f"epss:{','.join(sorted(set(cve_ids)))}",
            lambda: intel_client.epss_scores(self.fetch, cve_ids),
        )
        return raw or {}

    def run(self, report: ScanReport) -> IntelReport:
        techs = _extract_technologies(report)
        exposures = [self._cves_for_tech(name, ver) for name, ver in sorted(techs.items())]

        kev = self._kev()
        all_cve_ids = [c.cve_id for e in exposures for c in e.cves if c.cve_id]
        epss = self._epss(all_cve_ids)

        # Overlay KEV/EPSS onto tech exposures
        for exposure in exposures:
            for cve in exposure.cves:
                if cve.cve_id in kev:
                    cve.in_kev = True
                    cve.kev_due_date = kev[cve.cve_id].get("due_date")
                if cve.cve_id in epss:
                    cve.epss_score = epss[cve.cve_id]["epss_score"]
                    cve.epss_percentile = epss[cve.cve_id]["epss_percentile"]

        enrichments: list[FindingEnrichment] = []
        for finding in report.findings:
            cwe_ids = _cwe_ids_for_finding(finding.rule_id)
            compliance = compliance_for_owasp(_owasp_for_finding(finding.rule_id))
            related: list[CVERecord] = []
            for cwe in cwe_ids[:2]:  # cap CWE queries per finding
                raw = self._cached_call(
                    "nvd",
                    f"nvd:cwe:{cwe}",
                    lambda c=cwe: intel_client.nvd_search_by_cwe(
                        self.fetch, c, self.api_key, self.max_results
                    ),
                )
                if raw:
                    enrich_cves = [_to_cve_record(r) for r in raw]
                    extra = [c.cve_id for c in enrich_cves if c.cve_id]
                    epss_extra = self._epss(extra)
                    for cve in enrich_cves:
                        if cve.cve_id in kev:
                            cve.in_kev = True
                            cve.kev_due_date = kev[cve.cve_id].get("due_date")
                        if cve.cve_id in epss_extra:
                            cve.epss_score = epss_extra[cve.cve_id]["epss_score"]
                            cve.epss_percentile = epss_extra[cve.cve_id]["epss_percentile"]
                    related.extend(enrich_cves)

            # de-dupe related CVEs by id
            seen_ids: set[str] = set()
            deduped = []
            for cve in related:
                if cve.cve_id and cve.cve_id not in seen_ids:
                    seen_ids.add(cve.cve_id)
                    deduped.append(cve)

            in_kev = any(c.in_kev for c in deduped)
            epss_vals = [c.epss_score for c in deduped if c.epss_score is not None]
            cvss_vals = [c.cvss_score for c in deduped if c.cvss_score is not None]
            priority, sla = score_priority(
                in_kev=in_kev,
                max_epss=max(epss_vals) if epss_vals else None,
                max_cvss=max(cvss_vals) if cvss_vals else None,
                finding_confirmed=finding.status.value == "confirmed",
            )
            enrichments.append(
                FindingEnrichment(
                    finding_fingerprint=finding_fingerprint(finding),
                    rule_id=finding.rule_id,
                    cwe_ids=cwe_ids,
                    related_cves=deduped,
                    max_cvss=max(cvss_vals) if cvss_vals else None,
                    max_epss=max(epss_vals) if epss_vals else None,
                    in_kev=in_kev,
                    priority=priority,
                    sla_hours=sla,
                    compliance=compliance,
                )
            )

        kev_hits = sorted(
            {c.cve_id for e in exposures for c in e.cves if c.in_kev}
            | {c.cve_id for en in enrichments for c in en.related_cves if c.in_kev}
        )
        return IntelReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            offline=self.offline,
            sources=self.sources,
            tech_exposures=exposures,
            finding_enrichments=enrichments,
            kev_hits=kev_hits,
            notes=self.notes,
        )
