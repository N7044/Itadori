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
import urllib.parse
import uuid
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
from challenger.killchain import KillChainPhase
from challenger.models import Confidence, Finding, FindingStatus, Severity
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
        elif obs.kind == "js_dependency_detection":
            for dep in obs.evidence.get("detected_libraries") or []:
                lib = dep.get("library")
                ver = dep.get("version")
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


def _is_exact_cpe_with_version(exposure: TechExposure) -> bool:
    """True only when exposure matched by CPE and carries an explicit version component."""
    if exposure.match_method != "cpe" or not exposure.version or not exposure.cpe:
        return False
    parts = exposure.cpe.split(":")
    if len(parts) < 6:
        return False
    cpe_ver = parts[5].strip()
    return bool(cpe_ver and cpe_ver not in ("*", "-"))


def promote_tech_exposures_to_findings(
    report: ScanReport,
    intel_report: IntelReport,
) -> list[Finding]:
    """Promote exact CPE+version tech exposures to candidate findings (max 1 per tech, top 5 CVEs)."""
    tech_obs = [
        obs
        for obs in report.observations
        if obs.kind in ("technology_fingerprint", "vulnerable_js_library", "js_dependency_detection", "dependency_manifest")
    ]
    default_url = report.targets_scanned[0] if report.targets_scanned else None
    default_origin = None
    if default_url:
        parsed = urllib.parse.urlsplit(default_url)
        if parsed.scheme and parsed.hostname:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            default_origin = f"{parsed.scheme}://{parsed.hostname}:{port}"

    obs_ids = [o.id for o in tech_obs]
    first_obs_url = next((o.target_url for o in tech_obs if o.target_url), default_url)
    target_origin = default_origin
    if first_obs_url:
        parsed = urllib.parse.urlsplit(first_obs_url)
        if parsed.scheme and parsed.hostname:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            target_origin = f"{parsed.scheme}://{parsed.hostname}:{port}"

    promoted: list[Finding] = []
    seen_cpes: set[str] = set()
    ts = intel_report.generated_at or datetime.now(timezone.utc).isoformat()

    for exposure in intel_report.tech_exposures:
        if not _is_exact_cpe_with_version(exposure) or not exposure.cves:
            continue
        dedupe_key = exposure.cpe or f"{exposure.tech_name}:{exposure.version}"
        if dedupe_key in seen_cpes:
            continue
        seen_cpes.add(dedupe_key)

        ranked_cves = sorted(
            exposure.cves,
            key=lambda c: (
                1 if c.in_kev else 0,
                float(c.epss_score) if c.epss_score is not None else -1.0,
                float(c.cvss_score) if c.cvss_score is not None else -1.0,
                c.cve_id,
            ),
            reverse=True,
        )
        top_cves = ranked_cves[:5]
        any_kev = any(c.in_kev for c in top_cves)
        cve_parts = []
        for c in top_cves:
            kev_tag = " [KEV]" if c.in_kev else ""
            epss_tag = f" EPSS={c.epss_score:.2f}" if c.epss_score is not None else ""
            cvss_tag = f" CVSS={c.cvss_score:.1f}" if c.cvss_score is not None else ""
            cve_parts.append(f"{c.cve_id}{kev_tag}{epss_tag}{cvss_tag}")

        priority_note = "HIGH PRIORITY (CISA KEV listed). " if any_kev else ""
        rationale = (
            f"Candidate vulnerable component {exposure.tech_name} version {exposure.version} "
            f"(CPE `{exposure.cpe}`): {priority_note}"
            f"Top {len(top_cves)} CVEs (ranked KEV > EPSS > CVSS): {'; '.join(cve_parts)}. "
            "Version was inferred passively and could be backported or spoofed; not verified by exploitation."
        )
        refs = ["CWE-1104", "OWASP-A06:2021", *[c.cve_id for c in top_cves if c.cve_id]]

        promoted.append(
            Finding(
                id=f"{report.run_id}-find-tech-cve-{uuid.uuid4().hex[:8]}",
                run_id=report.run_id,
                check="fingerprint_tech",
                rule_id="known_vulnerable_version_candidate",
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.medium,
                rationale=rationale,
                reason_code="known_vulnerable_version_candidate",
                verification_predicate=f"cpe_version_exact('{exposure.cpe}') == True",
                references=refs,
                target_origin=target_origin,
                target_url=first_obs_url,
                stable_key=dedupe_key,
                observation_ids=obs_ids,
                timestamp=ts,
                kill_chain_phase=KillChainPhase.reconnaissance,
                auth_context="unauthenticated",
            )
        )

    return promoted
