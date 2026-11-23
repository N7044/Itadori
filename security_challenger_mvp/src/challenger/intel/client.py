"""Threat-intel API clients: NVD 2.0, CISA KEV catalog, FIRST EPSS.

Every function takes an injectable `fetch` callable (url, headers) -> dict so
tests run fully offline. The default fetcher uses httpx with conservative
timeouts. NVD anonymous rate limits (5 req / 30 s) are handled by the caller
through `min_interval_seconds` pacing in the enrich pipeline, not here.
"""

from __future__ import annotations

from typing import Any, Callable

FetchFn = Any  # Callable[[str, dict[str, str]], dict]

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_BASE = "https://api.first.org/data/v1/epss"

USER_AGENT = "security-challenger-intel/1.0"


def default_fetch(url: str, headers: dict[str, str]) -> dict:
    """Live HTTP GET -> parsed JSON. Isolated here so tests inject a fake."""
    import httpx

    resp = httpx.get(url, headers=headers, timeout=30.0, follow_redirects=True)
    resp.raise_for_status()
    return resp.json()


def _nvd_headers(api_key: str | None) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key
    return headers


def _parse_nvd_cve(item: dict) -> dict:
    cve = item.get("cve", {})
    metrics = cve.get("metrics", {})
    score = None
    severity = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = entries[0].get("baseSeverity") or data.get("baseSeverity")
            if isinstance(severity, str):
                severity = severity.upper()
            break
    cwe_ids = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            value = desc.get("value", "")
            if value.startswith("CWE-"):
                cwe_ids.append(value)
    refs = [r.get("url", "") for r in cve.get("references", []) if r.get("url")]
    descriptions = cve.get("descriptions", [])
    description = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"), ""
    )
    return {
        "cve_id": cve.get("id", ""),
        "description": description,
        "cvss_score": score,
        "cvss_severity": severity,
        "cwe_ids": sorted(set(cwe_ids)),
        "published": cve.get("published", ""),
        "references": refs[:10],
    }


def nvd_search_by_cpe(
    fetch: FetchFn, cpe: str, api_key: str | None = None, max_results: int = 20
) -> list[dict]:
    """CVEs matching an exact CPE 2.3 string."""
    url = f"{NVD_BASE}?cpeName={cpe}&resultsPerPage={max_results}"
    data = fetch(url, _nvd_headers(api_key))
    return [_parse_nvd_cve(v) for v in data.get("vulnerabilities", [])]


def nvd_search_by_keyword(
    fetch: FetchFn,
    keyword: str,
    api_key: str | None = None,
    max_results: int = 20,
) -> list[dict]:
    """CVEs matching a free-text keyword (fallback when no CPE is known)."""
    from urllib.parse import quote

    url = f"{NVD_BASE}?keywordSearch={quote(keyword)}&resultsPerPage={max_results}"
    data = fetch(url, _nvd_headers(api_key))
    return [_parse_nvd_cve(v) for v in data.get("vulnerabilities", [])]


def nvd_search_by_cwe(
    fetch: FetchFn, cwe_id: str, api_key: str | None = None, max_results: int = 10
) -> list[dict]:
    """CVEs tagged with a CWE id (e.g. 'CWE-79')."""
    url = f"{NVD_BASE}?cweId={cwe_id}&resultsPerPage={max_results}"
    data = fetch(url, _nvd_headers(api_key))
    return [_parse_nvd_cve(v) for v in data.get("vulnerabilities", [])]


def kev_catalog(fetch: FetchFn) -> dict[str, dict]:
    """CISA Known Exploited Vulnerabilities catalog, keyed by CVE id."""
    data = fetch(KEV_URL, {"User-Agent": USER_AGENT, "Accept": "application/json"})
    catalog: dict[str, dict] = {}
    for vuln in data.get("vulnerabilities", []):
        cve_id = vuln.get("cveID", "")
        if cve_id:
            catalog[cve_id] = {
                "due_date": vuln.get("dueDate"),
                "date_added": vuln.get("dateAdded"),
                "required_action": vuln.get("requiredAction", ""),
                "name": vuln.get("vulnerabilityName", ""),
            }
    return catalog


def epss_scores(fetch: FetchFn, cve_ids: list[str]) -> dict[str, dict]:
    """EPSS score + percentile per CVE. Batched into one request."""
    if not cve_ids:
        return {}
    unique = sorted(set(cve_ids))
    url = f"{EPSS_BASE}?cve={','.join(unique)}"
    data = fetch(url, {"User-Agent": USER_AGENT, "Accept": "application/json"})
    out: dict[str, dict] = {}
    for row in data.get("data", []):
        cve_id = row.get("cve", "")
        if not cve_id:
            continue
        try:
            score = float(row.get("epss", 0) or 0)
            percentile = float(row.get("percentile", 0) or 0)
        except (TypeError, ValueError):
            continue
        out[cve_id] = {"epss_score": score, "epss_percentile": percentile}
    return out
