"""OSV (osv.dev) vulnerability lookup for dependency inventories.

Keyless API, tolerant of anonymous use — the right default for repo scanning.
querybatch returns trimmed entries (id + modified only), so details are
fetched per unique vuln id. Both network calls take injectable callables so
tests never touch the network.
"""

from __future__ import annotations

from typing import Any, Callable

import httpx

from challenger.intel.manifests import Dependency

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "security-challenger/repo-scan"

# challenger ecosystem -> OSV ecosystem
_ECOSYSTEM_MAP = {"pypi": "PyPI", "npm": "npm", "golang": "Go"}

PostFn = Callable[[str, dict], dict]
GetFn = Callable[[str], dict]


def default_post(url: str, payload: dict) -> dict:
    resp = httpx.post(url, json=payload, timeout=30.0,
                      headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    resp.raise_for_status()
    return resp.json()


def default_get(url: str) -> dict:
    resp = httpx.get(url, timeout=30.0,
                     headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    resp.raise_for_status()
    return resp.json()


def _fixed_versions(vuln: dict, pkg_name: str) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected", []) or []:
        pkg = (affected.get("package") or {}).get("name", "")
        if pkg and pkg.lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if "fixed" in event:
                    fixed.append(event["fixed"])
    return sorted(set(fixed))


def _summarize(vuln: dict, pkg_name: str) -> dict[str, Any]:
    return {
        "id": vuln.get("id", ""),
        "aliases": vuln.get("aliases", []) or [],
        "summary": vuln.get("summary", "") or "",
        "fixed_versions": _fixed_versions(vuln, pkg_name),
    }


def query_vulnerabilities(
    deps: list[Dependency],
    *,
    post: PostFn = default_post,
    get: GetFn = default_get,
) -> dict[int, list[dict[str, Any]]]:
    """Map dependency index -> vuln summaries. Only pinned versions with a
    known ecosystem are queried; anything else is skipped silently."""
    queries: list[dict] = []
    index: list[int] = []
    for i, dep in enumerate(deps):
        eco = _ECOSYSTEM_MAP.get(dep.ecosystem)
        if not eco or not dep.version:
            continue
        queries.append({"package": {"name": dep.name, "ecosystem": eco},
                        "version": dep.version})
        index.append(i)

    results: dict[int, list[dict[str, Any]]] = {}
    if not queries:
        return results

    data = post(OSV_BATCH_URL, {"queries": queries})
    trimmed: dict[int, list[str]] = {}
    for qi, entry in enumerate(data.get("results", []) or []):
        ids = [v.get("id") for v in entry.get("vulns", []) or [] if v.get("id")]
        if ids:
            trimmed[index[qi]] = ids

    # Details come from per-id fetches; querybatch entries carry only ids.
    cache: dict[str, dict[str, Any]] = {}
    for dep_i, ids in trimmed.items():
        pkg_name = deps[dep_i].name
        vulns = []
        for vid in ids:
            if vid not in cache:
                try:
                    cache[vid] = get(OSV_VULN_URL + vid)
                except Exception:
                    cache[vid] = {"id": vid}  # keep the id even if detail fetch fails
            vulns.append(_summarize(cache[vid], pkg_name))
        results[dep_i] = vulns
    return results
