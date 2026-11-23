"""Issue-tracker export: turn confirmed scan findings into tracker tickets.

One click finding -> ticket with reproduction context. The network call is an
injectable POST so tests stay offline; the default uses httpx with a short
timeout. Per-finding delivery failures NEVER abort the batch — each result is
recorded and reported at the end.
"""

from __future__ import annotations

import json
from typing import Any, Callable

FetchFn = Callable[[str, dict[str, str], bytes], tuple[int, str]]

DEFAULT_API_BASE = "https://api.github.com"


def _default_post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    """Live POST -> (status, response-text). Isolated for test injection."""
    import httpx

    resp = httpx.post(url, headers=headers, content=body, timeout=15.0)
    return resp.status_code, resp.text


def build_issue_title(finding: dict[str, Any]) -> str:
    """One-line ticket title: severity, check, and the core rationale."""
    sev = (finding.get("severity") or "none").upper()
    check = finding.get("check") or "unknown"
    rationale = (finding.get("rationale") or "").strip()
    if len(rationale) > 90:
        rationale = rationale[:87] + "..."
    return f"[{sev}] {check}: {rationale}"


def build_issue_body(finding: dict[str, Any]) -> str:
    """Markdown ticket body carrying the full evidence trail."""
    refs = finding.get("references") or []
    lines = [
        "## Security finding",
        "",
        f"- **Check:** {finding.get('check')}",
        f"- **Rule:** {finding.get('rule_id')}",
        f"- **Status:** {finding.get('status')}",
        f"- **Severity:** {(finding.get('severity') or 'none').upper()}",
        f"- **Confidence:** {finding.get('confidence')}",
        f"- **Kill-chain phase:** {finding.get('kill_chain_phase') or 'n/a'}",
        f"- **Target:** {finding.get('target_origin')}",
        f"- **Reason code:** {finding.get('reason_code')}",
        "",
        "### What was proven",
        "",
        finding.get("rationale") or "(no rationale recorded)",
        "",
        "### Verification predicate",
        "",
        f"`{finding.get('verification_predicate')}`",
        "",
        "### Reproduction / evidence",
        "",
        f"- Finding ID: `{finding.get('id')}`",
        f"- Fingerprint: `{finding.get('fingerprint')}`",
        f"- Stable key: `{finding.get('stable_key')}`",
        f"- Run: `{finding.get('run_id')}`",
        f"- Observations: {', '.join(finding.get('observation_ids') or []) or 'none'}",
        "",
        "Re-verify after fixing: `challenger verify "
        f"{finding.get('fingerprint') or finding.get('id')}`",
        "",
    ]
    if refs:
        lines.append("### References")
        lines.append("")
        lines.extend(f"- {r}" for r in refs)
        lines.append("")
    lines.append("---")
    lines.append("_Created by SecurityChallenger issue export._")
    return "\n".join(lines)


def export_issues(
    findings: list[dict[str, Any]],
    repo: str,
    token: str,
    labels: list[str] | None = None,
    *,
    api_base: str = DEFAULT_API_BASE,
    post: FetchFn | None = None,
) -> list[dict[str, Any]]:
    """Create one tracker issue per finding. Returns per-finding results.

    Each result: {finding_id, ok, detail, issue_url?}. Never raises on
    per-finding delivery failures.
    """
    post_fn = post or _default_post
    url = f"{api_base.rstrip('/')}/repos/{repo}/issues"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
    }
    results: list[dict[str, Any]] = []
    for finding in findings:
        payload = {
            "title": build_issue_title(finding),
            "body": build_issue_body(finding),
            "labels": list(labels or []),
        }
        try:
            status, text = post_fn(url, headers, json.dumps(payload).encode("utf-8"))
        except Exception as exc:
            results.append(
                {"finding_id": finding.get("id"), "ok": False,
                 "detail": f"{type(exc).__name__}: {exc}"}
            )
            continue
        if 200 <= status < 300:
            issue_url = None
            try:
                issue_url = json.loads(text).get("html_url")
            except Exception:
                pass
            results.append(
                {"finding_id": finding.get("id"), "ok": True,
                 "detail": f"HTTP {status}", "issue_url": issue_url}
            )
        else:
            results.append(
                {"finding_id": finding.get("id"), "ok": False,
                 "detail": f"HTTP {status}: {text[:200]}"}
            )
    return results
