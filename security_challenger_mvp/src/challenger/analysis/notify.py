"""Regression alerting: turn a run diff into a webhook notification.

The scan-diff engine (storage.diff_runs) answers "what changed"; this module
delivers that answer to where humans look — a Slack/Discord/generic JSON
webhook. Designed for cron-driven continuous scanning: run scan -> diff
against baseline -> alert only when something changed.

The network call is an injectable fetch so tests stay offline; the default
uses httpx with a short timeout. Alert delivery failures NEVER fail the
diff command — a missed notification is reported on stderr, not confused
with a scan failure.
"""

from __future__ import annotations

import json
from typing import Any, Callable

FetchFn = Callable[[str, dict[str, str], bytes], tuple[int, str]]


def _default_post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    """Live POST -> (status, response-text). Isolated for test injection."""
    import httpx

    resp = httpx.post(url, headers=headers, content=body, timeout=10.0)
    return resp.status_code, resp.text


def build_alert_text(
    diff: dict[str, list[dict]],
    run_a: str,
    run_b: str,
) -> str:
    """Human-readable one-look summary of a regression diff."""
    new = diff.get("new", [])
    resolved = diff.get("resolved", [])
    unchanged = diff.get("unchanged", [])
    lines = [
        f"Security scan regression: {len(new)} new, "
        f"{len(resolved)} resolved, {len(unchanged)} unchanged "
        f"({run_a} -> {run_b})",
    ]
    for f in new[:5]:
        sev = (f.get("severity") or "none").upper()
        lines.append(f"  + [{f.get('check', '?')}] {sev}: {f.get('rationale', '')[:140]}")
    if len(new) > 5:
        lines.append(f"  ... and {len(new) - 5} more new findings")
    return "\n".join(lines)


def build_webhook_payload(
    diff: dict[str, list[dict]],
    run_a: str,
    run_b: str,
    fmt: str = "generic",
) -> dict[str, Any]:
    """Shape the alert for the target webhook flavor."""
    text = build_alert_text(diff, run_a, run_b)
    if fmt == "slack":
        return {"text": text}
    if fmt == "discord":
        return {"content": text}
    # generic: full-fidelity JSON for custom automation
    return {
        "event": "scan_regression",
        "run_a": run_a,
        "run_b": run_b,
        "summary": {
            "new": len(diff.get("new", [])),
            "resolved": len(diff.get("resolved", [])),
            "unchanged": len(diff.get("unchanged", [])),
        },
        "text": text,
        "new_findings": [
            {
                "check": f.get("check"),
                "severity": f.get("severity"),
                "rationale": f.get("rationale"),
                "fingerprint": f.get("fingerprint"),
            }
            for f in diff.get("new", [])
        ],
    }


def should_alert(diff: dict[str, list[dict]], *, on_resolved: bool = False) -> bool:
    """Default policy: alert only when there are NEW confirmed findings.
    Optionally also alert on resolutions (fix-verification notifications)."""
    if diff.get("new"):
        return True
    return bool(on_resolved and diff.get("resolved"))


def post_webhook(
    url: str,
    payload: dict[str, Any],
    *,
    post: FetchFn | None = None,
) -> tuple[bool, str]:
    """POST the payload. Returns (delivered, detail). Never raises."""
    post_fn = post or _default_post
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    try:
        status, text = post_fn(url, headers, body)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if 200 <= status < 300:
        return True, f"HTTP {status}"
    return False, f"HTTP {status}: {text[:200]}"


def detect_format(url: str) -> str:
    """Guess the webhook flavor from its URL."""
    lowered = url.lower()
    if "discord" in lowered:
        return "discord"
    if "slack" in lowered or "hooks.slack" in lowered:
        return "slack"
    return "generic"
