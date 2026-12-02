"""Shared report tallying, markdown formatting, and JSON/MD/TXT writing for side weapons."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from challenger.shared.findings import compute_group_id

SEV_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}


def tally_findings(
    findings: list[dict],
    *,
    sort_key: Callable[[dict], Any] | None = None,
) -> tuple[dict[str, int], dict[str, int]]:
    """Optionally sort findings in-place and return ``(counts_by_severity, counts_by_kind)``."""
    if sort_key is not None:
        findings.sort(key=sort_key)
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        if "group_id" not in f or not f["group_id"]:
            f["group_id"] = compute_group_id(f)
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    return by_sev, by_kind


def format_severity_counts(
    counts_by_severity: dict[str, int],
    *,
    sep: str = "=",
    joiner: str = ", ",
    sort: bool = True,
) -> str:
    """Format severity counts (sorted by ``SEV_ORDER`` by default)."""
    items = (
        sorted(counts_by_severity.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9))
        if sort
        else counts_by_severity.items()
    )
    return joiner.join(f"{k}{sep}{v}" for k, v in items)


def severity_summary_bullet(counts_by_severity: dict[str, int]) -> str:
    if not counts_by_severity:
        return "- findings: none"
    return "- findings by severity: " + format_severity_counts(counts_by_severity)


def render_findings_table(
    findings: list[dict],
    *,
    include_kind: bool = True,
    include_location: bool = True,
) -> list[str]:
    """Render standardized markdown table lines (or ``['No findings.']``)."""
    if not findings:
        return ["No findings."]
    if include_kind:
        lines = ["| severity | kind | rule | detail |", "|---|---|---|---|"]
    else:
        lines = ["| severity | rule | detail |", "|---|---|---|"]
    for f in findings:
        detail = (
            f"{f['description']} — `{f['excerpt']}`"
            if f.get("excerpt")
            else f["description"]
        )
        if include_location:
            file_part = f.get("file", "")
            loc = file_part + (f":{f['line']}" if f.get("line") else "")
            detail = f"{loc}: {detail}"
        if include_kind:
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} | {detail} |")
        else:
            lines.append(f"| {f['severity']} | {f['rule']} | {detail} |")
    return lines


def render_endpoints_section(
    endpoints: list[str] | None,
    *,
    heading: str = "Hardcoded endpoints",
    limit: int = 100,
) -> list[str]:
    if not endpoints:
        return []
    return ["", f"## {heading} ({len(endpoints)})", ""] + [
        f"- `{e}`" for e in endpoints[:limit]
    ]


def write_weapon_reports(
    report: dict,
    out_dir: Path,
    *,
    render_markdown: Callable[[dict], str],
    txt_summary: str,
) -> dict[str, str]:
    """Write ``.json``, ``.md``, and ``.txt`` report files under ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report["report_id"]
    paths: dict[str, str] = {}
    p_json = base.with_suffix(".json")
    p_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    paths["json"] = str(p_json)
    p_md = base.with_suffix(".md")
    p_md.write_text(render_markdown(report), encoding="utf-8")
    paths["markdown"] = str(p_md)
    p_txt = base.with_suffix(".txt")
    p_txt.write_text(txt_summary, encoding="utf-8")
    paths["txt"] = str(p_txt)
    return paths
