"""Unit tests for challenger.shared.reports (Phase 1 extraction)."""

from __future__ import annotations

import json
from pathlib import Path

from challenger.shared.reports import (
    SEV_ORDER,
    format_severity_counts,
    render_endpoints_section,
    render_findings_table,
    tally_findings,
    write_weapon_reports,
)


def test_tally_and_sort_findings():
    findings = [
        {"severity": "low", "kind": "endpoint", "rule": "r.low"},
        {"severity": "critical", "kind": "secret", "rule": "r.crit"},
        {"severity": "high", "kind": "sink", "rule": "r.high"},
    ]
    by_sev, by_kind = tally_findings(
        findings,
        sort_key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["rule"]),
    )
    assert [f["severity"] for f in findings] == ["critical", "high", "low"]
    assert by_sev == {"critical": 1, "high": 1, "low": 1}
    assert by_kind == {"secret": 1, "sink": 1, "endpoint": 1}
    assert format_severity_counts(by_sev) == "critical=1, high=1, low=1"
    assert format_severity_counts(by_sev, sep=":", joiner=", ") == "critical:1, high:1, low:1"


def test_markdown_helpers_and_write_weapon_reports(tmp_path: Path):
    findings = [
        {
            "severity": "high",
            "kind": "sink",
            "rule": "r.one",
            "file": "app.py",
            "line": 12,
            "description": "Bad sink",
            "excerpt": "eval(x)",
        }
    ]
    table = render_findings_table(findings, include_kind=True, include_location=True)
    assert "| severity | kind | rule | detail |" in table[0]
    assert "`eval(x)`" in table[2]
    assert "app.py:12" in table[2]

    ep_lines = render_endpoints_section(["https://api.example.internal"], heading="Observed endpoints")
    assert ep_lines[1] == "## Observed endpoints (1)"

    report = {"report_id": "demo-1234", "target": "demo", "findings": findings}
    paths = write_weapon_reports(
        report,
        tmp_path,
        render_markdown=lambda r: "# Demo\n",
        txt_summary="demo demo-1234\n",
    )
    assert set(paths) == {"json", "markdown", "txt"}
    assert json.loads(Path(paths["json"]).read_text(encoding="utf-8"))["report_id"] == "demo-1234"
    assert Path(paths["markdown"]).read_text(encoding="utf-8") == "# Demo\n"
    assert Path(paths["txt"]).read_text(encoding="utf-8") == "demo demo-1234\n"
