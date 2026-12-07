"""Unit tests for challenger.shared.findings (Phase 1 finding dedupe)."""

from __future__ import annotations

from challenger.shared.findings import dedupe_findings


def test_dedupe_findings_preserves_order_and_distinct_entries():
    items = [
        {"rule": "r1", "file": "a.py", "excerpt": "secret1", "severity": "high"},
        {"rule": "r1", "file": "a.py", "excerpt": "secret1", "severity": "high"},
        {"rule": "r1", "file": "b.py", "excerpt": "secret1", "severity": "high"},
        {"rule": "r2", "file": "a.py", "excerpt": "secret1", "severity": "medium"},
        {"rule": "r1", "file": "a.py", "excerpt": "secret2", "severity": "high"},
    ]
    out = dedupe_findings(items)
    assert len(out) == 4
    assert [x["file"] + ":" + x["rule"] + ":" + x["excerpt"] for x in out] == [
        "a.py:r1:secret1",
        "b.py:r1:secret1",
        "a.py:r2:secret1",
        "a.py:r1:secret2",
    ]
