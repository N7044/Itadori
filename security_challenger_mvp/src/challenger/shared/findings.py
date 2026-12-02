"""Shared finding deduplication helpers across static weapon scanners."""

from __future__ import annotations


def dedupe_findings(findings: list[dict]) -> list[dict]:
    """Return findings with identical ``(rule, file, excerpt)`` entries collapsed, preserving order."""
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict] = []
    for f in findings:
        key = (f["rule"], f.get("file", ""), f.get("excerpt", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped
