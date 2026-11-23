import json
from pathlib import Path
import pytest

from challenger.report import MANDATORY_LIMITATIONS, ScanReport, write_json


def make_sample_report(storage_dir: Path) -> ScanReport:
    return ScanReport(
        run_id="rep-123",
        started_at="2026-10-19T12:00:00Z",
        finished_at="2026-10-19T12:00:01Z",
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://lab.test/"],
        observations=[],
        findings=[],
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=list(MANDATORY_LIMITATIONS),
        config_summary={
            "storage_directory": str(storage_dir),
            "severity_threshold": "low",
        },
    )


def test_write_json_inside_storage_dir(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir)

    target_file = storage_dir / "reports" / "scan-test.json"
    written = write_json(report, target_file, storage_directory=storage_dir)

    assert written.exists()
    content = json.loads(written.read_text(encoding="utf-8"))
    assert content["run_id"] == "rep-123"
    assert content["limitations"] == MANDATORY_LIMITATIONS


def test_write_json_rejects_directory_traversal(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir)

    # Attempting to write outside storage directory (traversal into parent tmp_path)
    escaped_file = tmp_path / "escape.json"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_json(report, escaped_file, storage_directory=storage_dir)

    # Relative path traversal
    traversal_file = storage_dir / ".." / "escape2.json"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_json(report, traversal_file, storage_directory=storage_dir)


def test_html_report_no_safe_filter_enforced():
    """Security invariant: the Jinja2 template and report module must never use '|safe'."""
    from challenger import report
    source_text = Path(report.__file__).read_text(encoding="utf-8")
    assert "|safe" not in source_text, "CRITICAL: Found '|safe' filter in report source code!"
    assert "| safe" not in source_text, "CRITICAL: Found '| safe' filter in report source code!"


def test_render_html_escapes_hostile_content(tmp_path):
    from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
    from challenger.report import HTML_TEMPLATE, PolicyBlock, render_html, write_html

    storage_dir = tmp_path / "data"
    storage_dir.mkdir()

    hostile_xss = "<script>alert('xss')</script>"
    hostile_attr = '"><img src=x onerror=alert(1)>'
    hostile_unicode = "🚀 <test> ' \" & ;"

    obs = Observation(
        id="obs-hostile-1",
        run_id="run-xss",
        check="headers",
        kind="hostile_kind",
        timestamp="2026-10-21T12:00:00Z",
        evidence={
            "malicious_header": hostile_xss,
            "attribute_breakout": hostile_attr,
            "unicode_chars": hostile_unicode,
        },
        body_truncated=False,
    )
    finding = Finding(
        id="find-hostile-1",
        run_id="run-xss",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale=f"Rationale with {hostile_xss} and {hostile_attr}",
        verification_predicate=f"pred == '{hostile_attr}'",
        observation_ids=["obs-hostile-1"],
        reason_code="hostile_reason",
        timestamp="2026-10-21T12:00:00Z",
    )
    pb = PolicyBlock(
        target=f"https://evil.test/{hostile_xss}",
        reason="blocked",
        message=f"Blocked with {hostile_attr}",
    )
    report = ScanReport(
        run_id="run-xss",
        started_at="2026-10-21T12:00:00Z",
        finished_at="2026-10-21T12:00:01Z",
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=[f"https://target.test/{hostile_xss}"],
        observations=[obs],
        findings=[finding],
        unsupported_checks=[],
        policy_blocks=[pb],
        audit_events=[],
        limitations=list(MANDATORY_LIMITATIONS),
        config_summary={
            "storage_directory": str(storage_dir),
            "benchmark_label": "Test Benchmark Label Verbatim Notice",
        },
    )

    html_out = render_html(report)

    # 1. Unescaped tags must NOT appear
    assert "<script>alert('xss')</script>" not in html_out
    assert '"><img src=x onerror=alert(1)>' not in html_out

    # 2. Properly HTML-escaped sequences MUST appear
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html_out or "&lt;script&gt;alert('xss')&lt;/script&gt;" in html_out or "&lt;script&gt;" in html_out
    assert "&lt;script&gt;" in html_out
    assert "&lt;/script&gt;" in html_out
    assert "&lt;img" in html_out

    # 3. Benchmark label and metadata are present
    assert "Test Benchmark Label Verbatim Notice" in html_out
    assert "run-xss" in html_out
    assert "HTTPS only; redirects not followed" in html_out

    # 4. Write HTML to storage dir and test traversal rejection
    target_html = storage_dir / "reports" / "scan-xss.html"
    written = write_html(report, target_html, storage_directory=storage_dir)
    assert written.exists()
    assert written.stat().st_size > 0

    escaped_file = tmp_path / "escape.html"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_html(report, escaped_file, storage_directory=storage_dir)

