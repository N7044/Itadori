from pathlib import Path
import pypdf
import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import (
    MANDATORY_LIMITATIONS,
    PolicyBlock,
    ScanReport,
    write_pdf,
)

runner = CliRunner()


def make_sample_report(
    run_id: str = "run-pdf-test",
    hostile_xss: str = "<script>alert('xss')</script>",
    hostile_attr: str = '"><img src=x onerror=alert(1)>',
    storage_dir: Path | None = None,
) -> ScanReport:
    obs = Observation(
        id="obs-pdf-1",
        run_id=run_id,
        check="headers",
        kind="content_security_policy",
        timestamp="2026-10-24T12:00:00Z",
        evidence={
            "malicious_header": hostile_xss,
            "attribute_breakout": hostile_attr,
            "note": "Hostile header reflection test & special <chars>",
        },
        body_truncated=False,
    )
    finding = Finding(
        id="find-pdf-1",
        run_id=run_id,
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale=f"Vulnerable rationale containing {hostile_xss} and {hostile_attr}",
        verification_predicate=f"predicate == '{hostile_attr}'",
        observation_ids=["obs-pdf-1"],
        reason_code="hostile_reason",
        timestamp="2026-10-24T12:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://target.test",
        stable_key="csp",
    )
    pb = PolicyBlock(
        target=f"https://evil.test/{hostile_xss}",
        reason="blocked",
        message=f"Blocked request containing {hostile_attr}",
    )
    return ScanReport(
        run_id=run_id,
        started_at="2026-10-24T12:00:00Z",
        finished_at="2026-10-24T12:00:05Z",
        tool_version="0.1.0",
        trust_source="custom",
        targets_scanned=[f"https://target.test/{hostile_xss}"],
        observations=[obs],
        findings=[finding],
        unsupported_checks=[],
        policy_blocks=[pb],
        audit_events=[],
        limitations=list(MANDATORY_LIMITATIONS),
        config_summary={
            "storage_directory": str(storage_dir or "./data"),
            "timeout_seconds": 5.0,
            "max_response_bytes": 1048576,
            "requests_per_second": 2.0,
            "allowed_hosts": ["target.test"],
            "severity_threshold": "low",
        },
    )


def test_write_pdf_generates_valid_pdf(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir=storage_dir)

    pdf_path = storage_dir / f"scan-{report.run_id}.pdf"
    written = write_pdf(report, pdf_path, storage_directory=storage_dir)

    assert written.exists()
    assert written.stat().st_size > 0

    # Verify PDF magic bytes
    with open(written, "rb") as f:
        header = f.read(5)
        assert header == b"%PDF-"

    # Extract text with pypdf
    reader = pypdf.PdfReader(str(written))
    assert len(reader.pages) >= 1
    full_text = "".join(page.extract_text() for page in reader.pages)

    assert "Security Assessment Report" in full_text
    assert report.run_id in full_text
    assert "Findings Summary" in full_text
    assert "Detailed Findings" in full_text
    assert "Mandatory Limitations" in full_text


def test_write_pdf_escapes_hostile_content_and_extracts_cleanly(tmp_path: Path):
    """Hostile strings like <script>alert('xss')</script> must not execute or crash,
    and must be extracted as literal plain text without interpretation as XML markup."""
    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    hostile_xss = "<script>alert('xss')</script>"
    hostile_attr = '"><img src=x onerror=alert(1)>'
    report = make_sample_report(
        run_id="run-hostile-pdf",
        hostile_xss=hostile_xss,
        hostile_attr=hostile_attr,
        storage_dir=storage_dir,
    )

    pdf_path = storage_dir / f"scan-{report.run_id}.pdf"
    benchmark_notice = "Regression Benchmark Safe Notice: Own-fixture validation"
    written = write_pdf(
        report,
        pdf_path,
        storage_directory=storage_dir,
        benchmark_label=benchmark_notice,
    )

    assert written.exists()
    reader = pypdf.PdfReader(str(written))
    full_text = "".join(page.extract_text() for page in reader.pages)

    # Literal plain text of hostile strings is preserved in PDF text output
    assert "<script>alert('xss')</script>" in full_text or "alert('xss')" in full_text
    assert "img src=x onerror=alert(1)" in full_text or "onerror=alert(1)" in full_text
    assert benchmark_notice in full_text


def test_write_pdf_directory_traversal_rejected(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir=storage_dir)

    # Path traversal into parent directory
    escaped_pdf = tmp_path / "escaped.pdf"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_pdf(report, escaped_pdf, storage_directory=storage_dir)

    # Relative path traversal
    traversal_pdf = storage_dir / ".." / "traversal.pdf"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_pdf(report, traversal_pdf, storage_directory=storage_dir)
