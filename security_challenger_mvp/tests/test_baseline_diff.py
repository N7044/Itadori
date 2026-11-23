from datetime import datetime, timezone
from pathlib import Path
import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import PolicyBlock, ScanReport
from challenger.storage import Storage

runner = CliRunner()


def make_test_report(run_id: str, findings: list[Finding]) -> ScanReport:
    now_iso = datetime.now(timezone.utc).isoformat()
    return ScanReport(
        run_id=run_id,
        started_at=now_iso,
        finished_at=now_iso,
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://example.com:443/"],
        observations=[],
        findings=findings,
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=["Testing limitation"],
        config_summary={"storage_directory": "./data"},
    )


def test_baseline_accept_and_get_fingerprints(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    f_conf = Finding(
        id="find-1",
        run_id="run-base",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing CSP",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_csp",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        stable_key="content-security-policy",
    )
    f_cand = Finding(
        id="find-2",
        run_id="run-base",
        check="headers",
        status=FindingStatus.candidate,
        severity=None,
        confidence=Confidence.high,
        rationale="Candidate issue",
        verification_predicate="true",
        observation_ids=[],
        reason_code="candidate_issue",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="x_content_type_options",
        target_origin="https://example.com:443",
        stable_key="x-content-type-options",
    )

    report = make_test_report("run-base", [f_conf, f_cand])
    storage.save_report(report)

    # Accept baseline: only confirmed finding should be accepted
    accepted_fps = storage.accept_baseline("run-base", reason="Initial security baseline")
    assert len(accepted_fps) == 1

    baseline_fps = storage.get_baseline_fingerprints()
    assert len(baseline_fps) == 1
    assert f_conf.fingerprint in baseline_fps
    assert f_cand.fingerprint not in baseline_fps

    # Verify list_baseline
    items = storage.list_baseline()
    assert len(items) == 1
    assert items[0]["fingerprint"] == f_conf.fingerprint
    assert items[0]["reason"] == "Initial security baseline"


def test_diff_runs(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    # Finding 1: in Run A only (will be resolved in Run B)
    f1 = Finding(
        id="f1",
        run_id="run-a",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing HSTS",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_hsts",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="strict_transport_security",
        target_origin="https://example.com:443",
        stable_key="strict-transport-security",
    )

    # Finding 2: in Run A and Run B (unchanged)
    f2_a = Finding(
        id="f2-a",
        run_id="run-a",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing CSP",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_csp",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        stable_key="content-security-policy",
    )
    f2_b = Finding(
        id="f2-b",
        run_id="run-b",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing CSP",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_csp",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        stable_key="content-security-policy",
    )

    # Finding 3: in Run B only (new)
    f3 = Finding(
        id="f3",
        run_id="run-b",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Cookie missing Secure: session_id",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_secure_flag",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )

    storage.save_report(make_test_report("run-a", [f1, f2_a]))
    storage.save_report(make_test_report("run-b", [f2_b, f3]))

    diff_result = storage.diff_runs("run-a", "run-b")
    assert len(diff_result["new"]) == 1
    assert diff_result["new"][0]["fingerprint"] == f3.fingerprint

    assert len(diff_result["resolved"]) == 1
    assert diff_result["resolved"][0]["fingerprint"] == f1.fingerprint

    assert len(diff_result["unchanged"]) == 1
    assert diff_result["unchanged"][0]["fingerprint"] == f2_a.fingerprint


def test_cli_baseline_and_diff_commands(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    f1 = Finding(
        id="f1",
        run_id="run-cli-a",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing CSP",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_csp",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        stable_key="content-security-policy",
    )
    storage.save_report(make_test_report("run-cli-a", [f1]))

    # Test CLI baseline accept
    accept_res = runner.invoke(app, ["baseline", "accept", "run-cli-a", "--reason", "Sprint baseline", "-d", str(db_path)])
    assert accept_res.exit_code == 0
    assert "BASELINE ACCEPTED" in accept_res.output
    assert "Findings Accepted:  1" in accept_res.output

    # Create run B
    f2 = Finding(
        id="f2",
        run_id="run-cli-b",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Missing HSTS",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_hsts",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="strict_transport_security",
        target_origin="https://example.com:443",
        stable_key="strict-transport-security",
    )
    storage.save_report(make_test_report("run-cli-b", [f2]))

    # Test CLI diff
    diff_res = runner.invoke(app, ["diff", "run-cli-a", "run-cli-b", "-d", str(db_path)])
    assert diff_res.exit_code == 0
    assert "FINDINGS DIFF" in diff_res.output
    assert "New Confirmed Findings:       1" in diff_res.output
    assert "Resolved Confirmed Findings:  1" in diff_res.output
