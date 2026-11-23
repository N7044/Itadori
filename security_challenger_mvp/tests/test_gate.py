from datetime import datetime, timezone
from pathlib import Path
import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.report import ScanReport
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


def test_gate_pass_below_threshold(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    # Finding with low severity
    f = Finding(
        id="f-low",
        run_id="run-low",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.low,
        confidence=Confidence.high,
        rationale="Missing Referrer-Policy",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_referrer_policy",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="referrer_policy",
        target_origin="https://example.com:443",
        stable_key="referrer-policy",
    )
    storage.save_report(make_test_report("run-low", [f]))

    # Gate on 'medium': finding is low -> pass (exit 0)
    res = runner.invoke(app, ["gate", "run-low", "--fail-on", "medium", "-d", str(db_path)])
    assert res.exit_code == 0
    assert "QUALITY GATE PASSED" in res.output


def test_gate_fail_at_or_above_threshold(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    # Finding with high severity
    f = Finding(
        id="f-high",
        run_id="run-high",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Cookie missing Secure flag on sensitive cookie",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_secure_flag",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )
    storage.save_report(make_test_report("run-high", [f]))

    # Gate on 'medium' or 'high' -> fail (exit 1)
    res = runner.invoke(app, ["gate", "run-high", "--fail-on", "medium", "-d", str(db_path)])
    assert res.exit_code == 1
    assert "QUALITY GATE FAILED" in res.output


def test_gate_new_only_with_accepted_baseline(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    f_base = Finding(
        id="f-base",
        run_id="run-base",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Existing baseline issue",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_secure_flag",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )
    storage.save_report(make_test_report("run-base", [f_base]))
    storage.accept_baseline("run-base", reason="Legacy approved baseline")

    # 1. Run B has identical finding (unchanged issue)
    f_same = Finding(
        id="f-same",
        run_id="run-b",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Existing baseline issue",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_secure_flag",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )
    storage.save_report(make_test_report("run-b", [f_same]))

    # With --new-only, unchanged baseline finding passes (exit 0)
    res_b = runner.invoke(app, ["gate", "run-b", "--fail-on", "high", "--new-only", "-d", str(db_path)])
    assert res_b.exit_code == 0
    assert "QUALITY GATE PASSED" in res_b.output

    # 2. Run C introduces a new high finding
    f_same_c = Finding(
        id="f-same-c",
        run_id="run-c",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Existing baseline issue",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_secure_flag",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )
    f_new = Finding(
        id="f-new",
        run_id="run-c",
        check="cors",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Origin reflected with credentials",
        verification_predicate="true",
        observation_ids=[],
        reason_code="reflected_with_credentials",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="cors_origin_reflection",
        target_origin="https://example.com:443",
        stable_key="two_marker_reflection",
    )
    storage.save_report(make_test_report("run-c", [f_same_c, f_new]))

    # With --new-only, newly introduced high finding fails (exit 1)
    res_c = runner.invoke(app, ["gate", "run-c", "--fail-on", "high", "--new-only", "-d", str(db_path)])
    assert res_c.exit_code == 1
    assert "QUALITY GATE FAILED" in res_c.output


def test_gate_required_check_error_exits_5(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    # Error finding in required check
    f_err = Finding(
        id="f-err",
        run_id="run-err",
        check="tls_certificate",
        status=FindingStatus.error,
        severity=None,
        confidence=Confidence.high,
        rationale="TLS inspection failed due to network error",
        verification_predicate="true",
        observation_ids=[],
        reason_code="inspection_failed",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="check_internal_error",
        target_origin="https://example.com:443",
        stable_key="tls_certificate",
    )
    storage.save_report(make_test_report("run-err", [f_err]))

    res = runner.invoke(app, ["gate", "run-err", "--fail-on", "low", "-d", str(db_path)])
    assert res.exit_code == 5
    assert "required check(s) encountered execution errors" in res.output


def test_gate_invalid_fail_on_exits_2(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")
    storage.save_report(make_test_report("run-dummy", []))

    res = runner.invoke(app, ["gate", "run-dummy", "--fail-on", "catastrophic", "-d", str(db_path)])
    assert res.exit_code == 2
    assert "Invalid --fail-on value" in res.output
