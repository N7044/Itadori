import pytest

from challenger.config import (
    AppConfig,
    ChecksConfig,
    OpenRedirectCheckConfig,
    ReportingConfig,
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.exitcodes import (
    EXIT_CHECK_ERROR_OR_UNSUPPORTED,
    EXIT_FINDINGS_FOUND,
    EXIT_SUCCESS,
    compute_exit_code,
)
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.report import ScanReport


def make_report(findings: list[Finding], unsupported_checks: list[str] | None = None) -> ScanReport:
    return ScanReport(
        run_id="exitcode-test",
        started_at="2026-10-19T12:00:00Z",
        finished_at="2026-10-19T12:00:01Z",
        targets_scanned=["https://lab.test/"],
        observations=[],
        findings=findings,
        unsupported_checks=unsupported_checks or [],
        policy_blocks=[],
        audit_events=[],
        limitations=[],
        config_summary={},
    )


def test_exit_code_5_when_required_check_returns_error():
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
    )
    error_finding = Finding(
        id="f-err",
        run_id="run-1",
        check="headers",
        status=FindingStatus.error,
        severity=None,
        confidence=Confidence.high,
        rationale="Error occurred",
        verification_predicate="pred",
        observation_ids=[],
        timestamp="2026-10-19T12:00:00Z",
    )
    report = make_report([error_finding])
    assert compute_exit_code(report, config) == EXIT_CHECK_ERROR_OR_UNSUPPORTED


def test_exit_code_5_when_enabled_check_is_unsupported():
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        checks=ChecksConfig(cors=ToggleCheckConfig(enabled=True)),
    )
    report = make_report([], unsupported_checks=["cors"])
    assert compute_exit_code(report, config) == EXIT_CHECK_ERROR_OR_UNSUPPORTED


def test_exit_code_5_when_required_open_redirect_is_unsupported():
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        checks=ChecksConfig(open_redirect=OpenRedirectCheckConfig(enabled=True)),
    )
    report = make_report([], unsupported_checks=["open_redirect"])
    # open_redirect is required when enabled, so its unsupported status causes 5
    assert compute_exit_code(report, config) == EXIT_CHECK_ERROR_OR_UNSUPPORTED


def test_exit_code_1_when_confirmed_finding_meets_threshold():
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        reporting=ReportingConfig(severity_threshold="medium"),
    )
    medium_finding = Finding(
        id="f-med",
        run_id="run-1",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Frame protection missing",
        verification_predicate="pred",
        observation_ids=[],
        timestamp="2026-10-19T12:00:00Z",
    )
    report = make_report([medium_finding])
    assert compute_exit_code(report, config) == EXIT_FINDINGS_FOUND


def test_exit_code_0_when_confirmed_finding_below_threshold():
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        reporting=ReportingConfig(severity_threshold="high"),
    )
    low_finding = Finding(
        id="f-low",
        run_id="run-1",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.low,
        confidence=Confidence.high,
        rationale="CSP missing",
        verification_predicate="pred",
        observation_ids=[],
        timestamp="2026-10-19T12:00:00Z",
    )
    report = make_report([low_finding])
    assert compute_exit_code(report, config) == EXIT_SUCCESS


def test_exit_code_0_when_inconclusive_alone():
    # Inconclusive alone must NEVER cause exit code 5
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
    )
    inc_finding = Finding(
        id="f-inc",
        run_id="run-1",
        check="cookies",
        status=FindingStatus.inconclusive,
        severity=None,
        confidence=Confidence.medium,
        rationale="Malformed cookie",
        verification_predicate="pred",
        observation_ids=[],
        timestamp="2026-10-19T12:00:00Z",
    )
    report = make_report([inc_finding])
    assert compute_exit_code(report, config) == EXIT_SUCCESS


def test_exit_code_5_overrides_exit_code_1():
    # Precedence test: Error finding (5) takes precedence over confirmed finding (1)
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        reporting=ReportingConfig(severity_threshold="low"),
    )
    confirmed_f = Finding(
        id="f-conf",
        run_id="run-1",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="High severity finding",
        verification_predicate="pred",
        observation_ids=[],
        timestamp="2026-10-19T12:00:00Z",
    )
    error_f = Finding(
        id="f-err",
        run_id="run-1",
        check="cookies",
        status=FindingStatus.error,
        severity=None,
        confidence=Confidence.high,
        rationale="Error finding",
        verification_predicate="pred",
        observation_ids=[],
        timestamp="2026-10-19T12:00:00Z",
    )
    report = make_report([confirmed_f, error_f])
    assert compute_exit_code(report, config) == EXIT_CHECK_ERROR_OR_UNSUPPORTED
