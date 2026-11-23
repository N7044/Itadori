import hashlib
from datetime import datetime, timezone
import pytest

from challenger.fingerprint import compute_fingerprint, fingerprint
from challenger.models import Confidence, Finding, FindingStatus, Severity


def test_compute_fingerprint_deterministic():
    fp1 = compute_fingerprint(
        check="headers",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        reason_code="missing_csp",
        stable_key="content-security-policy",
    )
    fp2 = compute_fingerprint(
        check="headers",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        reason_code="missing_csp",
        stable_key="content-security-policy",
    )
    assert fp1 == fp2
    assert len(fp1) == 64  # SHA-256 hex string


def test_fingerprint_excludes_run_id_timestamp_and_evidence():
    f1 = Finding(
        id="find-1",
        run_id="run-aaa-111",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Cookie missing Secure flag: session_id",
        verification_predicate="cookie_secure == False",
        observation_ids=["obs-1"],
        reason_code="missing_secure_flag",
        timestamp="2026-10-20T10:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )
    f2 = Finding(
        id="find-2",
        run_id="run-bbb-222",  # Different run ID
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Completely different rationale text but same issue",
        verification_predicate="cookie_secure == False",
        observation_ids=["obs-999"],  # Different observation ID
        reason_code="missing_secure_flag",
        timestamp="2026-10-22T18:00:00Z",  # Different timestamp
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",
    )
    assert f1.fingerprint is not None
    assert f2.fingerprint is not None
    assert f1.fingerprint == f2.fingerprint


def test_fingerprint_distinguishes_different_cookie_names():
    f_sess = Finding(
        id="find-sess",
        run_id="run-1",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing HttpOnly",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_httponly_flag",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="cookie_httponly",
        target_origin="https://example.com:443",
        stable_key="session_token",
    )
    f_track = Finding(
        id="find-track",
        run_id="run-1",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.low,
        confidence=Confidence.high,
        rationale="Missing HttpOnly",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_httponly_flag",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="cookie_httponly",
        target_origin="https://example.com:443",
        stable_key="tracking_id",
    )
    assert f_sess.fingerprint != f_track.fingerprint


def test_fingerprint_never_includes_secrets_or_cookie_values():
    cookie_value_secret = "SECRET_SESSION_TOKEN_XYZ_12345"
    f = Finding(
        id="find-sec",
        run_id="run-1",
        check="cookies",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale=f"Vulnerable cookie session_id={cookie_value_secret}",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_secure_flag",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        stable_key="session_id",  # strictly name, never value
    )
    expected_fp = compute_fingerprint(
        check="cookies",
        rule_id="cookie_secure",
        target_origin="https://example.com:443",
        reason_code="missing_secure_flag",
        stable_key="session_id",
    )
    assert f.fingerprint == expected_fp
    # Secret must not appear in the fingerprint string or hashing input components
    assert cookie_value_secret not in f.fingerprint
