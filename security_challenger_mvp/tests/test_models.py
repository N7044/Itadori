import pytest
from pydantic import ValidationError

from challenger.models import (
    Confidence,
    Finding,
    FindingStatus,
    Observation,
    Severity,
)


def test_observation_schema():
    obs = Observation(
        id="obs-1",
        run_id="run-1",
        check="headers",
        kind="missing_hsts",
        timestamp="2026-10-17T12:00:00Z",
        evidence={"header": "Strict-Transport-Security", "missing": True},
        body_truncated=False,
    )
    assert obs.id == "obs-1"
    assert obs.evidence["header"] == "Strict-Transport-Security"

    # Ensure Observation rejects extra fields (StrictModel) and has no status field
    with pytest.raises(ValidationError):
        Observation(
            id="obs-2",
            run_id="run-1",
            check="headers",
            kind="test",
            timestamp="2026-10-17T12:00:00Z",
            evidence={},
            status="confirmed",  # Forbidden!
        )


def test_finding_severity_validation():
    # Valid candidate with severity=None
    finding = Finding(
        id="find-1",
        run_id="run-1",
        check="tls",
        status=FindingStatus.candidate,
        severity=None,
        confidence=Confidence.high,
        rationale="Certificate expired",
        verification_predicate="cert_expired == True",
        observation_ids=["obs-1"],
        timestamp="2026-10-17T12:00:00Z",
    )
    assert finding.status == FindingStatus.candidate
    assert finding.severity is None

    # Candidate with severity set must fail validation
    with pytest.raises(ValidationError, match="severity must be None when status is not confirmed"):
        Finding(
            id="find-2",
            run_id="run-1",
            check="tls",
            status=FindingStatus.candidate,
            severity=Severity.high,
            confidence=Confidence.high,
            rationale="Certificate expired",
            verification_predicate="cert_expired == True",
            observation_ids=["obs-1"],
            timestamp="2026-10-17T12:00:00Z",
        )

    # Confirmed with severity=None must fail validation
    with pytest.raises(ValidationError, match="severity must not be None when status is confirmed"):
        Finding(
            id="find-3",
            run_id="run-1",
            check="tls",
            status=FindingStatus.confirmed,
            severity=None,
            confidence=Confidence.high,
            rationale="Certificate expired",
            verification_predicate="cert_expired == True",
            observation_ids=["obs-1"],
            timestamp="2026-10-17T12:00:00Z",
        )

    # Valid confirmed finding
    confirmed_finding = Finding(
        id="find-4",
        run_id="run-1",
        check="tls",
        status=FindingStatus.confirmed,
        severity=Severity.critical,
        confidence=Confidence.high,
        rationale="Certificate expired",
        verification_predicate="cert_expired == True",
        observation_ids=["obs-1"],
        timestamp="2026-10-17T12:00:00Z",
    )
    assert confirmed_finding.status == FindingStatus.confirmed
    assert confirmed_finding.severity == Severity.critical


def test_finding_transition_rules():
    finding = Finding(
        id="find-1",
        run_id="run-1",
        check="tls",
        status=FindingStatus.candidate,
        severity=None,
        confidence=Confidence.medium,
        rationale="Initial candidate",
        verification_predicate="verified == True",
        observation_ids=["obs-1"],
        timestamp="2026-10-17T12:00:00Z",
    )

    # Candidate -> Confirmed is allowed (with severity provided)
    confirmed = finding.transition(FindingStatus.confirmed, severity=Severity.high)
    assert confirmed.status == FindingStatus.confirmed
    assert confirmed.severity == Severity.high

    # Candidate -> Rejected is allowed
    rejected = finding.transition(FindingStatus.rejected, rationale="False positive")
    assert rejected.status == FindingStatus.rejected
    assert rejected.severity is None

    # Rejected -> Confirmed is FORBIDDEN
    with pytest.raises(ValueError, match="cannot transition from 'rejected' to 'confirmed'"):
        rejected.transition(FindingStatus.confirmed, severity=Severity.high)

    # Inconclusive -> Confirmed is FORBIDDEN
    inconclusive = finding.transition(FindingStatus.inconclusive)
    with pytest.raises(ValueError, match="cannot transition from 'inconclusive' to 'confirmed'"):
        inconclusive.transition(FindingStatus.confirmed, severity=Severity.medium)

    # Error -> Confirmed is FORBIDDEN
    error = finding.transition(FindingStatus.error)
    with pytest.raises(ValueError, match="cannot transition from 'error' to 'confirmed'"):
        error.transition(FindingStatus.confirmed, severity=Severity.low)
