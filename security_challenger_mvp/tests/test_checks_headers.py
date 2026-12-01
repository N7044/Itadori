from datetime import datetime, timezone
from pathlib import Path
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.headers import HeadersCheck
from challenger.config import AppConfig, ChecksConfig, HeaderCheckConfig, LabConfig, ScopeConfig
from challenger.models import FindingStatus, Severity
from challenger.net.transport import NetworkResponse, Target


def make_context(
    headers: list[tuple[str, str]],
    status_code: int = 200,
    accepted_absent: list[str] | None = None,
) -> CheckContext:
    config = AppConfig(
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(
                enabled=True,
                accepted_absent=accepted_absent or [],
            )
        ),
    )
    response = NetworkResponse(
        status_code=status_code,
        headers=headers,
        body=b"OK",
        final_url="https://lab.test/",
        body_truncated=False,
    )
    return CheckContext(
        run_id="test-run",
        target=Target("https", "lab.test", 443),
        response=response,
        config=config,
        now=lambda: datetime(2026, 10, 19, 12, 0, 0, tzinfo=timezone.utc),
    )


def test_headers_check_all_absent():
    ctx = make_context([])
    check = HeadersCheck()
    result = check.run(ctx)

    assert len(result.observations) == 5
    assert len(result.findings) == 5

    # All 5 rules should be confirmed missing
    findings_by_pred = {f.verification_predicate: f for f in result.findings}
    for f in result.findings:
        assert f.status == FindingStatus.confirmed
        assert "configuration finding" in f.rationale.lower()

    # Frame protection is Medium severity; others are Low
    frame_f = [f for f in result.findings if "frame" in f.id][0]
    assert frame_f.severity == Severity.medium

    csp_f = [f for f in result.findings if "csp" in f.id][0]
    assert csp_f.severity == Severity.low


def test_headers_check_all_present_compliant():
    headers = [
        ("Content-Security-Policy", "default-src 'self'"),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ]
    ctx = make_context(headers)
    check = HeadersCheck()
    result = check.run(ctx)

    assert len(result.findings) == 5
    for f in result.findings:
        assert f.status == FindingStatus.rejected
        assert f.severity is None


def test_hsts_short_max_age():
    # max-age < 180 days (15552000)
    headers = [("Strict-Transport-Security", "max-age=86400")]
    ctx = make_context(headers)
    result = HeadersCheck().run(ctx)

    hsts_f = [f for f in result.findings if "hsts" in f.id][0]
    assert hsts_f.status == FindingStatus.confirmed
    assert hsts_f.severity == Severity.low
    assert hsts_f.reason_code == "hsts_short_max_age"


def test_x_content_type_options_invalid():
    headers = [("X-Content-Type-Options", "wrong-value")]
    ctx = make_context(headers)
    result = HeadersCheck().run(ctx)

    xcto_f = [f for f in result.findings if "xcto" in f.id][0]
    assert xcto_f.status == FindingStatus.confirmed
    assert xcto_f.severity == Severity.low


def test_frame_protection_via_csp_ancestors():
    headers = [("Content-Security-Policy", "frame-ancestors 'self'")]
    ctx = make_context(headers)
    result = HeadersCheck().run(ctx)

    frame_f = [f for f in result.findings if "frame" in f.id][0]
    assert frame_f.status == FindingStatus.rejected


def test_accepted_absent_configuration():
    # If CSP and Referrer-Policy are accepted absent, they must be rejected with configured_exception
    ctx = make_context(
        [],
        accepted_absent=["content-security-policy", "referrer-policy"],
    )
    result = HeadersCheck().run(ctx)

    csp_f = [f for f in result.findings if "csp" in f.id][0]
    assert csp_f.status == FindingStatus.rejected
    assert csp_f.reason_code == "configured_exception"

    ref_f = [f for f in result.findings if "referrer" in f.id][0]
    assert ref_f.status == FindingStatus.rejected
    assert ref_f.reason_code == "configured_exception"

    # Other absent headers remain confirmed
    hsts_f = [f for f in result.findings if "hsts" in f.id][0]
    assert hsts_f.status == FindingStatus.confirmed


def test_duplicate_conflicting_headers_inconclusive():
    headers = [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Content-Type-Options", "sniff"),
    ]
    ctx = make_context(headers)
    result = HeadersCheck().run(ctx)

    xcto_f = [f for f in result.findings if "xcto" in f.id][0]
    assert xcto_f.status == FindingStatus.inconclusive
    assert xcto_f.reason_code == "conflicting_duplicates"


def test_non_200_response_recorded_in_evidence():
    ctx = make_context([], status_code=503)
    result = HeadersCheck().run(ctx)

    for obs in result.observations:
        assert "non_200_response" in obs.evidence.get("status_note", "")


def test_absent_headers_on_redirect_are_inconclusive_not_confirmed():
    """Regression (dicompute baseline bug #2): the transport evaluates redirects
    as-is, so a 301 without security headers used to produce confirmed LOW/MEDIUM
    'header absent' findings even though the final page sets them. Absence on a
    non-final response must now be inconclusive, never confirmed."""
    ctx = make_context([], status_code=301)
    result = HeadersCheck().run(ctx)

    assert len(result.findings) == 5
    for f in result.findings:
        assert f.status == FindingStatus.inconclusive
        assert f.reason_code == "non_200_response"
        assert f.severity is None
    for obs in result.observations:
        assert "non_200_response" in obs.evidence.get("status_note", "")


def test_absent_headers_on_server_error_are_inconclusive_not_confirmed():
    ctx = make_context([], status_code=503)
    result = HeadersCheck().run(ctx)

    for f in result.findings:
        assert f.status == FindingStatus.inconclusive
        assert f.reason_code == "non_200_response"


def test_accepted_absent_still_rejected_on_redirect():
    ctx = make_context([], status_code=302, accepted_absent=["content-security-policy"])
    result = HeadersCheck().run(ctx)

    csp_f = [f for f in result.findings if "csp" in f.id][0]
    assert csp_f.status == FindingStatus.rejected
    assert csp_f.reason_code == "configured_exception"

    # Non-accepted absent headers on the redirect are inconclusive, not confirmed
    hsts_f = [f for f in result.findings if "hsts" in f.id][0]
    assert hsts_f.status == FindingStatus.inconclusive


def test_absent_headers_on_200_still_confirmed():
    """Guard against over-correction: a real 200 page without headers must still
    confirm exactly as before."""
    ctx = make_context([], status_code=200)
    result = HeadersCheck().run(ctx)

    assert len(result.findings) == 5
    for f in result.findings:
        assert f.status == FindingStatus.confirmed
    frame_f = [f for f in result.findings if "frame" in f.id][0]
    assert frame_f.severity == Severity.medium


@pytest.mark.parametrize(
    "csp_val",
    [
        "default-src *",
        "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "default-src 'self'; script-src 'unsafe-eval'",
        "default-src 'self'; script-src data: https:",
    ],
)
def test_weak_csp_values_are_flagged(csp_val: str):
    ctx = make_context([("Content-Security-Policy", csp_val)], status_code=200)
    result = HeadersCheck().run(ctx)
    csp_f = [f for f in result.findings if "csp" in f.id][0]
    assert csp_f.status == FindingStatus.confirmed
    assert csp_f.severity == Severity.low
    assert csp_f.reason_code == "weak_csp"
    csp_obs = [o for o in result.observations if o.kind == "content_security_policy"][0]
    assert csp_obs.evidence.get("weak_directives")


def test_strong_csp_is_rejected():
    ctx = make_context(
        [("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'")],
        status_code=200,
    )
    result = HeadersCheck().run(ctx)
    csp_f = [f for f in result.findings if "csp" in f.id][0]
    assert csp_f.status == FindingStatus.rejected
