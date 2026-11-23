from datetime import datetime, timezone
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.cookies import CookiesCheck
from challenger.config import AppConfig, ChecksConfig, LabConfig, ScopeConfig
from challenger.models import FindingStatus, Severity
from challenger.net.transport import NetworkResponse, Target


def make_context(cookies: list[str]) -> CheckContext:
    config = AppConfig(
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(),
    )
    headers = [("Set-Cookie", c) for c in cookies]
    response = NetworkResponse(
        status_code=200,
        headers=headers,
        body=b"OK",
        final_url="https://lab.test/",
        body_truncated=False,
    )
    return CheckContext(
        run_id="cookie-test-run",
        target=Target("https", "lab.test", 443),
        response=response,
        config=config,
        now=lambda: datetime(2026, 10, 19, 12, 0, 0, tzinfo=timezone.utc),
    )


def test_cookies_check_no_cookies():
    ctx = make_context([])
    result = CookiesCheck().run(ctx)

    assert len(result.observations) == 1
    assert result.observations[0].kind == "no_cookies_set"
    assert len(result.findings) == 0


def test_cookies_check_mixed_flags_and_session_severity():
    secret_token = "SUPER_SECRET_TOKEN_987654321"
    cookies = [
        f"session_id={secret_token}; Path=/",  # Missing Secure, HttpOnly, SameSite (session name -> Medium)
        "prefs=dark; Secure; SameSite=Lax",  # Missing HttpOnly, non-session -> Low
        "auth_token=xyz; Secure; HttpOnly; SameSite=Strict",  # Compliant
    ]
    ctx = make_context(cookies)
    result = CookiesCheck().run(ctx)

    # 1. Assert SECRET token never appears in any observation evidence
    for obs in result.observations:
        for k, v in obs.evidence.items():
            assert secret_token not in str(v)

    # 2. Assert SECRET token never appears in any finding rationale or predicate
    for f in result.findings:
        assert secret_token not in f.rationale
        assert secret_token not in f.verification_predicate

    # Check session_id missing Secure has Medium severity (because looks_session is True)
    session_sec = [f for f in result.findings if "cookie-0-secure" in f.id][0]
    assert session_sec.status == FindingStatus.confirmed
    assert session_sec.severity == Severity.medium

    # Check prefs missing HttpOnly has Low severity (non-session)
    prefs_http = [f for f in result.findings if "cookie-1-httponly" in f.id][0]
    assert prefs_http.status == FindingStatus.confirmed
    assert prefs_http.severity == Severity.low

    # Check auth_token compliant findings are rejected
    auth_findings = [f for f in result.findings if "cookie-2-" in f.id]
    assert len(auth_findings) == 3
    for f in auth_findings:
        assert f.status == FindingStatus.rejected


def test_malformed_cookie_inconclusive():
    secret_val = "SECRET_MALFORMED_VALUE"
    cookies = [f"malformed_without_equals_{secret_val}"]
    ctx = make_context(cookies)
    result = CookiesCheck().run(ctx)

    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.status == FindingStatus.inconclusive
    assert f.reason_code == "unparseable_cookie"
    assert secret_val not in f.rationale
    assert secret_val not in str(result.observations[0].evidence)


def test_samesite_none_without_secure():
    cookies = ["tracker=abc; SameSite=None"]
    ctx = make_context(cookies)
    result = CookiesCheck().run(ctx)

    same_f = [f for f in result.findings if "samesite" in f.id][0]
    assert same_f.status == FindingStatus.confirmed
    assert same_f.severity == Severity.medium
