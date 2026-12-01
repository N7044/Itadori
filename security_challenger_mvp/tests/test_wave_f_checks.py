"""Tests for session_security and idor checks."""

from unittest.mock import MagicMock

from challenger.checks.idor import IDORCheck
from challenger.checks.session_security import (
    SessionSecurityCheck,
    _looks_sequential,
    shannon_entropy_per_char,
)
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
    SessionSecurityConfig,
    ToggleCheckConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, PinnedTransport, Target


def _config(**kwargs) -> AppConfig:
    checks_kwargs = dict(
        headers=HeaderCheckConfig(enabled=False),
        cookies=ToggleCheckConfig(enabled=False),
        cors=ToggleCheckConfig(enabled=False),
        tls_certificate=ToggleCheckConfig(enabled=False),
    )
    checks_kwargs.update(kwargs.pop("checks", {}))
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(**checks_kwargs),
        targets=["https://lab.test/p?id=100"],
        **kwargs,
    )


def _ctx(config, behavior, path="/p", query="id=100", baseline=None):
    from challenger.checks.base import CheckContext

    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.request.side_effect = behavior
    return CheckContext(
        run_id="run-t",
        target=Target(scheme="https", hostname="lab.test", port=443, path=path, query=query),
        response=baseline,
        config=config,
        transport=transport_mock,
    )


def _resp(body: bytes, status: int = 200, headers=None) -> NetworkResponse:
    return NetworkResponse(
        status_code=status, headers=headers or [], body=body, final_url=""
    )


# ------------------------------------------------------------ session_security


def test_entropy_math():
    assert shannon_entropy_per_char("") == 0.0
    assert shannon_entropy_per_char("aaaa") == 0.0
    # 16 distinct chars equally used -> 4 bits/char
    assert shannon_entropy_per_char("0123456789abcdef") == 4.0


def test_sequential_detection():
    assert _looks_sequential(["1001", "1002", "1003"]) is True
    assert _looks_sequential(["a3f9c2d1e8b4", "z9x8w7v6u5t4"]) is False


def test_weak_session_cookie_confirmed():
    headers = [("Set-Cookie", "PHPSESSID=12345; Path=/")]
    config = _config(checks={"session_security": SessionSecurityConfig(enabled=True)})
    ctx = _ctx(config, lambda m, t: _resp(b"ok"), baseline=_resp(b"ok", headers=headers))
    result = SessionSecurityCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.confirmed
    assert result.findings[0].reason_code == "weak_session_identifier"
    ev = result.observations[0].evidence
    assert ev["cookie_name"] == "PHPSESSID"
    # raw value never stored
    assert "12345" not in str(ev)
    assert len(ev["value_sha256"]) == 64


def test_strong_session_cookie_rejected():
    strong = "kX9$mQ2vL8pR4wZ7nB5cT6yU1sD3fG0h"[:32]
    headers = [("Set-Cookie", f"session={strong}; Path=/; Secure; HttpOnly")]
    config = _config(checks={"session_security": SessionSecurityConfig(enabled=True)})
    ctx = _ctx(config, lambda m, t: _resp(b"ok"), baseline=_resp(b"ok", headers=headers))
    result = SessionSecurityCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.rejected


def test_sequential_ids_confirmed_with_sampling():
    samples = iter(["1001", "1002", "1003"])

    def behavior(method, target):
        return _resp(b"ok", headers=[("Set-Cookie", f"sid={next(samples)}; Path=/")])

    config = _config(
        checks={"session_security": SessionSecurityConfig(enabled=True, sample_count=2)}
    )
    baseline = _resp(b"ok", headers=[("Set-Cookie", "sid=1000; Path=/")])
    ctx = _ctx(config, behavior, baseline=baseline)
    result = SessionSecurityCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.confirmed
    assert "predictable sequence" in result.findings[0].rationale


def test_non_session_cookies_ignored():
    headers = [("Set-Cookie", "theme=dark; Path=/")]
    config = _config(checks={"session_security": SessionSecurityConfig(enabled=True)})
    ctx = _ctx(config, lambda m, t: _resp(b"ok"), baseline=_resp(b"ok", headers=headers))
    result = SessionSecurityCheck().run(ctx)
    assert result.findings == []


# ------------------------------------------------------------ idor


def _idor_behavior_vulnerable(method, target):
    import urllib.parse

    obj = urllib.parse.parse_qs(target.query).get("id", ["?"])[0]
    return _resp(f"<html>order details for object {obj} total ${int(obj) * 7}</html>".encode())


def test_idor_unauthenticated_distinct_neighbors_are_candidate():
    config = _config(checks={"idor": ParamProbeCheckConfig(enabled=True)})
    ctx = _ctx(config, _idor_behavior_vulnerable, baseline=_idor_behavior_vulnerable("GET", Target(scheme="https", hostname="lab.test", port=443, path="/p", query="id=100")))
    result = IDORCheck().run(ctx)
    finding = result.findings[0]
    assert finding.status == FindingStatus.candidate
    assert finding.severity is None
    assert finding.reason_code == "idor_public_or_unknown_privacy"
    ev = result.observations[0].evidence
    assert ev["baseline_value"] == "100"
    assert {n["value"] for n in ev["neighbors"]} == {99, 101}


def test_idor_rejected_when_auth_challenged():
    def behavior(method, target):
        return _resp(b"forbidden", status=403)

    config = _config(checks={"idor": ParamProbeCheckConfig(enabled=True)})
    ctx = _ctx(config, behavior, baseline=_resp(b"forbidden", status=403))
    result = IDORCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.rejected
    assert result.observations[0].evidence["auth_challenged"] is True


def test_idor_rejected_when_same_object_served():
    # endpoint ignores the id and always serves the same page
    config = _config(checks={"idor": ParamProbeCheckConfig(enabled=True)})
    ctx = _ctx(config, lambda m, t: _resp(b"<html>same page always</html>"), baseline=_resp(b"<html>same page always</html>"))
    result = IDORCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.rejected
    assert result.observations[0].evidence["distinct_objects"] is False


def test_idor_skips_non_numeric_params():
    config = _config(checks={"idor": ParamProbeCheckConfig(enabled=True)})
    ctx = _ctx(config, lambda m, t: _resp(b"ok"), query="name=abc", baseline=_resp(b"ok"))
    result = IDORCheck().run(ctx)
    assert result.findings == []  # no numeric object reference -> nothing to test


def test_idor_requires_authorization():
    config = _config(checks={"idor": ParamProbeCheckConfig(enabled=True)})
    config = config.model_copy(update={"authorization": type(config.authorization)(acknowledged=False)})
    ctx = _ctx(config, lambda m, t: _resp(b"ok"), baseline=_resp(b"ok"))
    result = IDORCheck().run(ctx)
    assert result.findings[0].reason_code == "authorization_required"
