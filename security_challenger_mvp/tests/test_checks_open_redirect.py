from unittest.mock import MagicMock
from challenger.checks.base import CheckContext
from challenger.checks.open_redirect import OpenRedirectCheck
from challenger.config import AppConfig, ChecksConfig, OpenRedirectCheckConfig, ScopeConfig
from challenger.models import Confidence, FindingStatus, Severity
from challenger.net.transport import NetworkResponse, PinnedTransport, Target


def make_test_context(response: NetworkResponse, params: list[str] | None = None) -> CheckContext:
    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        checks=ChecksConfig(
            open_redirect=OpenRedirectCheckConfig(
                enabled=True,
                parameters=params or ["next"],
            )
        ),
    )
    transport = MagicMock(spec=PinnedTransport)
    transport.request.return_value = response
    target = Target(scheme="https", hostname="lab.test", port=443, path="/login")
    return CheckContext(
        run_id="run-test",
        target=target,
        response=response,
        config=config,
        transport=transport,
    )


def test_open_redirect_confirmed_vulnerable():
    resp = NetworkResponse(
        status_code=302,
        headers=[("Location", "https://redirect-marker.invalid/")],
        body=b"",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.status == FindingStatus.confirmed
    assert finding.severity == Severity.medium
    assert finding.confidence == Confidence.high
    assert finding.reason_code == "open_redirect_confirmed"
    assert "redirect-marker.invalid" in finding.rationale


def test_open_redirect_rejected_safe_allowlist():
    resp = NetworkResponse(
        status_code=302,
        headers=[("Location", "https://lab.test/dashboard")],
        body=b"",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.status == FindingStatus.rejected
    assert finding.reason_code == "safe_redirect_target"


def test_open_redirect_rejected_relative_only():
    resp = NetworkResponse(
        status_code=302,
        headers=[("Location", "/dashboard?user=1")],
        body=b"",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.status == FindingStatus.rejected
    assert finding.reason_code == "relative_redirect_only"


def test_open_redirect_rejected_substring_trick():
    resp = NetworkResponse(
        status_code=302,
        headers=[("Location", "https://redirect-marker.invalid.evil.test/attack")],
        body=b"",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.status == FindingStatus.rejected
    assert finding.reason_code == "marker_host_not_matched"


def test_open_redirect_inconclusive_missing_location():
    resp = NetworkResponse(
        status_code=302,
        headers=[],
        body=b"",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.status == FindingStatus.inconclusive
    assert finding.reason_code == "missing_location_header"


def test_open_redirect_rejected_no_redirect():
    resp = NetworkResponse(
        status_code=200,
        headers=[],
        body=b"OK",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.status == FindingStatus.rejected
    assert finding.reason_code == "no_redirect_observed"


def test_open_redirect_never_connects_to_marker():
    resp = NetworkResponse(
        status_code=302,
        headers=[("Location", "https://redirect-marker.invalid/")],
        body=b"",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp)
    OpenRedirectCheck().run(ctx)

    # Check that request was sent with follow_redirects=False and target host lab.test
    assert ctx.transport.request.called
    for call in ctx.transport.request.call_args_list:
        method, target = call.args[0], call.args[1]
        kwargs = call.kwargs
        assert target.hostname == "lab.test"
        assert target.hostname != "redirect-marker.invalid"
        assert kwargs.get("follow_redirects") is False


def test_open_redirect_custom_parameters_config():
    resp = NetworkResponse(
        status_code=200,
        headers=[],
        body=b"OK",
        final_url="https://lab.test/login",
    )
    ctx = make_test_context(resp, params=["dest", "goto"])
    result = OpenRedirectCheck().run(ctx)

    assert len(result.findings) == 2
    assert ctx.transport.request.call_count == 2
    queries = [call.args[1].query for call in ctx.transport.request.call_args_list]
    assert any("dest=" in q for q in queries)
    assert any("goto=" in q for q in queries)


def test_open_redirect_bypass_protocol_relative_confirmed():
    import urllib.parse

    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        checks=ChecksConfig(open_redirect=OpenRedirectCheckConfig(enabled=True, parameters=["next"])),
    )
    transport = MagicMock(spec=PinnedTransport)

    def _side_effect(method, target, **kw):
        val = urllib.parse.parse_qs(target.query).get("next", [""])[0]
        if val.startswith("//redirect-marker.invalid"):
            return NetworkResponse(status_code=302, headers=[("Location", val)], body=b"", final_url="")
        return NetworkResponse(status_code=403, headers=[], body=b"Blocked", final_url="")

    transport.request.side_effect = _side_effect
    ctx = CheckContext(
        run_id="run-d1-pr",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/redirect"),
        response=None,
        config=config,
        transport=transport,
    )
    res = OpenRedirectCheck().run(ctx)
    assert res.findings[0].status == FindingStatus.confirmed
    assert res.findings[0].severity == Severity.medium
    assert res.findings[0].reason_code == "open_redirect_confirmed"


def test_open_redirect_bypass_userinfo_and_allowlist_query_confirmed():
    import urllib.parse

    config = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        checks=ChecksConfig(open_redirect=OpenRedirectCheckConfig(enabled=True, parameters=["next"])),
    )
    for mode in ("userinfo", "allowlist_query"):
        transport = MagicMock(spec=PinnedTransport)

        def _side_effect(method, target, _mode=mode, **kw):
            val = urllib.parse.parse_qs(target.query).get("next", [""])[0]
            if _mode == "userinfo" and "lab.test@redirect-marker.invalid" in val:
                return NetworkResponse(status_code=302, headers=[("Location", val)], body=b"", final_url="")
            if _mode == "allowlist_query" and "redirect-marker.invalid" in val and "lab.test" in val and "@" not in val:
                return NetworkResponse(status_code=302, headers=[("Location", val)], body=b"", final_url="")
            return NetworkResponse(status_code=302, headers=[("Location", "https://lab.test/safe")], body=b"", final_url="")

        transport.request.side_effect = _side_effect
        ctx = CheckContext(
            run_id=f"run-d1-{mode}",
            target=Target(scheme="https", hostname="lab.test", port=443, path="/redirect"),
            response=None,
            config=config,
            transport=transport,
        )
        res = OpenRedirectCheck().run(ctx)
        assert res.findings[0].status == FindingStatus.confirmed, f"mode={mode} got {res.findings[0]}"


def test_open_redirect_strict_host_rejects_userinfo_and_query_decoys():
    for bad_loc in (
        "https://redirect-marker.invalid@lab.test/",
        "https://lab.test/?next=https://redirect-marker.invalid/",
        "https://redirect-marker.invalid.lab.test/",
    ):
        resp = NetworkResponse(
            status_code=302,
            headers=[("Location", bad_loc)],
            body=b"",
            final_url="https://lab.test/login",
        )
        ctx = make_test_context(resp)
        res = OpenRedirectCheck().run(ctx)
        assert res.findings[0].status == FindingStatus.rejected, f"bad_loc={bad_loc}"
