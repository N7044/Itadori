"""Tests for the refute-vote verification protocol and its check integration."""

from unittest.mock import MagicMock

from challenger.checks.base import CheckContext
from challenger.checks.xss_reflected import XSSReflectedCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    ScopeConfig,
    ToggleCheckConfig,
    VerificationConfig,
    XSSCheckConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.verification import RefuteVerdict, run_refute_votes


def _ctx(behavior) -> CheckContext:
    """behavior: fn(method, target) -> NetworkResponse or raises."""
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        targets=["https://lab.test/p?q=1"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.request.side_effect = behavior
    return CheckContext(
        run_id="run-v",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/p", query="q=1"),
        response=None,
        config=config,
        transport=transport_mock,
    )


def _resp(body: bytes) -> NetworkResponse:
    return NetworkResponse(status_code=200, headers=[], body=body, final_url="")


SIGNAL = "ATTACK-MARKER"


def _signal(resp: NetworkResponse) -> bool:
    return SIGNAL.encode() in resp.body


def test_all_votes_fail_to_reproduce_then_pass():
    # baseline OK; neutralized + canary responses contain no signal
    outcome = run_refute_votes(
        _ctx(lambda m, t: _resp(b"clean page")),
        param="q",
        signal_fn=_signal,
        sleep=lambda s: None,
    )
    assert outcome.verdict is RefuteVerdict.PASS
    assert outcome.target_healthy is True
    assert [v.name for v in outcome.votes] == [
        "baseline_repeat",
        "neutralized_payload",
        "canary",
    ]
    assert not any(v.reproduced_signal for v in outcome.votes)


def test_neutralized_payload_reproduces_signal_then_refuted():
    def behavior(method, target):
        # endpoint reflects whatever is in q, including the neutral value
        if "challenger-neutral" in target.query:
            return _resp(SIGNAL.encode())
        return _resp(b"clean")

    outcome = run_refute_votes(
        _ctx(behavior), param="q", signal_fn=_signal, sleep=lambda s: None
    )
    assert outcome.verdict is RefuteVerdict.REFUTED
    refuting = [v for v in outcome.votes if v.reproduced_signal]
    assert refuting[0].name == "neutralized_payload"


def test_canary_reproduces_signal_then_refuted():
    def behavior(method, target):
        if "challenger-canary-" in target.query:
            return _resp(SIGNAL.encode())
        return _resp(b"clean")

    outcome = run_refute_votes(
        _ctx(behavior), param="q", signal_fn=_signal, sleep=lambda s: None
    )
    assert outcome.verdict is RefuteVerdict.REFUTED
    refuting = [v for v in outcome.votes if v.reproduced_signal]
    assert refuting[0].name == "canary"


def test_target_down_is_inconclusive_with_retry():
    calls = []

    def behavior(method, target):
        calls.append(target)
        raise ConnectionError("down")

    sleeps: list[float] = []
    outcome = run_refute_votes(
        _ctx(behavior),
        param="q",
        signal_fn=_signal,
        retries=2,
        backoff_seconds=0.5,
        sleep=sleeps.append,
    )
    assert outcome.verdict is RefuteVerdict.INCONCLUSIVE
    assert outcome.target_healthy is False
    assert len(calls) == 3  # 1 initial + 2 retries
    assert sleeps == [0.5, 1.0]  # capped exponential backoff
    # no further votes attempted when health is not established
    assert [v.name for v in outcome.votes] == ["baseline_repeat"]


def test_failed_refute_request_does_not_refute_or_pass_silently():
    def behavior(method, target):
        if target.query and "q=1" not in target.query:
            raise ConnectionError("flaky on probes")
        return _resp(b"clean")

    outcome = run_refute_votes(
        _ctx(behavior), param="q", signal_fn=_signal, sleep=lambda s: None
    )
    assert outcome.verdict is RefuteVerdict.PASS
    probe_votes = [v for v in outcome.votes if v.name != "baseline_repeat"]
    assert all("request failed" in v.detail for v in probe_votes)
    assert not any(v.reproduced_signal for v in probe_votes)


# ------------------------------------------------------------- xss integration


def _xss_config(refute_enabled: bool) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            xss=XSSCheckConfig(enabled=True),
        ),
        verification=VerificationConfig(refute_votes_enabled=refute_enabled),
        targets=["https://lab.test/p?q=1"],
    )


def _xss_ctx(config: AppConfig, behavior) -> CheckContext:
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.request.side_effect = behavior
    return CheckContext(
        run_id="run-x",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/p", query="q=1"),
        response=None,
        config=config,
        transport=transport_mock,
    )


def _reflecting_behavior(method, target):
    # reflects the q value into an HTML body (vulnerable endpoint)
    import urllib.parse

    q = urllib.parse.parse_qs(target.query).get("q", [""])[0]
    return NetworkResponse(
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=f"<html><body>{q}</body></html>".encode(),
        final_url="",
    )


def test_xss_confirmed_when_refute_votes_pass():
    ctx = _xss_ctx(_xss_config(refute_enabled=False), _reflecting_behavior)
    result = XSSReflectedCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.confirmed


def test_xss_refuted_when_signal_reproduced_without_payload():
    # A caching layer serves the poisoned attack body to later requests, so the
    # original marker shows up in responses to the neutralized probe — the
    # reflection is not request-scoped, so the protocol must refute it.
    import urllib.parse

    captured = {"marker": None}

    def behavior(method, target):
        q = urllib.parse.parse_qs(target.query).get("q", [""])[0]
        if q.startswith("<challenger-xss-"):
            captured["marker"] = q
            body = f"<html><body>{q}</body></html>"
        elif captured["marker"] and q != "1":
            body = f"<html><body>{captured['marker']}</body></html>"  # poisoned cache
        else:
            body = "<html><body>clean</body></html>"
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=body.encode(),
            final_url="",
        )

    ctx = _xss_ctx(_xss_config(refute_enabled=True), behavior)
    result = XSSReflectedCheck().run(ctx)
    finding = result.findings[0]
    assert finding.status == FindingStatus.rejected
    assert finding.reason_code == "xss_refute_vote_reproduced"
    votes = result.observations[0].evidence["refute_votes"]
    assert any(v["reproduced_signal"] for v in votes)


def test_xss_confirmed_with_refute_when_only_payload_reflects():
    # endpoint reflects the marker but not neutral/canary (e.g. only reflects
    # strings containing '<'): refute passes, confirmation stands
    def behavior(method, target):
        import urllib.parse

        q = urllib.parse.parse_qs(target.query).get("q", [""])[0]
        body = f"<html><body>{q}</body></html>" if "<" in q else "<html><body>clean</body></html>"
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=body.encode(),
            final_url="",
        )

    ctx = _xss_ctx(_xss_config(refute_enabled=True), behavior)
    result = XSSReflectedCheck().run(ctx)
    finding = result.findings[0]
    assert finding.status == FindingStatus.confirmed
    votes = result.observations[0].evidence["refute_votes"]
    assert len(votes) == 3
    assert not any(v["reproduced_signal"] for v in votes)
