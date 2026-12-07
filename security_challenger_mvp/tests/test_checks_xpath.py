"""XPath injection tests: error signature, boolean differential, gates."""

from challenger.checks.base import CheckContext
from challenger.checks.xpath_injection import XPathInjectionCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

BASE_BODY = b"<html><user><name>alice</name></user></html>"


class StubTransport:
    def __init__(self, mode: str = "safe"):
        # mode: "safe" | "error" | "boolean"
        self.mode = mode

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        q = target.query or ""
        if self.mode == "error" and q.endswith("%27"):
            return _resp(b"XPathException: Invalid expression near '''", 500)
        if self.mode == "generic_error" and q.endswith("%27"):
            return _resp(b"ValidationError: invalid expression syntax", 400)
        if self.mode == "always_error":
            if "alice" not in q:
                return _resp(b"XPathException: evaluation failed", 500)
            return _resp(BASE_BODY, 200)
        if self.mode == "boolean":
            if "%27+or+%271%27%3D%271" in q:
                return _resp(BASE_BODY, 200)  # true probe matches baseline
            if "%27+or+%271%27%3D%272" in q:
                return _resp(b"<html></html>", 200)  # false probe: empty
        return _resp(BASE_BODY, 200)

    def inspect_tls(self, target):
        return None


def _resp(body: bytes, status: int) -> NetworkResponse:
    return NetworkResponse(
        status_code=status,
        headers=[("Content-Type", "text/html")],
        body=body,
        final_url="https://lab.test/",
    )


def _cfg() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(xpath_injection=ParamProbeCheckConfig(enabled=True)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport) -> CheckContext:
    return CheckContext(
        run_id="test-xpath",
        target=Target("https", "lab.test", 443, "/user", "name=alice"),
        response=_resp(BASE_BODY, 200),
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"xpath_injection": ParamProbeCheckConfig(enabled=False)})}
    )
    res = XPathInjectionCheck().run(_ctx(cfg, StubTransport("error")))
    assert res.findings == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = XPathInjectionCheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].reason_code == "authorization_required"


def test_parser_error_alone_is_candidate_not_confirmed():
    res = XPathInjectionCheck().run(_ctx(_cfg(), StubTransport("error")))
    f = next(f for f in res.findings if f.rule_id == "xpath_error_injection")
    assert f.status == FindingStatus.candidate
    assert f.severity is None
    assert f.reason_code == "xpath_error_signature"
    assert "CWE-643" in f.references


def test_generic_invalid_expression_is_rejected():
    res = XPathInjectionCheck().run(_ctx(_cfg(), StubTransport("generic_error")))
    f = next(f for f in res.findings if f.rule_id == "xpath_error_injection")
    assert f.status == FindingStatus.rejected
    assert f.severity is None


def test_xpath_refute_gate_downgrades_when_neutral_triggers_error():
    res = XPathInjectionCheck().run(_ctx(_cfg(), StubTransport("always_error")))
    f = next(f for f in res.findings if f.rule_id == "xpath_error_injection")
    assert f.status == FindingStatus.rejected
    assert f.severity is None


def test_confirmed_on_boolean_differential():
    res = XPathInjectionCheck().run(_ctx(_cfg(), StubTransport("boolean")))
    f = next(f for f in res.findings if f.rule_id == "xpath_error_injection")
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "medium"
    assert f.reason_code == "xpath_boolean_differential"


def test_rejected_when_safe():
    res = XPathInjectionCheck().run(_ctx(_cfg(), StubTransport("safe")))
    f = next(f for f in res.findings if f.rule_id == "xpath_error_injection")
    assert f.status == FindingStatus.rejected
    assert f.severity is None


def test_probe_failure_is_error():
    class FailTransport:
        def request(self, method, target, **kw):
            raise ConnectionError("boom")

        def inspect_tls(self, target):
            return None

    res = XPathInjectionCheck().run(_ctx(_cfg(), FailTransport()))
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "probe_request_failed"
