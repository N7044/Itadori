"""CRLF injection check tests: header-split proof, gates, honesty."""

import re

from challenger.checks.base import CheckContext
from challenger.checks.crlf_injection import CRLFInjectionCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target


class StubTransport:
    """Splits headers when the query contains an encoded CRLF marker."""

    def __init__(self, vulnerable: bool = True):
        self.vulnerable = vulnerable

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        q = target.query or ""
        hdrs = [("Content-Type", "text/html")]
        if self.vulnerable:
            m = re.search(r"%0[dD]%0[aA]X-Challenger-CRLF: ([0-9a-f]+)", q)
            if m:
                # Simulated unsanitized reflection: value lands in a header
                hdrs.append(("X-Challenger-CRLF", m.group(1)))
        return NetworkResponse(
            status_code=200,
            headers=hdrs,
            body=b"<html>redirecting</html>",
            final_url="https://lab.test/",
        )

    def inspect_tls(self, target):
        return None


def _cfg(**kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(crlf_injection=ParamProbeCheckConfig(enabled=True, **kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport, query="next=/home") -> CheckContext:
    return CheckContext(
        run_id="test-crlf",
        target=Target("https", "lab.test", 443, "/r", query),
        response=NetworkResponse(
            status_code=302,
            headers=[("Location", "/home"), ("Content-Type", "text/html")],
            body=b"",
            final_url="https://lab.test/r",
        ),
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default_returns_empty():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"crlf_injection": ParamProbeCheckConfig(enabled=False)})}
    )
    res = CRLFInjectionCheck().run(_ctx(cfg, StubTransport()))
    assert res.findings == [] and res.observations == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = CRLFInjectionCheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].reason_code == "authorization_required"


def test_confirmed_on_header_split():
    res = CRLFInjectionCheck().run(_ctx(_cfg(), StubTransport(vulnerable=True)))
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
    assert len(confirmed) == 1
    f = confirmed[0]
    assert f.rule_id == "crlf_header_injection"
    assert f.severity.value == "medium"
    assert f.kill_chain_phase.value == "exploitation_confirmation"
    assert "CWE-113" in f.references
    obs = next(o for o in res.observations if o.kind == "crlf_header_injected")
    assert obs.evidence["parameter"] == "next"
    assert obs.evidence["payload_family"] == "encoded_crlf"


def test_rejected_when_headers_sanitized():
    res = CRLFInjectionCheck().run(_ctx(_cfg(), StubTransport(vulnerable=False)))
    assert res.findings[0].status == FindingStatus.rejected
    assert res.findings[0].reason_code == "no_crlf_injection"


def test_probe_failure_is_error():
    class FailTransport:
        def request(self, method, target, **kw):
            raise ConnectionError("boom")

        def inspect_tls(self, target):
            return None

    res = CRLFInjectionCheck().run(_ctx(_cfg(), FailTransport()))
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "probe_request_failed"


def test_no_parameters_no_work():
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/r", ""),
        response=None,
        config=_cfg(),
        transport=StubTransport(),
    )
    res = CRLFInjectionCheck().run(ctx)
    assert res.findings == [] and res.observations == []
