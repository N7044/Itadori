"""Host header injection tests: reflection channels, gates."""

from challenger.checks.base import CheckContext
from challenger.checks.host_header_injection import HostHeaderInjectionCheck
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
    def __init__(self, mode: str = "safe"):
        # mode: "safe" | "location" | "body" | "bare_body" | "bare_header"
        self.mode = mode
        self.seen_hosts: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        hdrs = dict(headers or [])
        marker = hdrs.get("Host") or hdrs.get("X-Forwarded-Host")
        if marker:
            self.seen_hosts.append(marker)
        if self.mode == "location" and marker:
            return NetworkResponse(
                status_code=302,
                headers=[("Location", f"https://{marker}/reset")],
                body=b"",
                final_url="https://lab.test/",
            )
        if self.mode == "body" and marker:
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=f'<html><a href="https://{marker}/login">login</a></html>'.encode(),
                final_url="https://lab.test/",
            )
        if self.mode == "bare_body" and marker:
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/plain")],
                body=f"Debug: received host header {marker}".encode(),
                final_url="https://lab.test/",
            )
        if self.mode == "bare_header" and marker:
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html"), ("X-Echo-Host", marker)],
                body=b"<html>ok</html>",
                final_url="https://lab.test/",
            )
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b"<html>home</html>",
            final_url="https://lab.test/",
        )

    def inspect_tls(self, target):
        return None


def _cfg() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(host_header_injection=ParamProbeCheckConfig(enabled=True)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport) -> CheckContext:
    return CheckContext(
        run_id="test-hosthdr",
        target=Target("https", "lab.test", 443, "/", ""),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"host_header_injection": ParamProbeCheckConfig(enabled=False)})}
    )
    res = HostHeaderInjectionCheck().run(_ctx(cfg, StubTransport("body")))
    assert res.findings == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = HostHeaderInjectionCheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].reason_code == "authorization_required"


def test_confirmed_via_location_header():
    res = HostHeaderInjectionCheck().run(_ctx(_cfg(), StubTransport("location")))
    f = next(f for f in res.findings if f.rule_id == "host_header_injection")
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "medium"
    assert f.kill_chain_phase.value == "delivery"
    obs = next(o for o in res.observations if o.kind == "host_header_reflected")
    assert obs.evidence["reflection_channel"] == "response_header:location"
    assert obs.evidence["marker_host"].endswith(".invalid")


def test_confirmed_via_body_url():
    res = HostHeaderInjectionCheck().run(_ctx(_cfg(), StubTransport("body")))
    f = next(f for f in res.findings if f.rule_id == "host_header_injection")
    assert f.status == FindingStatus.confirmed
    obs = next(o for o in res.observations if o.kind == "host_header_reflected")
    assert obs.evidence["reflection_channel"] == "body_absolute_url"


def test_rejected_when_not_reflected():
    res = HostHeaderInjectionCheck().run(_ctx(_cfg(), StubTransport("safe")))
    f = next(f for f in res.findings if f.rule_id == "host_header_injection")
    assert f.status == FindingStatus.rejected


def test_both_variants_probed():
    t = StubTransport("safe")
    HostHeaderInjectionCheck().run(_ctx(_cfg(), t))
    assert len(t.seen_hosts) == 2  # Host + X-Forwarded-Host


def test_bare_body_reflection_is_candidate_not_confirmed():
    res = HostHeaderInjectionCheck().run(_ctx(_cfg(), StubTransport("bare_body")))
    f = next(f for f in res.findings if f.rule_id == "host_header_injection")
    assert f.status == FindingStatus.candidate
    assert f.severity is None
    assert f.reason_code == "host_header_bare_reflection"


def test_bare_non_location_header_reflection_is_candidate_not_confirmed():
    res = HostHeaderInjectionCheck().run(_ctx(_cfg(), StubTransport("bare_header")))
    f = next(f for f in res.findings if f.rule_id == "host_header_injection")
    assert f.status == FindingStatus.candidate
    assert f.severity is None
    assert f.reason_code == "host_header_bare_reflection"
