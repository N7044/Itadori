"""XXE check tests: entity resolution proof, gates."""

from challenger.checks.base import CheckContext
from challenger.checks.xxe import XXECheck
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
        self.mode = mode
        self.bodies: list[bytes] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        if method == "POST" and body:
            self.bodies.append(body)
            if self.mode == "file_read":
                if b"<!ENTITY" in body:
                    return _resp(b"<challenger>root:x:0:0:root:/root:/bin/bash\n</challenger>")
                return _resp(b"<challenger>challenger-neutral</challenger>")
            if self.mode == "entity_error":
                if b"<!ENTITY" in body:
                    return _resp(b"XMLSyntaxError: failed to load external entity", 500)
                return _resp(b"<challenger>challenger-neutral</challenger>")
            if self.mode == "generic_error":
                return _resp(b"XMLSyntaxError: DTD declaration is not allowed; entity disabled", 400)
            if self.mode == "always_marker":
                return _resp(b"<challenger>root:x:0:0:root:/root:/bin/bash\n</challenger>")
            return _resp(b"<challenger></challenger>")
        return _resp(b"<html>api</html>")

    def inspect_tls(self, target):
        return None


def _resp(body: bytes, status: int = 200) -> NetworkResponse:
    return NetworkResponse(
        status_code=status,
        headers=[("Content-Type", "application/xml")],
        body=body,
        final_url="https://lab.test/",
    )


def _cfg() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(xxe=ParamProbeCheckConfig(enabled=True)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport) -> CheckContext:
    return CheckContext(
        run_id="test-xxe",
        target=Target("https", "lab.test", 443, "/api/xml", ""),
        response=_resp(b"<html>api</html>"),
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"xxe": ParamProbeCheckConfig(enabled=False)})}
    )
    res = XXECheck().run(_ctx(cfg, StubTransport("file_read")))
    assert res.findings == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = XXECheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].reason_code == "authorization_required"


def test_confirmed_on_file_content():
    res = XXECheck().run(_ctx(_cfg(), StubTransport("file_read")))
    f = next(f for f in res.findings if f.rule_id == "xxe_external_entity")
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "high"
    assert f.kill_chain_phase.value == "exploitation_confirmation"
    assert "CWE-611" in f.references
    # File contents never in evidence
    for o in res.observations:
        assert "bin/bash" not in str(o.evidence)


def test_external_entity_parser_error_alone_is_candidate_not_confirmed():
    res = XXECheck().run(_ctx(_cfg(), StubTransport("entity_error")))
    f = next(f for f in res.findings if f.rule_id == "xxe_external_entity")
    assert f.status == FindingStatus.candidate
    assert f.severity is None
    assert f.reason_code == "xxe_entity_parser_error"


def test_generic_xml_parser_errors_dtd_entity_rejected():
    res = XXECheck().run(_ctx(_cfg(), StubTransport("generic_error")))
    f = next(f for f in res.findings if f.rule_id == "xxe_external_entity")
    assert f.status == FindingStatus.rejected
    assert f.severity is None


def test_xxe_refuted_when_neutral_xml_also_returns_marker():
    res = XXECheck().run(_ctx(_cfg(), StubTransport("always_marker")))
    f = next(f for f in res.findings if f.rule_id == "xxe_external_entity")
    assert f.status == FindingStatus.rejected
    assert f.severity is None


def test_rejected_when_safe():
    res = XXECheck().run(_ctx(_cfg(), StubTransport("safe")))
    f = next(f for f in res.findings if f.rule_id == "xxe_external_entity")
    assert f.status == FindingStatus.rejected


def test_probe_is_readonly_entity_only():
    t = StubTransport("safe")
    XXECheck().run(_ctx(_cfg(), t))
    assert len(t.bodies) == 1
    body = t.bodies[0]
    assert b"file:///etc/passwd" in body
    # No outbound entity URIs, no parameter entities, no expansion bombs
    assert b"http://" not in body and b"https://" not in body
    assert b"%" not in body
