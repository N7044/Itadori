"""NoSQLi check tests: operator bypass, driver error, gates."""

from challenger.checks.base import CheckContext
from challenger.checks.nosqli import NoSQLiCheck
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
        # mode: "safe" | "bypass" | "driver_error"
        self.mode = mode

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        q = target.query or ""
        if self.mode == "bypass" and "[$ne]=" in q:
            return _resp(b'{"user":"admin"}', 200)
        if self.mode == "driver_error" and q.endswith("%27") or (self.mode == "driver_error" and "%27" in q):
            return _resp(b"MongoError: unknown operator", 500)
        return _resp(b'{"error":"unauthorized"}', 401)

    def inspect_tls(self, target):
        return None


def _resp(body: bytes, status: int) -> NetworkResponse:
    return NetworkResponse(
        status_code=status,
        headers=[("Content-Type", "application/json")],
        body=body,
        final_url="https://lab.test/",
    )


def _cfg(**kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(nosqli=ParamProbeCheckConfig(enabled=True, **kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport, query="user=guest") -> CheckContext:
    return CheckContext(
        run_id="test-nosqli",
        target=Target("https", "lab.test", 443, "/api/login", query),
        response=_resp(b'{"error":"unauthorized"}', 401),
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"nosqli": ParamProbeCheckConfig(enabled=False)})}
    )
    res = NoSQLiCheck().run(_ctx(cfg, StubTransport("bypass")))
    assert res.findings == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = NoSQLiCheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].reason_code == "authorization_required"


def test_operator_bypass_confirmed():
    res = NoSQLiCheck().run(_ctx(_cfg(), StubTransport("bypass")))
    f = next(f for f in res.findings if f.rule_id == "nosql_operator_injection")
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "high"
    assert f.reason_code == "nosql_operator_bypass"
    obs = next(o for o in res.observations if o.kind == "nosqli_probe_result")
    assert obs.evidence["baseline_status"] == 401
    assert obs.evidence["operator_status"] == 200
    assert "CWE-943" in f.references


def test_driver_error_confirmed():
    res = NoSQLiCheck().run(_ctx(_cfg(), StubTransport("driver_error")))
    f = next(f for f in res.findings if f.rule_id == "nosql_operator_injection")
    assert f.status == FindingStatus.confirmed
    assert f.reason_code == "nosql_driver_error"
    obs = next(o for o in res.observations if o.kind == "nosqli_probe_result")
    assert obs.evidence["matched_signature"] == "mongoerror"


def test_rejected_when_safe():
    res = NoSQLiCheck().run(_ctx(_cfg(), StubTransport("safe")))
    f = next(f for f in res.findings if f.rule_id == "nosql_operator_injection")
    assert f.status == FindingStatus.rejected
    assert f.severity is None


def test_operator_probe_skipped_when_baseline_not_auth_failure():
    # baseline 200 -> operator bypass technique not applicable; only error probe runs
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/api/items", "q=x"),
        response=_resp(b'{"items":[]}', 200),
        config=_cfg(),
        transport=StubTransport("bypass"),
    )
    res = NoSQLiCheck().run(ctx)
    f = next(f for f in res.findings if f.rule_id == "nosql_operator_injection")
    assert f.status == FindingStatus.rejected
    assert f.reason_code == "no_nosql_evidence"
