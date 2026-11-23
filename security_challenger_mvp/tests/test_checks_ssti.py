"""SSTI check tests: arithmetic-evaluation proof, gates, engine hints."""

from challenger.checks.base import CheckContext
from challenger.checks.ssti import SSTICheck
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
    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        q = target.query or ""
        self.calls.append(q)
        for needle, resp in self.routes.items():
            if needle in q:
                return resp
        return self.routes.get("*", _resp(b"<html>search results</html>"))

    def inspect_tls(self, target):
        return None


def _resp(body: bytes, status: int = 200) -> NetworkResponse:
    return NetworkResponse(
        status_code=status,
        headers=[("Content-Type", "text/html")],
        body=body,
        final_url="https://lab.test/",
    )


def _cfg(**ssti_kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(ssti=ParamProbeCheckConfig(enabled=True, **ssti_kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport, query="q=test") -> CheckContext:
    return CheckContext(
        run_id="test-ssti",
        target=Target("https", "lab.test", 443, "/search", query),
        response=_resp(b"<html>search results</html>"),
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default_returns_empty():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"ssti": ParamProbeCheckConfig(enabled=False)})}
    )
    res = SSTICheck().run(_ctx(cfg, StubTransport()))
    assert res.findings == [] and res.observations == []


def test_authorization_required_when_not_acknowledged():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = SSTICheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "authorization_required"


def test_transport_unavailable_is_error():
    cfg = _cfg()
    ctx = _ctx(cfg, None)
    ctx = CheckContext(
        run_id=ctx.run_id, target=ctx.target, response=ctx.response,
        config=ctx.config, transport=None,
    )
    res = SSTICheck().run(ctx)
    assert res.findings[0].reason_code == "transport_unavailable"


def test_confirmed_on_arithmetic_evaluation():
    routes = {
        # Jinja/Twig-style probes evaluated: both distinct arithmetic pairs
        "%7B%7B97%2A89%7D%7D": _resp(b"<html>results for 8633</html>"),
        "%7B%7B71%2A83%7D%7D": _resp(b"<html>computed 5893</html>"),
        "*": _resp(b"<html>results for {{97*89}}</html>"),
    }
    res = SSTICheck().run(_ctx(_cfg(), StubTransport(routes)))
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
    assert len(confirmed) == 1
    f = confirmed[0]
    assert f.rule_id == "ssti_arithmetic_evaluation"
    assert f.severity.value == "high"
    assert f.kill_chain_phase.value == "exploitation_confirmation"
    assert "CWE-1336" in f.references
    obs = next(o for o in res.observations if o.kind == "ssti_arithmetic_evaluated")
    assert obs.evidence["parameter"] == "q"
    assert obs.evidence["syntax_family"] == "double_brace"
    assert obs.evidence["expected_results"] == ["8633", "5893"]
    # Raw response body must NOT be in evidence
    assert "results for" not in str(obs.evidence)


def test_single_pair_collision_is_rejected():
    # Random page content can contain ONE expected number; without the second
    # distinct pair also evaluating, there is no confirmation.
    routes = {
        "%7B%7B97%2A89%7D%7D": _resp(b"<html>random coordinate 8633</html>"),
        "*": _resp(b"<html>clean</html>"),
    }
    res = SSTICheck().run(_ctx(_cfg(), StubTransport(routes)))
    assert res.findings[0].status == FindingStatus.rejected
    assert res.findings[0].reason_code == "no_template_evaluation"


def test_embedded_number_in_float_is_not_a_match():
    # "0.8633" (random SVG coordinate style) must NOT count as evaluation.
    routes = {
        "%7B%7B97%2A89%7D%7D": _resp(b"<svg><circle cx='0.8633'/></svg>"),
        "%7B%7B71%2A83%7D%7D": _resp(b"<svg><circle cy='0.5893'/></svg>"),
        "*": _resp(b"<svg></svg>"),
    }
    res = SSTICheck().run(_ctx(_cfg(), StubTransport(routes)))
    assert res.findings[0].status == FindingStatus.rejected


def test_engine_hint_jinja_style():
    routes = {
        "%7B%7B97%2A89%7D%7D": _resp(b"8633"),
        "%7B%7B71%2A83%7D%7D": _resp(b"5893"),
        "%7B%7B7%2A%277%27%7D%7D": _resp(b"7777777"),  # {{7*'7'}} -> Jinja2 behavior
        "*": _resp(b"nothing"),
    }
    res = SSTICheck().run(_ctx(_cfg(), StubTransport(routes)))
    obs = next(o for o in res.observations if o.kind == "ssti_arithmetic_evaluated")
    assert obs.evidence["engine_hint"] == "jinja2_style"


def test_rejected_when_no_evaluation():
    # Payload reflected literally everywhere: no evaluation
    routes = {"*": _resp(b"<html>results for {{97*89}}</html>")}
    res = SSTICheck().run(_ctx(_cfg(), StubTransport(routes)))
    assert res.findings[0].status == FindingStatus.rejected
    assert res.findings[0].reason_code == "no_template_evaluation"
    assert res.findings[0].severity is None


def test_baseline_containing_result_forces_honest_reject():
    # '8633' appears in baseline -> arithmetic proof is impossible, must not confirm
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/s", "q=x"),
        response=_resp(b"<html>page 8633 of results</html>"),
        config=_cfg(),
        transport=StubTransport({"*": _resp(b"8633 {{97*89}} 5893")}),
    )
    res = SSTICheck().run(ctx)
    assert res.findings[0].status == FindingStatus.rejected


def test_probe_failure_is_error_finding():
    class FailTransport:
        def request(self, method, target, **kw):
            raise ConnectionError("boom")

        def inspect_tls(self, target):
            return None

    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/s", "q=x"),
        response=_resp(b"baseline"),
        config=_cfg(),
        transport=FailTransport(),
    )
    res = SSTICheck().run(ctx)
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "probe_request_failed"


def test_config_parameters_add_candidates():
    routes = {"*": _resp(b"literal reflection")}
    t = StubTransport(routes)
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/s", ""),  # no query params
        response=_resp(b"baseline"),
        config=_cfg(parameters=["name", "q"]),
        transport=t,
    )
    res = SSTICheck().run(ctx)
    params_tested = {f.stable_key for f in res.findings}
    assert params_tested == {"ssti_name", "ssti_q"}
