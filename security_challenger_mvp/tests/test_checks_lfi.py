"""LFI check tests: file-marker proof, gates, baseline honesty."""

from challenger.checks.base import CheckContext
from challenger.checks.lfi import LFICheck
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
            if needle != "*" and needle in q:
                return resp
        return self.routes.get("*", _resp(b"<html>file browser</html>"))

    def inspect_tls(self, target):
        return None


def _resp(body: bytes, status: int = 200) -> NetworkResponse:
    return NetworkResponse(
        status_code=status,
        headers=[("Content-Type", "text/html")],
        body=body,
        final_url="https://lab.test/",
    )


def _cfg(**kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(lfi=ParamProbeCheckConfig(enabled=True, **kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport, query="file=test") -> CheckContext:
    return CheckContext(
        run_id="test-lfi",
        target=Target("https", "lab.test", 443, "/view", query),
        response=_resp(b"<html>file browser</html>"),
        config=cfg,
        transport=transport,
    )


PASSWD_BODY = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin\n"


def test_disabled_by_default_returns_empty():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"lfi": ParamProbeCheckConfig(enabled=False)})}
    )
    res = LFICheck().run(_ctx(cfg, StubTransport()))
    assert res.findings == [] and res.observations == []


def test_authorization_required_when_not_acknowledged():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = LFICheck().run(_ctx(cfg, StubTransport()))
    assert res.findings[0].reason_code == "authorization_required"
    assert res.findings[0].status == FindingStatus.error


def test_confirmed_on_passwd_marker():
    routes = {"..%2F": _resp(PASSWD_BODY), "../": _resp(PASSWD_BODY)}
    res = LFICheck().run(_ctx(_cfg(), StubTransport(routes)))
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
    assert len(confirmed) == 1
    f = confirmed[0]
    assert f.rule_id == "lfi_file_content_disclosure"
    assert f.severity.value == "high"
    assert f.kill_chain_phase.value == "exploitation_confirmation"
    assert "CWE-22" in f.references
    obs = next(o for o in res.observations if o.kind == "lfi_file_marker_detected")
    assert obs.evidence["target_file"] == "/etc/passwd"
    # File contents must NEVER be in evidence
    assert "daemon" not in str(obs.evidence)
    assert "bin/bash" not in str(obs.evidence)


def test_confirmed_on_windows_marker():
    routes = {"win.ini": _resp(b"[fonts]\n[extensions]\n")}
    res = LFICheck().run(_ctx(_cfg(), StubTransport(routes)))
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
    assert len(confirmed) == 1
    obs = next(o for o in res.observations if o.kind == "lfi_file_marker_detected")
    assert obs.evidence["target_file"] == "win.ini"


def test_rejected_when_no_marker():
    res = LFICheck().run(_ctx(_cfg(), StubTransport({"*": _resp(b"nothing here")})))
    assert res.findings[0].status == FindingStatus.rejected
    assert res.findings[0].severity is None
    assert res.findings[0].reason_code == "no_file_marker_detected"


def test_marker_in_baseline_is_not_proof():
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/view", "file=x"),
        response=_resp(PASSWD_BODY),  # baseline already leaks passwd content
        config=_cfg(),
        transport=StubTransport({"*": _resp(PASSWD_BODY)}),
    )
    res = LFICheck().run(ctx)
    assert res.findings[0].status == FindingStatus.rejected


def test_probe_failure_is_error_finding():
    class FailTransport:
        def request(self, method, target, **kw):
            raise ConnectionError("boom")

        def inspect_tls(self, target):
            return None

    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/view", "file=x"),
        response=_resp(b"baseline"),
        config=_cfg(),
        transport=FailTransport(),
    )
    res = LFICheck().run(ctx)
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "probe_request_failed"


def test_no_parameters_no_work():
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/view", ""),
        response=_resp(b"baseline"),
        config=_cfg(),
        transport=StubTransport(),
    )
    res = LFICheck().run(ctx)
    assert res.findings == [] and res.observations == []
