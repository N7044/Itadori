"""CMDI check tests: reproducible delay proof, safety of payloads."""

from challenger.checks.base import CheckContext
from challenger.checks.cmdi import CommandInjectionCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

_DELAY_MARKERS = ("sleep", "ping+-n")


class TimingStubTransport:
    def __init__(self, vulnerable: bool = True, base_ms: float = 40.0):
        self.vulnerable = vulnerable
        self.base_ms = base_ms
        self.queries: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        q = target.query or ""
        self.queries.append(q)
        is_delay = any(m in q for m in _DELAY_MARKERS)
        elapsed = 2500.0 if (is_delay and self.vulnerable) else self.base_ms
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b"<html>ping result</html>",
            final_url="https://lab.test/",
            elapsed_ms=elapsed,
        )

    def inspect_tls(self, target):
        return None


def _cfg(**kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(cmdi=ParamProbeCheckConfig(enabled=True, **kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport, with_baseline_timing: bool = True) -> CheckContext:
    return CheckContext(
        run_id="test-cmdi",
        target=Target("https", "lab.test", 443, "/ping", "host=127.0.0.1"),
        response=NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b"<html>ping result</html>",
            final_url="https://lab.test/",
            elapsed_ms=40.0 if with_baseline_timing else None,
        ),
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"cmdi": ParamProbeCheckConfig(enabled=False)})}
    )
    res = CommandInjectionCheck().run(_ctx(cfg, TimingStubTransport()))
    assert res.findings == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = CommandInjectionCheck().run(_ctx(cfg, TimingStubTransport()))
    assert res.findings[0].reason_code == "authorization_required"


def test_confirmed_on_reproducible_delay():
    res = CommandInjectionCheck().run(_ctx(_cfg(), TimingStubTransport(vulnerable=True)))
    f = next(f for f in res.findings if f.rule_id == "cmdi_time_based")
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "high"
    assert f.kill_chain_phase.value == "exploitation_confirmation"
    assert "CWE-78" in f.references
    obs = next(o for o in res.observations if o.kind == "cmdi_time_differential")
    assert obs.evidence["payload_family"] == "posix_semicolon"
    assert len(obs.evidence["delayed_ms"]) == 2


def test_rejected_when_no_delay():
    res = CommandInjectionCheck().run(_ctx(_cfg(), TimingStubTransport(vulnerable=False)))
    f = next(f for f in res.findings if f.rule_id == "cmdi_time_based")
    assert f.status == FindingStatus.rejected


def test_windows_only_delay_is_inconclusive_not_confirmed():
    """The xdcrpc false-positive shape: only the windows_ping family shows a
    differential. POSIX sleep stays at baseline, so this must NOT confirm."""

    class WindowsOnlyTransport(TimingStubTransport):
        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            q = target.query or ""
            self.queries.append(q)
            elapsed = 2500.0 if "ping+-n" in q else self.base_ms
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=b"<html>ping result</html>",
                final_url="https://lab.test/",
                elapsed_ms=elapsed,
            )

    res = CommandInjectionCheck().run(_ctx(_cfg(), WindowsOnlyTransport(vulnerable=True)))
    f = next(f for f in res.findings if f.rule_id == "cmdi_time_based")
    assert f.status == FindingStatus.inconclusive
    assert f.reason_code == "windows_family_uncorroborated"
    assert f.severity is None
    obs = next(o for o in res.observations if o.kind == "cmdi_windows_family_only")
    assert obs.evidence["payload_family"] == "windows_ping"


def test_payloads_are_benign_delays_only():
    t = TimingStubTransport(vulnerable=False)
    CommandInjectionCheck().run(_ctx(_cfg(), t))
    import urllib.parse

    decoded = " ".join(urllib.parse.unquote_plus(q) for q in t.queries)
    # Only sleep / ping delay commands; nothing destructive or exfiltrating
    for banned in ("rm ", "cat ", "curl", "wget", "id;", "whoami", "ls ", "nc ", "powershell"):
        assert banned not in decoded, banned
