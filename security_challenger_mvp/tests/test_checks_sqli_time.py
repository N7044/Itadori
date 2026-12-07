"""Time-based blind SQLi tests: reproducible-delay proof, control honesty."""

from challenger.checks.base import CheckContext
from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    SQLiCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target


class TimingStubTransport:
    """Returns responses whose elapsed_ms depends on whether the query
    contains a delay payload (SLEEP / pg_sleep / WAITFOR)."""

    def __init__(self, delay_ms: float = 2500.0, base_ms: float = 50.0, delay_on: bool = True):
        self.delay_ms = delay_ms
        self.base_ms = base_ms
        self.delay_on = delay_on

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        q = target.query or ""
        is_delay = any(k in q for k in ("SLEEP", "pg_sleep", "WAITFOR"))
        elapsed = self.delay_ms if (is_delay and self.delay_on) else self.base_ms
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b"<html>results</html>",
            final_url="https://lab.test/",
            elapsed_ms=elapsed,
        )

    def inspect_tls(self, target):
        return None


def _cfg(**kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(sqli=SQLiCheckConfig(enabled=True, **kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport) -> CheckContext:
    baseline = NetworkResponse(
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=b"<html>results</html>",
        final_url="https://lab.test/",
        elapsed_ms=50.0,
    )
    return CheckContext(
        run_id="test-time",
        target=Target("https", "lab.test", 443, "/items", "id=5"),
        response=baseline,
        config=cfg,
        transport=transport,
    )


def test_timing_mode_off_by_default():
    # timing_probe_enabled defaults False: no time-based findings at all
    res = SQLiErrorBasedCheck().run(_ctx(_cfg(), TimingStubTransport()))
    assert not any(f.rule_id == "sqli_time_based" for f in res.findings)


def test_confirmed_on_reproducible_delay():
    cfg = _cfg(timing_probe_enabled=True)
    res = SQLiErrorBasedCheck().run(_ctx(cfg, TimingStubTransport()))
    tf = next(f for f in res.findings if f.rule_id == "sqli_time_based")
    assert tf.status == FindingStatus.confirmed
    assert tf.severity.value == "high"
    assert tf.reason_code == "sqli_time_differential"
    obs = next(o for o in res.observations if o.kind == "sqli_time_differential")
    assert obs.evidence["db_family"] == "mysql"
    assert obs.evidence["baseline_ms"] == 50.0
    assert len(obs.evidence["delayed_ms"]) == 2
    assert obs.evidence["control_ms"] == 50.0


def test_rejected_when_no_delay():
    cfg = _cfg(timing_probe_enabled=True)
    res = SQLiErrorBasedCheck().run(_ctx(cfg, TimingStubTransport(delay_on=False)))
    tf = next(f for f in res.findings if f.rule_id == "sqli_time_based")
    assert tf.status == FindingStatus.rejected
    assert tf.severity is None


def test_rejected_when_control_also_slow():
    # If EVERY request is slow (network congestion), no honest confirmation.
    cfg = _cfg(timing_probe_enabled=True)
    res = SQLiErrorBasedCheck().run(_ctx(cfg, TimingStubTransport(delay_on=True, base_ms=3000.0)))
    # baseline in ctx is 50ms but transport measures 3000ms for control too
    tf = next(f for f in res.findings if f.rule_id == "sqli_time_based")
    assert tf.status == FindingStatus.rejected


def test_delay_cap_validation():
    import pytest

    with pytest.raises(ValueError, match="timing_delay_seconds"):
        SQLiCheckConfig(enabled=True, timing_probe_enabled=True, timing_delay_seconds=30.0)


def test_confirmed_on_sqlite_randomblob_delay():
    class SQLiteTimingTransport:
        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            q = target.query or ""
            is_delay = "RANDOMBLOB" in q
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=b"<html>results</html>",
                final_url="https://lab.test/",
                elapsed_ms=2500.0 if is_delay else 40.0,
            )

        def inspect_tls(self, target):
            return None

    cfg = _cfg(timing_probe_enabled=True)
    res = SQLiErrorBasedCheck().run(_ctx(cfg, SQLiteTimingTransport()))
    tf = next(f for f in res.findings if f.rule_id == "sqli_time_based")
    assert tf.status == FindingStatus.confirmed
    assert tf.severity.value == "high"
    obs = next(o for o in res.observations if o.kind == "sqli_time_differential")
    assert obs.evidence["db_family"] == "sqlite"
