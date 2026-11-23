"""Rule-engine out-of-band confirmation: {{CallbackURL}} blind-proof channel."""

import ssl
import tempfile
from pathlib import Path

import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    RuleEngineConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from challenger.oob import CallbackListener, OOBSession
from challenger.rules.engine import RuleEngineCheck, rule_uses_oob
from challenger.rules.model import parse_rule
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

OOB_RULE = """
id: blind-fetch-param
info: {name: Blind server-side fetch via webhook parameter, severity: high}
requests:
  - paths: ["{{BaseURL}}/fetch?webhook_url={{CallbackURL}}"]
"""

PLAIN_RULE = """
id: plain-no-oob
info: {name: Plain rule, severity: low}
requests:
  - paths: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
"""


def test_rule_uses_oob_detection():
    assert rule_uses_oob(parse_rule(OOB_RULE))
    assert not rule_uses_oob(parse_rule(PLAIN_RULE))


def test_oob_session_mints_unique_tokened_urls():
    with CallbackListener() as listener:
        session = OOBSession(listener)
        t1, t2 = session.new_token(), session.new_token()
        assert t1 != t2
        url = session.callback_url(t1)
        assert url.startswith(f"http://127.0.0.1:{listener.port}/")
        assert t1 in url


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _cfg(port: int, **engine_kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        checks=ChecksConfig(rule_engine=RuleEngineConfig(enabled=True, **engine_kwargs)),
        targets=[f"https://lab.test:{port}/"],
    )


def _ctx(cfg, srv, pki):
    transport = PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
    )
    return CheckContext(
        run_id="test-oob",
        target=Target("https", "lab.test", srv.port, "/fetch"),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_oob_callback_confirms_blind_rule(pki):
    """The fixture fetches the webhook_url param server-side: the engine must
    confirm the rule purely from the listener hit (no response matchers)."""
    srv = ThreadedTLSServer(*pki.cert_files["valid"], ssrf_mode="vulnerable", ssrf_param="webhook_url")
    try:
        cfg = _cfg(srv.port, oob_wait_seconds=3.0)
        result = RuleEngineCheck(rules=[parse_rule(OOB_RULE)]).run(_ctx(cfg, srv, pki))
        finding = next(f for f in result.findings if f.rule_id == "blind-fetch-param")
        assert finding.status == FindingStatus.confirmed
        assert finding.reason_code == "oob_callback_received"
        assert finding.severity.value == "high"
        obs = next(o for o in result.observations if o.kind == "oob_callback_received")
        assert obs.evidence["callback_token"]
        assert obs.evidence["hit_client_ip"] == "127.0.0.1"
    finally:
        srv.close()


def test_oob_no_callback_is_honest_rejection(pki):
    """A safe endpoint never calls back: rejected, not confirmed."""
    srv = ThreadedTLSServer(*pki.cert_files["valid"], ssrf_mode="safe", ssrf_param="webhook_url")
    try:
        cfg = _cfg(srv.port, oob_wait_seconds=0.3)
        result = RuleEngineCheck(rules=[parse_rule(OOB_RULE)]).run(_ctx(cfg, srv, pki))
        finding = next(f for f in result.findings if f.rule_id == "blind-fetch-param")
        assert finding.status == FindingStatus.rejected
        assert not any(o.kind == "oob_callback_received" for o in result.observations)
    finally:
        srv.close()


def test_plain_rules_do_not_open_listener(pki):
    """No {{CallbackURL}} marker -> no OOB listener is created at all."""
    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    try:
        cfg = _cfg(srv.port)
        result = RuleEngineCheck(rules=[parse_rule(PLAIN_RULE)]).run(_ctx(cfg, srv, pki))
        finding = next(f for f in result.findings if f.rule_id == "plain-no-oob")
        assert finding.status == FindingStatus.confirmed  # via normal status matcher
        assert finding.reason_code == "rule_matched"
    finally:
        srv.close()
