from datetime import datetime, timezone
from pathlib import Path
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.ssrf import CallbackListener, SSRFCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
    SSRFCheckConfig,
)
from challenger.models import Confidence, FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("ssrf-pki")
    return PKIFixture(tmp_path)


def test_ssrf_callback_listener_strict_loopback_only():
    """Safety rule: Listener must bind strictly to 127.0.0.1 and reject non-loopback."""
    with CallbackListener(host="127.0.0.1") as listener:
        assert listener.host == "127.0.0.1"
        assert listener.port > 0

    with pytest.raises(ValueError, match="must strictly bind to loopback"):
        CallbackListener(host="0.0.0.0")

    with pytest.raises(ValueError, match="must strictly bind to loopback"):
        CallbackListener(host="192.168.1.100")


def test_ssrf_check_disabled_by_default():
    """Safety rule: SSRF check must be disabled by default."""
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
    )
    assert cfg.checks.ssrf.enabled is False


def test_ssrf_requires_authorization():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=False),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(ssrf=SSRFCheckConfig(enabled=True)),
    )
    ctx = CheckContext(
        run_id="auth-test",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        transport=None,
    )
    res = SSRFCheck().run(ctx)
    assert len(res.findings) == 1
    assert res.findings[0].status == FindingStatus.error


def test_ssrf_vulnerable_fixture_fires_confirmed_high(pki):
    """Vulnerable app makes server-side request to callback -> confirmed High severity."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        ssrf_mode="vulnerable",
        ssrf_param="webhook_url",
    )
    try:
        config = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["lab.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            lab=LabConfig(
                enabled=True,
                allow_loopback=True,
                allowed_hosts=["lab.test"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            checks=ChecksConfig(
                ssrf=SSRFCheckConfig(
                    enabled=True,
                    parameters=["webhook_url"],
                    timeout_seconds=2.0,
                )
            ),
            targets=[f"https://lab.test:{server.port}/"],
        )

        import ssl
        def test_ssl_ctx():
            ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        transport = PinnedTransport(
            config,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
        )

        ctx = CheckContext(
            run_id="ssrf-vuln-run",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )

        res = SSRFCheck().run(ctx)
        assert len(res.findings) == 1
        finding = res.findings[0]

        assert finding.status == FindingStatus.confirmed
        assert finding.severity == Severity.high
        assert finding.confidence == Confidence.high
        assert finding.reason_code == "ssrf_callback_received"
        assert "server-side request to local callback listener" in finding.rationale
        assert finding.rule_id == "ssrf_callback"
        assert "CWE-918" in finding.references

        # Check evidence contains parameter and timestamp, never response body
        assert len(res.observations) == 1
        obs = res.observations[0]
        assert obs.kind == "ssrf_callback_received"
        assert obs.evidence["parameter"] == "webhook_url"
        assert "127.0.0.1" in obs.evidence["callback_url"]
        assert "callback_hit_timestamp" in obs.evidence
        assert "callback_client_ip" in obs.evidence
        assert "response_body" not in obs.evidence
        assert "body" not in obs.evidence
    finally:
        server.close()


def test_ssrf_safe_fixture_does_not_fire_rejected(pki):
    """Safe app ignores URL parameter -> rejected finding."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        ssrf_mode="safe",
        ssrf_param="webhook_url",
    )
    try:
        config = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["lab.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            lab=LabConfig(
                enabled=True,
                allow_loopback=True,
                allowed_hosts=["lab.test"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            checks=ChecksConfig(
                ssrf=SSRFCheckConfig(
                    enabled=True,
                    parameters=["webhook_url"],
                    timeout_seconds=0.5,
                )
            ),
            targets=[f"https://lab.test:{server.port}/"],
        )

        import ssl
        def test_ssl_ctx():
            ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        transport = PinnedTransport(
            config,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
        )

        ctx = CheckContext(
            run_id="ssrf-safe-run",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )

        res = SSRFCheck().run(ctx)
        assert len(res.findings) == 1
        finding = res.findings[0]

        assert finding.status == FindingStatus.rejected
        assert finding.severity is None
        assert finding.reason_code == "no_callback_received"
        assert finding.rationale == "No callback observed for parameter 'webhook_url' within the tested window"
    finally:
        server.close()


def test_ssrf_unsupported_parameter_inconclusive(pki):
    """Target returns 404 indicating parameter/endpoint unsupported -> inconclusive."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        ssrf_mode="unsupported",
        ssrf_param="webhook_url",
    )
    try:
        config = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["lab.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            lab=LabConfig(
                enabled=True,
                allow_loopback=True,
                allowed_hosts=["lab.test"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            checks=ChecksConfig(
                ssrf=SSRFCheckConfig(
                    enabled=True,
                    parameters=["webhook_url"],
                    timeout_seconds=0.5,
                )
            ),
            targets=[f"https://lab.test:{server.port}/"],
        )

        import ssl
        def test_ssl_ctx():
            ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        transport = PinnedTransport(
            config,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
        )

        ctx = CheckContext(
            run_id="ssrf-unsupported-run",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )

        res = SSRFCheck().run(ctx)
        assert len(res.findings) == 1
        finding = res.findings[0]

        assert finding.status == FindingStatus.inconclusive
        assert finding.severity is None
        assert finding.reason_code == "parameter_unsupported"
    finally:
        server.close()


def test_ssrf_remote_ip_target_inconclusive_zero_probes():
    """Honesty rule: Target with non-loopback IP cannot reach loopback listener.

    Must return inconclusive (callback_unreachable_from_target) with ZERO probe requests.
    """
    connect_calls: list[tuple[str, int]] = []

    def observer(ip: str, port: int) -> None:
        connect_calls.append((ip, port))

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["remote.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            ssrf=SSRFCheckConfig(
                enabled=True,
                parameters=["webhook_url", "image_url"],
            )
        ),
        targets=["https://remote.test:443/"],
    )

    transport = PinnedTransport(
        config,
        resolver=FakeResolver({"remote.test": ["93.184.216.34"]}),
        connect_observer=observer,
    )

    ctx = CheckContext(
        run_id="ssrf-remote-run",
        target=Target("https", "remote.test", 443),
        response=None,
        config=config,
        transport=transport,
    )

    res = SSRFCheck().run(ctx)
    assert len(res.findings) == 1
    finding = res.findings[0]

    assert finding.status == FindingStatus.inconclusive
    assert finding.severity is None
    assert finding.reason_code == "callback_unreachable_from_target"
    assert (
        finding.rationale
        == "Callback listener is bound to loopback and cannot be reached by a remote server; SSRF not tested against remote targets."
    )
    # ZERO probe requests sent!
    assert len(connect_calls) == 0
