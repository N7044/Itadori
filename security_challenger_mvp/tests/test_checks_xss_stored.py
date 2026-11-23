from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.xss_reflected import XSSReflectedCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, LabConfig, ScopeConfig, XSSCheckConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_context(server_port: int, ca_path: Path) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        checks=ChecksConfig(
            xss=XSSCheckConfig(
                enabled=True,
                stored_check_enabled=True,
                stored_form_endpoint=f"https://lab.test:{server_port}/comments",
                stored_readback_url=f"https://lab.test:{server_port}/comments",
                stored_param="content",
            ),
        ),
        targets=[f"https://lab.test:{server_port}/"],
    )
    import ssl
    transport = PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(ca_path)),
    )
    return CheckContext(
        run_id="test-stored-xss",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_xss_stored_vulnerable_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, stored_xss_mode="vulnerable")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = XSSReflectedCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "xss_stored_marker_reflected"]
        assert len(confirmed) == 1
        assert confirmed[0].severity in (Severity.high, Severity.medium)
        assert confirmed[0].reason_code == "stored_xss_marker_reflected"
        assert len(res.observations) >= 1
    finally:
        server.close()


def test_xss_stored_safe_escaped_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, stored_xss_mode="safe")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = XSSReflectedCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "xss_stored_marker_reflected"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "stored_xss_not_reflected"
    finally:
        server.close()
