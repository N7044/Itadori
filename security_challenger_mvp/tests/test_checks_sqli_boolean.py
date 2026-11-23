from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, LabConfig, ScopeConfig, SQLiCheckConfig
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
            sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"]),
        ),
        targets=[f"https://lab.test:{server_port}/user?id=10"],
    )
    import ssl
    transport = PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(ca_path)),
    )
    return CheckContext(
        run_id="test-bool-sqli",
        target=Target("https", "lab.test", server_port, "/user", "id=10"),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_sqli_boolean_differential_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_boolean_mode="differential")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = SQLiErrorBasedCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "sqli_boolean_differential"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.medium
        assert confirmed[0].reason_code == "boolean_differential_response"
        assert len(res.observations) >= 1
    finally:
        server.close()


def test_sqli_boolean_safe_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_boolean_mode="safe")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = SQLiErrorBasedCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "sqli_boolean_differential"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "no_boolean_differential"
    finally:
        server.close()
