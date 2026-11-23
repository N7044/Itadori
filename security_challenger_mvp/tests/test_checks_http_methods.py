from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.http_methods import HTTPMethodsCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, HTTPMethodsConfig, LabConfig, ScopeConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus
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
            http_methods=HTTPMethodsConfig(enabled=True),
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
        run_id="test-http-methods",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_http_methods_trace_allowed_returns_confirmed(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], http_methods_mode="trace_allowed")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path)
        res = HTTPMethodsCheck().run(ctx)
        findings = {f.rule_id: f for f in res.findings}

        assert "http_method_trace_allowed" in findings
        f = findings["http_method_trace_allowed"]
        assert f.status == FindingStatus.confirmed
        assert f.severity.value == "medium"
        assert f.reason_code == "trace_method_allowed"
    finally:
        srv.close()


def test_http_methods_unsafe_write_returns_confirmed(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], http_methods_mode="unsafe_write")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path)
        res = HTTPMethodsCheck().run(ctx)
        findings = {f.rule_id: f for f in res.findings}

        assert "http_method_unsafe_unauthenticated" in findings
        f = findings["http_method_unsafe_unauthenticated"]
        assert f.status == FindingStatus.confirmed
        assert f.severity.value == "medium"
        assert f.reason_code == "unsafe_methods_unauthenticated"
    finally:
        srv.close()


def test_http_methods_safe_returns_rejected(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], http_methods_mode="safe")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path)
        res = HTTPMethodsCheck().run(ctx)
        findings = {f.rule_id: f for f in res.findings}

        assert findings["http_method_trace_allowed"].status == FindingStatus.rejected
        assert findings["http_method_unsafe_unauthenticated"].status == FindingStatus.rejected
    finally:
        srv.close()
