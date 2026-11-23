from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.graphql_introspection import GraphQLIntrospectionCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, GraphQLIntrospectionConfig, LabConfig, ScopeConfig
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
            graphql_introspection=GraphQLIntrospectionConfig(enabled=True),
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
        run_id="test-graphql",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_graphql_introspection_enabled_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, graphql_mode="enabled")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = GraphQLIntrospectionCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "graphql_introspection_enabled"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.medium
        assert confirmed[0].reason_code == "introspection_enabled"
        assert len(res.observations) >= 1
    finally:
        server.close()


def test_graphql_introspection_disabled_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, graphql_mode="disabled")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = GraphQLIntrospectionCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "graphql_introspection_enabled"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "introspection_disabled"
    finally:
        server.close()


def test_graphql_endpoint_not_found_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, response_status=404)
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = GraphQLIntrospectionCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "graphql_introspection_enabled"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "endpoint_not_found"
    finally:
        server.close()
