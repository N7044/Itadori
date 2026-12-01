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


def test_default_graphql_paths_include_common_variants():
    from challenger.config import DEFAULT_GRAPHQL_PATHS

    for p in ("/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql", "/gql", "/query"):
        assert p in DEFAULT_GRAPHQL_PATHS


def test_graphql_introspection_runs_once_per_origin_in_runner(monkeypatch):
    from unittest.mock import MagicMock
    from challenger.audit import AuditLog
    from challenger.config import ToggleCheckConfig
    from challenger.net.transport import NetworkResponse
    from challenger.runner import run_scan

    calls = 0

    def _spy_run(self, ctx):
        nonlocal calls
        calls += 1
        from challenger.checks.base import CheckResult
        return CheckResult()

    monkeypatch.setattr(GraphQLIntrospectionCheck, "run", _spy_run)

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"], allowed_ports_by_scheme={"https": [443]}),
        checks=ChecksConfig(
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            graphql_introspection=GraphQLIntrospectionConfig(enabled=True),
        ),
        targets=["https://lab.test/one", "https://lab.test/two", "https://lab.test/three"],
    )
    transport = MagicMock(spec=PinnedTransport)
    transport.audit_log = AuditLog()
    transport.ssl_context_factory = None
    transport.resolver = FakeResolver({"lab.test": ["93.184.216.34"]})
    transport.request.return_value = NetworkResponse(status_code=200, headers=[("Content-Type", "text/html")], body=b"<html></html>", final_url="https://lab.test/")

    run_scan(cfg, transport=transport, run_id="run-d8-gql")
    assert calls == 1
