from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.jwt_analysis import JWTAnalysisCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, JWTAnalysisConfig, LabConfig, ScopeConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_context(server_port: int, ca_path: Path, response: any = None) -> CheckContext:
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
            jwt_analysis=JWTAnalysisConfig(enabled=True),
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
        run_id="test-jwt",
        target=Target("https", "lab.test", server_port),
        response=response,
        config=cfg,
        transport=transport,
    )


def test_jwt_none_alg_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, jwt_mode="none_alg")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(
            run_id=ctx.run_id,
            target=ctx.target,
            response=resp,
            config=ctx.config,
            transport=ctx.transport,
        )
        res = JWTAnalysisCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "jwt_none_algorithm"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.high
        assert confirmed[0].reason_code == "none_algorithm"
        assert "CWE-347" in confirmed[0].references
    finally:
        server.close()


def test_jwt_missing_exp_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, jwt_mode="missing_exp")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(
            run_id=ctx.run_id,
            target=ctx.target,
            response=resp,
            config=ctx.config,
            transport=ctx.transport,
        )
        res = JWTAnalysisCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "jwt_missing_expiration"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.low
        assert confirmed[0].reason_code == "missing_expiration"
    finally:
        server.close()


def test_jwt_excessive_exp_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, jwt_mode="excessive_exp")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(
            run_id=ctx.run_id,
            target=ctx.target,
            response=resp,
            config=ctx.config,
            transport=ctx.transport,
        )
        res = JWTAnalysisCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "jwt_excessive_expiration"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.low
        assert confirmed[0].reason_code == "excessive_expiration"
    finally:
        server.close()


def test_jwt_valid_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, jwt_mode="valid")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(
            run_id=ctx.run_id,
            target=ctx.target,
            response=resp,
            config=ctx.config,
            transport=ctx.transport,
        )
        res = JWTAnalysisCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
        assert len(confirmed) == 0
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected]
        assert len(rejected) >= 1
    finally:
        server.close()


def test_jwt_no_tokens_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(
            run_id=ctx.run_id,
            target=ctx.target,
            response=resp,
            config=ctx.config,
            transport=ctx.transport,
        )
        res = JWTAnalysisCheck().run(ctx)
        assert len(res.findings) == 1
        assert res.findings[0].status == FindingStatus.rejected
        assert res.findings[0].reason_code == "no_jwt_observed"
    finally:
        server.close()
