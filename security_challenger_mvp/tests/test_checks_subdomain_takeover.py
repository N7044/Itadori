from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.subdomain_takeover import SubdomainTakeoverCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, LabConfig, ScopeConfig, SubdomainTakeoverConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_context(server_port: int, ca_path: Path, cname: str | None) -> CheckContext:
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
            subdomain_takeover=SubdomainTakeoverConfig(enabled=True, subdomains=["lab.test"]),
        ),
        targets=[f"https://lab.test:{server_port}/"],
    )
    import ssl
    resolver = FakeResolver(
        {"lab.test": ["127.0.0.1"]},
        cname_answers={"lab.test": cname},
    )
    transport = PinnedTransport(
        cfg,
        resolver=resolver,
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(ca_path)),
    )
    return CheckContext(
        run_id="test-takeover",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
        resolver=resolver,
    )


def test_subdomain_takeover_dangling_and_unclaimed_confirmed(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], subdomain_takeover_mode="unclaimed_github")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, "company.github.io")
        res = SubdomainTakeoverCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity.value == "high"
        assert f.reason_code == "dangling_cname_unclaimed_service"
        assert f.rule_id == "subdomain_takeover"
    finally:
        srv.close()


def test_subdomain_takeover_cname_matched_but_active_rejected(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], subdomain_takeover_mode="active")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, "company.github.io")
        res = SubdomainTakeoverCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.rejected
        assert f.severity is None
        assert f.reason_code == "cname_target_claimed_or_active"
    finally:
        srv.close()


def test_subdomain_takeover_not_dangling_cname_rejected(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, "internal-lb.corp.test")
        res = SubdomainTakeoverCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.rejected
        assert f.severity is None
        assert f.reason_code == "not_dangling_cname"
    finally:
        srv.close()
