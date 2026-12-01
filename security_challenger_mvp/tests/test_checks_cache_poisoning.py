from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.cache_poisoning_headers import CachePoisoningHeadersCheck
from challenger.config import AppConfig, AuthorizationConfig, CachePoisoningConfig, ChecksConfig, LabConfig, ScopeConfig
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
            cache_poisoning_headers=CachePoisoningConfig(enabled=True),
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
        run_id="test-cache-poisoning",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_cache_poisoning_vulnerable_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, cache_poison_mode="vulnerable")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = CachePoisoningHeadersCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "cache_poisoning_unkeyed_header"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.medium
        assert confirmed[0].reason_code == "unkeyed_header_reflected_and_cacheable"
        assert len(res.observations) >= 1
    finally:
        server.close()


def test_cache_poisoning_safe_no_cache_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, cache_poison_mode="safe_no_cache")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = CachePoisoningHeadersCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "cache_poisoning_unkeyed_header"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "reflected_not_cacheable"
    finally:
        server.close()


def test_cache_poisoning_safe_no_reflect_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, cache_poison_mode="safe_no_reflect")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = CachePoisoningHeadersCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "cache_poisoning_unkeyed_header"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "header_not_reflected"
    finally:
        server.close()


def test_cache_poisoning_reflected_cacheable_without_poisoned_followup_is_candidate():
    from challenger.net.transport import NetworkResponse

    class _ReflectOnlyUncachedCacheTransport:
        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            hdrs = {str(k).lower(): str(v) for k, v in (headers or [])}
            xfh = hdrs.get("x-forwarded-host")
            body_text = f"<html>Host: {xfh}</html>" if xfh else "<html>Host: default.test</html>"
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html"), ("Cache-Control", "public, max-age=3600")],
                body=body_text.encode("utf-8"),
                final_url="https://lab.test/",
            )

        def inspect_tls(self, target):
            return None

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(cache_poisoning_headers=CachePoisoningConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    ctx = CheckContext(
        run_id="test-cp-cand",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        transport=_ReflectOnlyUncachedCacheTransport(),
    )
    res = CachePoisoningHeadersCheck().run(ctx)
    assert not any(f.status == FindingStatus.confirmed for f in res.findings)
    cand = [f for f in res.findings if f.status == FindingStatus.candidate]
    assert len(cand) == 1
    assert cand[0].severity is None
    assert cand[0].reason_code == "cacheable_reflection_not_stored"
