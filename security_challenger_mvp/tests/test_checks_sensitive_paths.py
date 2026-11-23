from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.sensitive_paths import SensitivePathsCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, LabConfig, ScopeConfig, SensitivePathsConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_context(server_port: int, ca_path: Path, paths: list[str]) -> CheckContext:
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
            sensitive_paths=SensitivePathsConfig(enabled=True, paths=paths),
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
        run_id="test-sensitive-paths",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_sensitive_paths_exposed_returns_confirmed(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="exposed")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, [".git/config", ".env"])
        res = SensitivePathsCheck().run(ctx)
        findings = {f.stable_key: f for f in res.findings}

        assert ".git/config" in findings
        assert findings[".git/config"].status == FindingStatus.confirmed
        assert findings[".git/config"].severity.value == "high"
        assert findings[".git/config"].rule_id == "sensitive_path_exposed"

        assert ".env" in findings
        assert findings[".env"].status == FindingStatus.confirmed
        assert findings[".env"].severity.value == "high"
    finally:
        srv.close()


def test_sensitive_paths_safe_returns_rejected(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="safe")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, [".git/config", ".env"])
        res = SensitivePathsCheck().run(ctx)
        findings = {f.stable_key: f for f in res.findings}

        assert findings[".git/config"].status == FindingStatus.rejected
        assert findings[".git/config"].severity is None
        assert findings[".git/config"].reason_code == "path_not_exposed"

        assert findings[".env"].status == FindingStatus.rejected
    finally:
        srv.close()


def test_security_txt_presence_emits_observation_not_finding(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="exposed")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, [".well-known/security.txt"])
        res = SensitivePathsCheck().run(ctx)
        assert len(res.findings) == 0
        assert len(res.observations) == 1
        obs = res.observations[0]
        assert obs.kind == "security_txt_presence"
        assert obs.evidence["present"] is True
    finally:
        srv.close()
