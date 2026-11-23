from pathlib import Path
import tempfile
import pytest

from challenger.checks.clickjacking_poc import generate_clickjacking_poc
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, HeaderCheckConfig, LabConfig, ScopeConfig, StorageConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def test_clickjacking_poc_generator_creates_file(tmp_path):
    storage_dir = tmp_path / "data"
    poc_path = generate_clickjacking_poc("https://lab.test:8443/", storage_dir, "run-test-poc")
    assert poc_path.exists()
    content = poc_path.read_text(encoding="utf-8")
    assert "LOCAL DEMONSTRATION ARTIFACT ONLY" in content
    assert "<iframe" in content
    assert "https://lab.test:8443/" in content


def test_runner_generates_clickjacking_poc_when_frame_protection_missing(tmp_path, pki):
    cert, key = pki.cert_files["valid"]
    # Server with missing frame protection
    server = ThreadedTLSServer(cert, key, response_headers=[("Content-Type", "text/html")])
    try:
        storage_dir = tmp_path / "storage"
        storage_dir.mkdir(parents=True, exist_ok=True)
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
                headers=HeaderCheckConfig(enabled=True),
            ),
            storage=StorageConfig(directory=storage_dir, database=storage_dir / "scans.sqlite3"),
            targets=[f"https://lab.test:{server.port}/"],
        )

        import ssl
        transport = PinnedTransport(
            config,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
        )

        report = run_scan(config, transport=transport)
        # Check if clickjacking poc was generated in storage_dir
        poc_files = list(storage_dir.glob("clickjacking-poc-*.html"))
        assert len(poc_files) == 1
        assert "LOCAL DEMONSTRATION ARTIFACT ONLY" in poc_files[0].read_text(encoding="utf-8")

        # Check observation
        poc_obs = [o for o in report.observations if o.kind == "clickjacking_poc_generated"]
        assert len(poc_obs) == 1
        assert poc_obs[0].evidence["poc_file"] == poc_files[0].name
    finally:
        server.close()
