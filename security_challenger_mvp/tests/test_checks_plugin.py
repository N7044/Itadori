import json
from pathlib import Path
import pytest

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.checks.plugin import (
    PluginError,
    load_plugin_from_file,
    load_plugin_from_manifest,
    load_plugins,
)
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    PluginsConfig,
    ScopeConfig,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("plugin-pki")
    return PKIFixture(tmp_path)


def test_load_plugin_from_file_valid(tmp_path: Path):
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()

    plugin_code = """
from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Finding, FindingStatus, Severity, Confidence

class CustomHeaderCheck(Check):
    name = "custom_header"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        finding = Finding(
            id=f"{ctx.run_id}-custom-header",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.confirmed,
            severity=Severity.low,
            confidence=Confidence.high,
            rationale="Custom header check plugin executed successfully",
            verification_predicate="custom_header_verified == True",
            timestamp=ctx.current_iso_timestamp,
        )
        return CheckResult(findings=[finding])
"""
    (plugins_dir / "custom_header.py").write_text(plugin_code, encoding="utf-8")

    cfg = PluginsConfig(directory=plugins_dir, enabled_plugins=["custom_header"])
    loaded = load_plugins(cfg)

    assert len(loaded) == 1
    chk = loaded[0]
    assert chk.name == "custom_header"
    assert chk.required is False


def test_load_plugin_from_manifest(tmp_path: Path):
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()
    pkg_dir = plugins_dir / "manifest_plugin"
    pkg_dir.mkdir()

    manifest_data = {
        "name": "manifest_plugin",
        "entry_point": "checker.py:ManifestCheck",
        "version": "1.0.0",
    }
    (pkg_dir / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

    code = """
from challenger.checks.base import Check, CheckContext, CheckResult

class ManifestCheck(Check):
    name = "manifest_plugin"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        return CheckResult()
"""
    (pkg_dir / "checker.py").write_text(code, encoding="utf-8")

    cfg = PluginsConfig(directory=plugins_dir, enabled_plugins=["manifest_plugin"])
    loaded = load_plugins(cfg)

    assert len(loaded) == 1
    assert loaded[0].name == "manifest_plugin"


def test_plugin_directory_traversal_rejected(tmp_path: Path):
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()

    # Traversal in plugin name
    cfg = PluginsConfig(directory=plugins_dir, enabled_plugins=["../outside"])
    with pytest.raises(PluginError, match="Invalid plugin name"):
        load_plugins(cfg)


def test_unlisted_plugins_are_never_loaded(tmp_path: Path):
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()

    (plugins_dir / "allowed.py").write_text(
        "class AllowedCheck:\n    name = 'allowed'\n    required = False\n    def run(self, ctx): return None\n",
        encoding="utf-8",
    )
    (plugins_dir / "unlisted.py").write_text(
        "raise RuntimeError('Unlisted code should never execute!')\n",
        encoding="utf-8",
    )

    cfg = PluginsConfig(directory=plugins_dir, enabled_plugins=["allowed"])
    loaded = load_plugins(cfg)

    # Only the explicitly listed plugin was loaded
    assert len(loaded) == 1
    assert loaded[0].name == "allowed"


def test_missing_enabled_plugin_raises_error(tmp_path: Path):
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()

    cfg = PluginsConfig(directory=plugins_dir, enabled_plugins=["does_not_exist"])
    with pytest.raises(PluginError, match="Enabled plugin 'does_not_exist' not found"):
        load_plugins(cfg)


def test_runner_executes_loaded_plugin(pki, tmp_path: Path):
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()

    plugin_code = """
from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Finding, FindingStatus, Severity, Confidence

class AuditPluginCheck(Check):
    name = "audit_plugin"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        finding = Finding(
            id=f"{ctx.run_id}-plugin-confirmed",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.confirmed,
            severity=Severity.medium,
            confidence=Confidence.high,
            rationale="Audit plugin detected a configuration anomaly",
            verification_predicate="plugin_check_passed == True",
            timestamp=ctx.current_iso_timestamp,
        )
        return CheckResult(findings=[finding])
"""
    (plugins_dir / "audit_plugin.py").write_text(plugin_code, encoding="utf-8")

    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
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
                plugins=PluginsConfig(
                    directory=plugins_dir,
                    enabled_plugins=["audit_plugin"],
                )
            ),
            targets=[f"https://lab.test:{server.port}/"],
        )

        import ssl
        def test_ssl_ctx():
            ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        transport = PinnedTransport(
            config,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
        )

        report = run_scan(config, transport=transport)
        plugin_findings = [f for f in report.findings if f.check == "audit_plugin"]
        assert len(plugin_findings) == 1
        assert plugin_findings[0].status == FindingStatus.confirmed
        assert plugin_findings[0].severity == Severity.medium
    finally:
        server.close()
