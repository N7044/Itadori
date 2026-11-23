from pathlib import Path
import pytest
import yaml
from typer.testing import CliRunner

from challenger.cli import app
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

runner = CliRunner()


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("cli-pki")
    return PKIFixture(tmp_path)


def test_cli_missing_config_exits_2():
    result = runner.invoke(app, ["scan", "non_existent_config.yaml"])
    assert result.exit_code == 2
    assert "Configuration error" in result.output or "Error" in result.output


def test_cli_invalid_yaml_exits_2(tmp_path):
    bad_config = tmp_path / "bad.yaml"
    bad_config.write_text("not_valid_yaml: [unclosed", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(bad_config)])
    assert result.exit_code == 2


def test_cli_unacknowledged_authorization_exits_3(tmp_path):
    config_data = {
        "authorization": {"acknowledged": False},
        "scope": {
            "allowed_hosts": ["lab.test"],
            "allowed_schemes": ["https"],
            "allowed_ports_by_scheme": {"https": [443]},
        },
        "storage": {
            "directory": str(tmp_path / "data"),
            "database": str(tmp_path / "data" / "scans.sqlite3"),
        },
        "targets": ["https://lab.test/"],
    }
    config_file = tmp_path / "unack.yaml"
    config_file.write_text(yaml.dump(config_data), encoding="utf-8")

    result = runner.invoke(app, ["scan", str(config_file)])
    assert result.exit_code == 3
    assert "Authorization Error" in result.output


def test_cli_end_to_end_lab_scan(tmp_path, pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ],
        response_body=b"OK",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)

        config_data = {
            "authorization": {"acknowledged": True},
            "scope": {
                "allowed_hosts": ["lab.test"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "lab": {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["lab.test"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "limits": {"timeout_seconds": 5.0},
            "checks": {
                "headers": {"enabled": True},
                "cookies": {"enabled": True},
                "cors": {"enabled": False},
                "tls_certificate": {"enabled": False},
                "open_redirect": {"enabled": False},
            },
            "storage": {
                "directory": str(storage_dir),
                "database": str(storage_dir / "scans.sqlite3"),
            },
            "reporting": {
                "severity_threshold": "low",
                "formats": ["json"],
            },
            "targets": [f"https://lab.test:{server.port}/"],
        }
        config_file = tmp_path / "lab_scan.yaml"
        config_file.write_text(yaml.dump(config_data), encoding="utf-8")

        # Monkeypatch PinnedTransport in cli to trust the test CA and resolve lab.test
        import ssl
        from challenger.net.transport import PinnedTransport
        from challenger.net.resolver import SystemResolver
        real_init = PinnedTransport.__init__

        def custom_init(self, *args, **kwargs):
            def ssl_ctx():
                ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx
            kwargs["ssl_context_factory"] = ssl_ctx
            real_init(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(PinnedTransport, "__init__", custom_init)
            mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
            result = runner.invoke(app, ["scan", str(config_file)])

        # All 5 security headers compliant, no cookies set -> exit code 0
        assert result.exit_code == 0
        assert "SECURITY ASSESSMENT CHALLENGER - SCAN SUMMARY" in result.output
        assert "Targets Scanned: 1" in result.output

        # Verify report JSON file was written
        json_files = list(storage_dir.glob("scan-*.json"))
        assert len(json_files) == 1
        assert json_files[0].stat().st_size > 0
    finally:
        server.close()


def test_cli_scan_saves_to_database_and_runs_show_commands(tmp_path, pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Set-Cookie", "session=SECRET_VAL_123; Path=/"),
        ],
        response_body=b"Sensitive body content that should never appear in show command",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)
        db_path = storage_dir / "scans.sqlite3"

        config_data = {
            "authorization": {"acknowledged": True},
            "scope": {
                "allowed_hosts": ["lab.test"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "lab": {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["lab.test"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "limits": {"timeout_seconds": 5.0},
            "checks": {
                "headers": {"enabled": True},
                "cookies": {"enabled": True},
                "cors": {"enabled": False},
                "tls_certificate": {"enabled": False},
                "open_redirect": {"enabled": False},
            },
            "storage": {
                "directory": str(storage_dir),
                "database": str(db_path),
            },
            "reporting": {
                "severity_threshold": "low",
                "formats": ["json"],
            },
            "targets": [f"https://lab.test:{server.port}/"],
        }
        config_file = tmp_path / "scan_cfg.yaml"
        config_file.write_text(yaml.dump(config_data), encoding="utf-8")

        import ssl
        from challenger.net.transport import PinnedTransport
        from challenger.net.resolver import SystemResolver
        real_init = PinnedTransport.__init__

        def custom_init(self, *args, **kwargs):
            def ssl_ctx():
                ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx
            kwargs["ssl_context_factory"] = ssl_ctx
            real_init(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(PinnedTransport, "__init__", custom_init)
            mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
            scan_res = runner.invoke(app, ["scan", str(config_file)])

        # Findings exist due to cookie missing flags -> exit code 1
        assert scan_res.exit_code == 1
        assert db_path.exists()

        # 1. Test challenger runs
        runs_res = runner.invoke(app, ["runs", "-d", str(db_path)])
        assert runs_res.exit_code == 0
        assert "SAVED SCAN RUNS" in runs_res.output
        assert "Run ID:" in runs_res.output

        # Extract Run ID from runs output
        lines = [line.strip() for line in runs_res.output.splitlines() if line.strip().startswith("Run ID:")]
        assert len(lines) >= 1
        run_id = lines[0].split(":", 1)[1].strip()

        # 2. Test challenger show
        show_res = runner.invoke(app, ["show", run_id, "-d", str(db_path)])
        assert show_res.exit_code == 0
        assert f"SCAN RUN DETAILS: {run_id}" in show_res.output
        assert "Findings" in show_res.output
        # CRITICAL SECURITY INVARIANT: never print cookie values or bodies
        assert "SECRET_VAL_123" not in show_res.output
        assert "Sensitive body content" not in show_res.output

        # 3. Test challenger show with nonexistent run_id exits 1
        show_bad = runner.invoke(app, ["show", "nonexistent-run-id", "-d", str(db_path)])
        assert show_bad.exit_code == 1
        assert "not found" in show_bad.output
    finally:
        server.close()


def test_cli_scan_database_failure_retains_json(tmp_path, pki):
    """Verify DB failure logs error to console, retains JSON report, and does not trigger exit code 4."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ],
        response_body=b"OK",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)
        db_path = storage_dir / "scans.sqlite3"

        config_data = {
            "authorization": {"acknowledged": True},
            "scope": {
                "allowed_hosts": ["lab.test"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "lab": {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["lab.test"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "limits": {"timeout_seconds": 5.0},
            "checks": {
                "headers": {"enabled": True},
                "cookies": {"enabled": False},
                "cors": {"enabled": False},
                "tls_certificate": {"enabled": False},
                "open_redirect": {"enabled": False},
            },
            "storage": {
                "directory": str(storage_dir),
                "database": str(db_path),
            },
            "reporting": {
                "severity_threshold": "low",
                "formats": ["json"],
            },
            "targets": [f"https://lab.test:{server.port}/"],
        }
        config_file = tmp_path / "fail_db_scan.yaml"
        config_file.write_text(yaml.dump(config_data), encoding="utf-8")

        import ssl
        from challenger.net.transport import PinnedTransport
        from challenger.net.resolver import SystemResolver
        from challenger.storage import Storage

        real_init = PinnedTransport.__init__

        def custom_init(self, *args, **kwargs):
            def ssl_ctx():
                ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx
            kwargs["ssl_context_factory"] = ssl_ctx
            real_init(self, *args, **kwargs)

        def mock_save_report(self, report):
            raise RuntimeError("Injected database disk failure")

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(PinnedTransport, "__init__", custom_init)
            mp.setattr(Storage, "save_report", mock_save_report)
            mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
            result = runner.invoke(app, ["scan", str(config_file)])

        # Error saving to database logged, but exit code 0 because scan completed and JSON written
        assert "Error saving to database:" in result.output
        assert result.exit_code == 0

        # Verify JSON report was preserved
        json_files = list(storage_dir.glob("scan-*.json"))
        assert len(json_files) == 1
        assert json_files[0].stat().st_size > 0
    finally:
        server.close()


def test_cli_scan_formats_json_and_html(tmp_path, pki):
    """Test --format json,html generates both JSON and HTML report artifacts."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ],
        response_body=b"OK",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)

        config_data = {
            "authorization": {"acknowledged": True},
            "scope": {
                "allowed_hosts": ["lab.test"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "lab": {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["lab.test"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "limits": {"timeout_seconds": 5.0},
            "checks": {
                "headers": {"enabled": True},
                "cookies": {"enabled": False},
                "cors": {"enabled": False},
                "tls_certificate": {"enabled": False},
                "open_redirect": {"enabled": False},
            },
            "storage": {
                "directory": str(storage_dir),
                "database": str(storage_dir / "scans.sqlite3"),
            },
            "reporting": {
                "severity_threshold": "low",
                "formats": ["json"],
            },
            "targets": [f"https://lab.test:{server.port}/"],
        }
        config_file = tmp_path / "format_scan.yaml"
        config_file.write_text(yaml.dump(config_data), encoding="utf-8")

        import ssl
        from challenger.net.transport import PinnedTransport
        from challenger.net.resolver import SystemResolver
        real_init = PinnedTransport.__init__

        def custom_init(self, *args, **kwargs):
            def ssl_ctx():
                ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx
            kwargs["ssl_context_factory"] = ssl_ctx
            real_init(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(PinnedTransport, "__init__", custom_init)
            mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
            result = runner.invoke(app, ["scan", str(config_file), "--format", "json,html"])

        assert result.exit_code == 0
        json_files = list(storage_dir.glob("scan-*.json"))
        html_files = list(storage_dir.glob("scan-*.html"))
        assert len(json_files) == 1
        assert len(html_files) == 1
        assert json_files[0].stat().st_size > 0
        assert html_files[0].stat().st_size > 0
        assert "<html" in html_files[0].read_text(encoding="utf-8")
    finally:
        server.close()


def test_cli_scan_config_formats_used_when_flag_omitted(tmp_path, pki):
    """Without --format, reporting.formats from config drives report output."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ],
        response_body=b"OK",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)

        config_data = {
            "authorization": {"acknowledged": True},
            "scope": {
                "allowed_hosts": ["lab.test"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "lab": {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["lab.test"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "limits": {"timeout_seconds": 5.0},
            "checks": {
                "headers": {"enabled": True},
                "cookies": {"enabled": False},
                "cors": {"enabled": False},
                "tls_certificate": {"enabled": False},
                "open_redirect": {"enabled": False},
            },
            "storage": {
                "directory": str(storage_dir),
                "database": str(storage_dir / "scans.sqlite3"),
            },
            "reporting": {
                "severity_threshold": "low",
                "formats": ["json", "markdown"],
            },
            "targets": [f"https://lab.test:{server.port}/"],
        }
        config_file = tmp_path / "format_fallback_scan.yaml"
        config_file.write_text(yaml.dump(config_data), encoding="utf-8")

        import ssl
        from challenger.net.transport import PinnedTransport
        from challenger.net.resolver import SystemResolver
        real_init = PinnedTransport.__init__

        def custom_init(self, *args, **kwargs):
            def ssl_ctx():
                ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx
            kwargs["ssl_context_factory"] = ssl_ctx
            real_init(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(PinnedTransport, "__init__", custom_init)
            mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
            result = runner.invoke(app, ["scan", str(config_file)])

        assert result.exit_code == 0
        json_files = list(storage_dir.glob("scan-*.json"))
        md_files = list(storage_dir.glob("scan-*.md"))
        assert len(json_files) == 1
        assert len(md_files) == 1
        assert json_files[0].stat().st_size > 0
        assert md_files[0].stat().st_size > 0
    finally:
        server.close()


def test_cli_active_injection_warning_displayed(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)

    config_data = {
        "authorization": {"acknowledged": True},
        "scope": {
            "allowed_hosts": ["lab.test"],
            "allowed_schemes": ["https"],
            "allowed_ports_by_scheme": {"https": [8443]},
        },
        "lab": {
            "enabled": True,
            "allow_loopback": True,
            "allowed_hosts": ["lab.test"],
            "allowed_ports_by_scheme": {"https": [8443]},
        },
        "limits": {"timeout_seconds": 1.0},
        "checks": {
            "headers": {"enabled": False},
            "cookies": {"enabled": False},
            "cors": {"enabled": False},
            "tls_certificate": {"enabled": False},
            "open_redirect": {"enabled": False},
            "xss": {"enabled": True},
            "sqli": {"enabled": True},
        },
        "storage": {
            "directory": str(storage_dir),
            "database": str(storage_dir / "scans.sqlite3"),
        },
        "reporting": {
            "severity_threshold": "low",
            "formats": ["json"],
        },
        "targets": ["https://lab.test:8443/"],
    }
    cfg_path = tmp_path / "injection_warn.yaml"
    cfg_path.write_text(yaml.dump(config_data), encoding="utf-8")

    from challenger.net.transport import PinnedTransport
    from challenger.net.resolver import SystemResolver

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
        result = runner.invoke(app, ["scan", str(cfg_path)])

    assert "ACTIVE INJECTION TESTING ENABLED — authorized targets only" in result.output


def test_cli_active_injection_warning_not_displayed_when_disabled(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)

    config_data = {
        "authorization": {"acknowledged": True},
        "scope": {
            "allowed_hosts": ["lab.test"],
            "allowed_schemes": ["https"],
            "allowed_ports_by_scheme": {"https": [8443]},
        },
        "lab": {
            "enabled": True,
            "allow_loopback": True,
            "allowed_hosts": ["lab.test"],
            "allowed_ports_by_scheme": {"https": [8443]},
        },
        "limits": {"timeout_seconds": 1.0},
        "checks": {
            "headers": {"enabled": False},
            "cookies": {"enabled": False},
            "cors": {"enabled": False},
            "tls_certificate": {"enabled": False},
            "open_redirect": {"enabled": False},
            "xss": {"enabled": False},
            "sqli": {"enabled": False},
        },
        "storage": {
            "directory": str(storage_dir),
            "database": str(storage_dir / "scans.sqlite3"),
        },
        "reporting": {
            "severity_threshold": "low",
            "formats": ["json"],
        },
        "targets": ["https://lab.test:8443/"],
    }
    cfg_path = tmp_path / "no_injection_warn.yaml"
    cfg_path.write_text(yaml.dump(config_data), encoding="utf-8")

    from challenger.net.resolver import SystemResolver

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
        result = runner.invoke(app, ["scan", str(cfg_path)])

    assert "ACTIVE INJECTION TESTING ENABLED" not in result.output



