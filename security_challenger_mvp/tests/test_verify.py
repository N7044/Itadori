from datetime import datetime, timezone
from pathlib import Path
import ssl
import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.net.resolver import SystemResolver
from challenger.net.transport import PinnedTransport
from challenger.report import ScanReport
from challenger.storage import Storage
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

runner = CliRunner()


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> PKIFixture:
    pki_dir = tmp_path_factory.mktemp("pki")
    return PKIFixture(pki_dir)


def make_test_report(findings: list[Finding], target_origin: str) -> ScanReport:
    now_iso = datetime.now(timezone.utc).isoformat()
    return ScanReport(
        run_id="run-verify-test",
        started_at=now_iso,
        finished_at=now_iso,
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=[target_origin],
        observations=[],
        findings=findings,
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=["Testing limitation"],
        config_summary={"storage_directory": "./data"},
    )


def test_verify_finding_confirmed(tmp_path, pki):
    cert, key = pki.cert_files["valid"]
    # Server is missing CSP header
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
        ],
        response_body=b"OK",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)
        db_path = storage_dir / "scans.sqlite3"
        storage = Storage(db_path, storage_directory=storage_dir)

        origin = f"https://lab.test:{server.port}"
        f = Finding(
            id="f-verify-csp",
            run_id="run-1",
            check="headers",
            status=FindingStatus.confirmed,
            severity=Severity.medium,
            confidence=Confidence.high,
            rationale="Content-Security-Policy header is missing",
            verification_predicate="true",
            observation_ids=[],
            reason_code="missing_csp",
            timestamp="2026-10-20T00:00:00Z",
            rule_id="content_security_policy",
            target_origin=origin,
            stable_key="content-security-policy",
        )
        storage.save_report(make_test_report([f], origin))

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
            res = runner.invoke(app, ["verify", "f-verify-csp", "-d", str(db_path)])

        # Issue is reproduced -> exit 1, prints CONFIRMED
        assert res.exit_code == 1
        assert "CONFIRMED" in res.output
        assert "Finding REPRODUCED as CONFIRMED" in res.output
    finally:
        server.close()


def test_verify_finding_resolved(tmp_path, pki):
    cert, key = pki.cert_files["valid"]
    # Server NOW HAS valid CSP header
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Content-Security-Policy", "default-src 'self'"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ],
        response_body=b"OK",
    )
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)
        db_path = storage_dir / "scans.sqlite3"
        storage = Storage(db_path, storage_directory=storage_dir)

        origin = f"https://lab.test:{server.port}"
        f = Finding(
            id="f-verify-csp-resolved",
            run_id="run-1",
            check="headers",
            status=FindingStatus.confirmed,
            severity=Severity.medium,
            confidence=Confidence.high,
            rationale="Content-Security-Policy header is missing",
            verification_predicate="true",
            observation_ids=[],
            reason_code="missing_csp",
            timestamp="2026-10-20T00:00:00Z",
            rule_id="content_security_policy",
            target_origin=origin,
            stable_key="content-security-policy",
        )
        storage.save_report(make_test_report([f], origin))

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
            res = runner.invoke(app, ["verify", "f-verify-csp-resolved", "-d", str(db_path)])

        # Finding is resolved (check rejected missing_csp) -> exit 0, prints RESOLVED
        assert res.exit_code == 0
        assert "RESOLVED" in res.output
    finally:
        server.close()


def test_verify_unknown_finding_exits_1(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")
    storage.save_report(make_test_report([], "https://example.com:443"))

    res = runner.invoke(app, ["verify", "unknown-fingerprint-12345", "-d", str(db_path)])
    assert res.exit_code == 1
    assert "not found in database" in res.output
