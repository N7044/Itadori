from datetime import datetime, timezone
from pathlib import Path
import ssl
from unittest.mock import MagicMock
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.tls_cert import TLSCertCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.models import Confidence, FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target, TLSInspection
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("tls-check-pki")
    return PKIFixture(tmp_path)


def run_tls_check_with_server(server: ThreadedTLSServer, ca_cert_path: Path, target_hostname: str = "lab.test") -> CheckContext:
    allowed_hosts = list(dict.fromkeys([target_hostname, "lab.test", "other.test"]))
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=allowed_hosts,
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [server.port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=allowed_hosts,
            allowed_ports_by_scheme={"https": [server.port]},
        ),
        limits=LimitsConfig(timeout_seconds=5.0),
        checks=ChecksConfig(tls_certificate=ToggleCheckConfig(enabled=True)),
        targets=[f"https://{target_hostname}:{server.port}/"],
    )

    def ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    transport = PinnedTransport(
        config,
        resolver=FakeResolver({target_hostname: ["127.0.0.1"]}),
        ssl_context_factory=ssl_ctx,
    )

    ctx = CheckContext(
        run_id="tls-test-run",
        target=Target("https", target_hostname, server.port),
        response=None,
        config=config,
        transport=transport,
        now=lambda: datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc),
    )
    return ctx


def test_tls_check_valid_cert_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        ctx = run_tls_check_with_server(server, pki.ca_cert_path)
        res = TLSCertCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.rejected
        assert f.check == "tls_certificate"
        assert "valid and trusted" in f.rationale
    finally:
        server.close()


def test_tls_check_expired_cert_confirmed(pki):
    cert, key = pki.cert_files["expired"]
    server = ThreadedTLSServer(cert, key)
    try:
        ctx = run_tls_check_with_server(server, pki.ca_cert_path)
        res = TLSCertCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.medium
        assert f.confidence == Confidence.high
        assert f.reason_code == "certificate_expired"
        assert "expired on" in f.rationale
    finally:
        server.close()


def test_tls_check_hostname_mismatch_confirmed(pki):
    cert, key = pki.cert_files["wrong_hostname"]
    server = ThreadedTLSServer(cert, key)
    try:
        # Requesting lab.test when cert is for other.test
        ctx = run_tls_check_with_server(server, pki.ca_cert_path, target_hostname="lab.test")
        res = TLSCertCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.high
        assert f.confidence == Confidence.high
        assert f.reason_code == "hostname_mismatch"
    finally:
        server.close()


def test_tls_check_self_signed_confirmed(pki):
    cert, key = pki.cert_files["self_signed"]
    server = ThreadedTLSServer(cert, key)
    try:
        ctx = run_tls_check_with_server(server, pki.ca_cert_path)
        res = TLSCertCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.medium
        assert f.confidence == Confidence.high
        assert f.reason_code == "self_signed_certificate"
    finally:
        server.close()


def test_tls_check_unknown_ca_confirmed(pki):
    cert, key = pki.cert_files["unknown_ca"]
    server = ThreadedTLSServer(cert, key)
    try:
        ctx = run_tls_check_with_server(server, pki.ca_cert_path)
        res = TLSCertCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.medium
        assert f.confidence == Confidence.high
        assert f.reason_code == "unknown_issuer"
    finally:
        server.close()


def test_tls_check_not_yet_valid_confirmed(pki):
    cert, key = pki.cert_files["not_yet_valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        ctx = run_tls_check_with_server(server, pki.ca_cert_path)
        res = TLSCertCheck().run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.medium
        assert f.confidence == Confidence.high
        assert f.reason_code == "certificate_not_yet_valid"
    finally:
        server.close()


def test_tls_check_untrusted_chain_cause_unknown():
    transport = MagicMock(spec=PinnedTransport)
    transport.inspect_tls.return_value = TLSInspection(
        hostname="lab.test",
        port=443,
        chain_trusted=False,
        hostname_matches=True,
        not_before="2026-01-01T00:00:00Z",
        not_after="2027-01-01T00:00:00Z",
        certificate_fingerprint="abc123def456",
        verification_error_code=999,
        verification_error="Unusual verification error",
        cause="untrusted_chain_cause_unknown",
        trust_source="system",
    )
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
    )
    ctx = CheckContext(
        run_id="unknown-chain-run",
        target=Target("https", "lab.test", 443),
        response=None,
        config=config,
        transport=transport,
    )
    res = TLSCertCheck().run(ctx)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.confirmed
    assert f.severity == Severity.medium
    # Must have MEDIUM confidence for untrusted_chain_cause_unknown
    assert f.confidence == Confidence.medium
    assert f.reason_code == "untrusted_chain_cause_unknown"


def test_tls_check_stage2_evidence_unavailable_inconclusive():
    transport = MagicMock(spec=PinnedTransport)
    # Verification failed, but stage-2 evidence unavailable (None fingerprint/not_before)
    transport.inspect_tls.return_value = TLSInspection(
        hostname="lab.test",
        port=443,
        chain_trusted=False,
        hostname_matches=None,
        not_before=None,
        not_after=None,
        certificate_fingerprint=None,
        verification_error_code=10,
        verification_error="Certificate expired",
        cause="expired",
        trust_source="system",
    )
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
    )
    ctx = CheckContext(
        run_id="no-stage2-run",
        target=Target("https", "lab.test", 443),
        response=None,
        config=config,
        transport=transport,
    )
    res = TLSCertCheck().run(ctx)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.inconclusive
    assert f.reason_code == "certificate_evidence_unavailable"


def test_tls_check_inspection_failed_error():
    transport = MagicMock(spec=PinnedTransport)
    transport.inspect_tls.side_effect = ConnectionRefusedError("Connection refused")

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
    )
    ctx = CheckContext(
        run_id="err-run",
        target=Target("https", "lab.test", 443),
        response=None,
        config=config,
        transport=transport,
    )
    res = TLSCertCheck().run(ctx)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.error
    assert f.reason_code == "inspection_failed"
