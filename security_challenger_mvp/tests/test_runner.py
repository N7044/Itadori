from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock
import socket
import pytest

from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    LabConfig,
    LimitsConfig,
    ReportingConfig,
    ScopeConfig,
    StorageConfig,
    ToggleCheckConfig,
)
from challenger.exitcodes import (
    EXIT_CHECK_ERROR_OR_UNSUPPORTED,
    EXIT_FINDINGS_FOUND,
    AuthorizationError,
    compute_exit_code,
)
from challenger.models import FindingStatus, Severity
from challenger.net.policy import PolicyError
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.report import MANDATORY_LIMITATIONS
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("runner-pki")
    return PKIFixture(tmp_path)


def test_unacknowledged_authorization_raises_and_makes_zero_calls():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=False),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        targets=["https://lab.test/"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)

    with pytest.raises(AuthorizationError):
        run_scan(config, transport=transport_mock)

    transport_mock.request.assert_not_called()


def test_policy_block_recorded_not_as_finding():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        targets=["https://lab.test/"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.request.side_effect = PolicyError("Host rejected", reason="loopback_forbidden")

    report = run_scan(config, transport=transport_mock)

    assert len(report.policy_blocks) == 1
    assert report.policy_blocks[0].reason == "loopback_forbidden"
    # Policy block must NOT be recorded as a finding
    assert len(report.findings) == 0


def test_network_failure_records_error_findings():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=True),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.request.side_effect = OSError("Sensitive raw error with IP 10.0.0.1")

    report = run_scan(config, transport=transport_mock)

    assert len(report.findings) == 2
    for f in report.findings:
        assert f.status == FindingStatus.error
        assert f.reason_code == "request_failed"
        assert "10.0.0.1" not in f.rationale


def test_unsupported_checks_recorded_in_report():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            cors=ToggleCheckConfig(enabled=True),
            tls_certificate=ToggleCheckConfig(enabled=True),
            open_redirect=ToggleCheckConfig(enabled=True),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.request.return_value = NetworkResponse(
        status_code=200, headers=[], body=b"OK", final_url="https://lab.test/"
    )

    report = run_scan(config, transport=transport_mock)

    assert "open_redirect" not in report.unsupported_checks
    assert "cors" not in report.unsupported_checks
    assert "tls_certificate" not in report.unsupported_checks
    assert report.unsupported_checks == []


def test_end_to_end_lab_scan_with_fixture_server(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Set-Cookie", "session=SECRET_VAL; Secure; HttpOnly; SameSite=Strict"),
        ],
        response_body=b"Hello Secure World",
    )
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
            limits=LimitsConfig(timeout_seconds=5.0),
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

        assert report.targets_scanned == [f"https://lab.test:{server.port}/"]
        assert len(report.observations) > 0
        assert len(report.findings) > 0
        assert report.limitations == MANDATORY_LIMITATIONS
        assert "SECRET_VAL" not in report.model_dump_json()
        assert all("SECRET_VAL" not in str(event) for event in transport.audit_log.events)
    finally:
        server.close()


def test_runner_bad_cert_target_end_to_end(pki):
    """A target with bad certificate causes GET to fail, but TLS check still runs and reports cause."""
    cert, key = pki.cert_files["expired"]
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
            limits=LimitsConfig(timeout_seconds=5.0),
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=True),
                cookies=ToggleCheckConfig(enabled=True),
                cors=ToggleCheckConfig(enabled=True),
                tls_certificate=ToggleCheckConfig(enabled=True),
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

        # GET failed: headers, cookies, cors recorded error findings with request_failed
        failed_checks = {f.check for f in report.findings if f.status == FindingStatus.error}
        assert "headers" in failed_checks
        assert "cookies" in failed_checks
        assert "cors" in failed_checks
        for f in report.findings:
            if f.status == FindingStatus.error:
                assert f.reason_code == "request_failed"

        # TLS check still ran independently and confirmed certificate_expired
        tls_findings = [f for f in report.findings if f.check == "tls_certificate"]
        assert len(tls_findings) == 1
        tls_finding = tls_findings[0]
        assert tls_finding.status == FindingStatus.confirmed
        assert tls_finding.reason_code == "certificate_expired"
        assert tls_finding.severity == Severity.medium

        # Exit code must be 5 because required enabled checks (headers/cookies/cors) had errors
        code = compute_exit_code(report, config)
        assert code == EXIT_CHECK_ERROR_OR_UNSUPPORTED
    finally:
        server.close()


def test_runner_all_bad_fixture_variant_full_scan(pki):
    """Full scan against the 'all bad' fixture variant produces confirmed findings for every rule."""
    import time
    cert, key = pki.cert_files["valid"]
    secret_val = "SUPER_SECRET_COOKIE_TOKEN_NEVER_LEAK"

    # Server sends NO security headers and NO cookie flags + reflects CORS with credentials
    server = ThreadedTLSServer.create_insecure_variant(
        cert,
        key,
        cors_mode="reflect_credentials",
        session_cookie_value=secret_val,
    )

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
            limits=LimitsConfig(timeout_seconds=5.0),
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=True),
                cookies=ToggleCheckConfig(enabled=True),
                cors=ToggleCheckConfig(enabled=True),
                tls_certificate=ToggleCheckConfig(enabled=True),
            ),
            reporting=ReportingConfig(severity_threshold="low"),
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

        t_start = time.perf_counter()
        report = run_scan(config, transport=transport)
        elapsed = time.perf_counter() - t_start

        # Confirm scan runtime with rate limiting: completed smoothly
        assert elapsed < 5.0

        # Gather confirmed findings by check
        confirmed_by_check: dict[str, list] = {}
        for f in report.findings:
            if f.status == FindingStatus.confirmed:
                confirmed_by_check.setdefault(f.check, []).append(f)

        # 1. Headers: all 5 rules confirmed missing/insecure
        header_findings = confirmed_by_check.get("headers", [])
        assert len(header_findings) == 5
        header_finding_ids = [f.id for f in header_findings]
        assert any("csp" in fid for fid in header_finding_ids)
        assert any("hsts" in fid for fid in header_finding_ids)
        assert any("xcto" in fid for fid in header_finding_ids)
        assert any("frame" in fid for fid in header_finding_ids)
        assert any("referrer" in fid for fid in header_finding_ids)

        # 2. Cookies: session cookie missing Secure (Medium), HttpOnly, SameSite
        cookie_findings = confirmed_by_check.get("cookies", [])
        assert len(cookie_findings) == 3
        cookie_finding_ids = [f.id for f in cookie_findings]
        assert any("secure" in fid for fid in cookie_finding_ids)
        assert any("httponly" in fid for fid in cookie_finding_ids)
        assert any("samesite" in fid for fid in cookie_finding_ids)

        # 3. CORS: two-marker reflection (High) + null origin reflection (High)
        cors_findings = confirmed_by_check.get("cors", [])
        assert len(cors_findings) == 2
        cors_reason_codes = {f.reason_code for f in cors_findings}
        assert "reflected_with_credentials" in cors_reason_codes
        assert "null_origin_with_credentials" in cors_reason_codes
        for f in cors_findings:
            assert f.severity == Severity.high

        # 4. TLS: valid cert -> rejected
        tls_findings = [f for f in report.findings if f.check == "tls_certificate"]
        assert len(tls_findings) == 1
        assert tls_findings[0].status == FindingStatus.rejected

        # Exit code: 1 (confirmed findings >= threshold low)
        code = compute_exit_code(report, config)
        assert code == EXIT_FINDINGS_FOUND

        # Leakage verification: secret cookie value must NOT appear anywhere
        json_report = report.model_dump_json()
        assert secret_val not in json_report
        assert all(secret_val not in str(event) for event in transport.audit_log.events)

    finally:
        server.close()


def test_runner_executes_xss_and_sqli_when_enabled(pki):
    import ssl
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        xss_mode="reflective",
        xss_param="q",
        sqli_mode="error_leak",
        sqli_param="id",
        response_body=b"<html><body>Search results</body></html>",
    )
    try:
        from challenger.config import OpenRedirectCheckConfig, SQLiCheckConfig, XSSCheckConfig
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
            limits=LimitsConfig(timeout_seconds=5.0),
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=False),
                cookies=ToggleCheckConfig(enabled=False),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
                open_redirect=OpenRedirectCheckConfig(enabled=False),
                xss=XSSCheckConfig(enabled=True),
                sqli=SQLiCheckConfig(enabled=True),
            ),
            targets=[f"https://lab.test:{server.port}/search?q=test&id=123"],
        )

        def make_ctx():
            ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=make_ctx)

        report = run_scan(config, transport=transport)

        xss_findings = [f for f in report.findings if f.check == "xss" and f.status == FindingStatus.confirmed]
        sqli_findings = [f for f in report.findings if f.check == "sqli" and f.status == FindingStatus.confirmed]

        assert len(xss_findings) >= 1
        assert len(sqli_findings) >= 1
        assert xss_findings[0].reason_code == "xss_marker_reflected"
        assert sqli_findings[0].reason_code == "sqli_error_signature_detected"
    finally:
        server.close()


def _dedupe_config(targets: list[str]) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
        ),
        targets=targets,
    )


def _mock_transport(resp_by_path) -> MagicMock:
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None

    def _request(method, target, **kwargs):
        return resp_by_path[target.path]

    transport_mock.request.side_effect = _request
    return transport_mock


def test_identical_records_across_targets_deduped():
    """Same origin, same response -> byte-identical findings/observations collapse to one."""
    resp = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    config = _dedupe_config(["https://lab.test/a", "https://lab.test/b", "https://lab.test/c"])

    report = run_scan(config, transport=_mock_transport({"/a": resp, "/b": resp, "/c": resp}))

    csp_findings = [f for f in report.findings if f.rule_id == "content_security_policy"]
    assert len(csp_findings) == 1
    assert csp_findings[0].status == FindingStatus.confirmed

    csp_obs = [o for o in report.observations if o.kind == "content_security_policy"]
    assert len(csp_obs) == 1
    # All three targets were still actually probed
    assert len(report.targets_scanned) == 3


def test_divergent_evidence_across_targets_preserved():
    """Same fixed ids but different outcomes -> both records kept, no info loss."""
    resp_a = NetworkResponse(
        status_code=200,
        headers=[("Content-Security-Policy", "default-src 'self'")],
        body=b"OK",
        final_url="https://lab.test/a",
    )
    resp_b = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/b")
    config = _dedupe_config(["https://lab.test/a", "https://lab.test/b"])

    report = run_scan(config, transport=_mock_transport({"/a": resp_a, "/b": resp_b}))

    csp_findings = [f for f in report.findings if f.rule_id == "content_security_policy"]
    statuses = {f.status for f in csp_findings}
    assert statuses == {FindingStatus.confirmed, FindingStatus.rejected}

    csp_obs = [o for o in report.observations if o.kind == "content_security_policy"]
    assert len(csp_obs) == 2  # same id, divergent evidence -> both kept


def test_semantic_duplicates_collapse_despite_unique_obs_ids():
    """Per-target checks that mint unique observation ids per invocation (e.g.
    open_redirect's uuid-suffixed ids) must still collapse to one finding per
    logical issue (check + stable_key + status) across crawled URLs."""
    from challenger.config import OpenRedirectCheckConfig

    resp = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="")
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            open_redirect=OpenRedirectCheckConfig(enabled=True, parameters=["next"]),
        ),
        targets=["https://lab.test/a", "https://lab.test/b", "https://lab.test/c"],
    )

    report = run_scan(config, transport=_mock_transport({"/a": resp, "/b": resp, "/c": resp}))

    or_findings = [f for f in report.findings if f.check == "open_redirect"]
    assert len(or_findings) == 1  # not 3 — one logical issue, reported once
    assert or_findings[0].stable_key == "next"

    or_obs = [o for o in report.observations if o.check == "open_redirect"]
    assert len(or_obs) == 1  # orphaned duplicate evidence pruned too
    assert len(report.targets_scanned) == 3


def test_origin_scoped_checks_probe_once_per_origin():
    """sensitive_paths is origin-scoped: N crawled URLs on one host must not
    multiply the probes — each sensitive path is requested exactly once."""
    from challenger.config import SensitivePathsConfig

    requested_paths: list[str] = []
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None

    def _request(method, target, **kwargs):
        requested_paths.append(target.path)
        return NetworkResponse(
            status_code=404, headers=[], body=b"NF",
            final_url=f"https://lab.test{target.path}",
        )

    transport_mock.request.side_effect = _request

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sensitive_paths=SensitivePathsConfig(enabled=True),
        ),
        targets=["https://lab.test/a", "https://lab.test/b", "https://lab.test/c"],
    )

    report = run_scan(config, transport=transport_mock)

    git_probes = [p for p in requested_paths if p == "/.git/config"]
    assert len(git_probes) == 1  # probed once, not once per target

    sp_findings = [f for f in report.findings if f.check == "sensitive_paths"]
    keys = [f.stable_key for f in sp_findings]
    assert len(keys) == len(set(keys))  # no repeated logical findings


def test_config_summary_records_enabled_checks_equal_to_executed_list():
    """config_summary must record all executed checks even when some emit 0 findings."""
    from challenger.config import FingerprintTechConfig, WAFFingerprintConfig

    resp = NetworkResponse(
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=b"<html><body>ok</body></html>",
        final_url="https://lab.test/",
    )
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=True),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            fingerprint_tech=FingerprintTechConfig(enabled=True, use_builtin_dataset=False),
            waf_fingerprint=WAFFingerprintConfig(enabled=True),
        ),
        targets=["https://lab.test/"],
    )

    report = run_scan(config, transport=_mock_transport({"/": resp}))

    executed = sorted(report.kill_chain["execution_order"])
    assert len(executed) == 4  # headers, cookies, fingerprint_tech, waf_fingerprint
    assert report.config_summary["enabled_checks"] == executed
    assert report.config_summary["checks_enabled"] == len(executed)


def test_origin_scoped_checks_attributed_to_origin_root_or_configured_path():
    """Origin-scoped checks must probe and be attributed to the origin root (or
    explicitly configured path), never whichever crawled URL claimed them first."""
    from challenger.config import (
        MultiAccountIDORConfig,
        ResetPoisoningConfig,
        SensitivePathsConfig,
    )

    probed_by_check: list[tuple[str, str]] = []
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    def _request(method, target, **kwargs):
        probed_by_check.append((method, target.path))
        if target.path == "/.env":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/plain")],
                body=b"APP_KEY=secret123\n",
                final_url="https://lab.test/.env",
            )
        if target.path == "/api/private/1":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/json")],
                body=b'{"secret":"account_a_data"}',
                final_url="https://lab.test/api/private/1",
            )
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b"<html><body>ok</body></html>",
            final_url=f"https://lab.test{target.path}",
        )

    transport_mock.request.side_effect = _request

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sensitive_paths=SensitivePathsConfig(enabled=True, paths=[".env"]),
            reset_poisoning=ResetPoisoningConfig(enabled=True),
            multi_account_idor=MultiAccountIDORConfig(
                enabled=True,
                path="/api/private/1",
                account_a_headers={"Authorization": "Bearer A"},
                account_b_headers={"Authorization": "Bearer B"},
            ),
        ),
        targets=["https://lab.test/ftp/eastere.gg", "https://lab.test/rest/admin"],
    )

    report = run_scan(config, transport=transport_mock)

    rp_findings = [f for f in report.findings if f.check == "reset_poisoning"]
    rp_obs = [o for o in report.observations if o.check == "reset_poisoning"]
    assert rp_findings and rp_obs
    assert rp_findings[0].target_url in {"https://lab.test/", rp_obs[0].target_url}
    assert "/ftp/eastere.gg" not in rp_findings[0].target_url
    assert rp_obs[0].target_url == "https://lab.test/reset"
    assert rp_obs[0].evidence.get("probed_url") == "https://lab.test/reset"

    sp_findings = [f for f in report.findings if f.check == "sensitive_paths"]
    sp_obs = [o for o in report.observations if o.check == "sensitive_paths"]
    assert sp_findings and sp_obs
    assert sp_findings[0].target_url == "https://lab.test/.env"
    assert sp_obs[0].evidence.get("probed_url") == "https://lab.test/.env"

    bola_findings = [f for f in report.findings if f.check == "multi_account_idor"]
    bola_obs = [o for o in report.observations if o.check == "multi_account_idor"]
    assert bola_findings and bola_obs
    assert bola_findings[0].target_url == "https://lab.test/api/private/1"
    assert bola_obs[0].target_url == "https://lab.test/api/private/1"
    assert bola_obs[0].evidence.get("probed_url") == "https://lab.test/api/private/1"


def test_finding_auth_context_compat_transition_and_runner_stamping():
    from challenger.config import MultiAccountIDORConfig
    from challenger.models import Confidence, Finding, FindingStatus

    # 1. Backward compat: old Finding JSON without auth_context loads with None
    legacy_dict = {
        "id": "f-old",
        "run_id": "run-old",
        "check": "headers",
        "status": "confirmed",
        "severity": "low",
        "confidence": "high",
        "rationale": "Missing CSP",
        "verification_predicate": "true",
        "observation_ids": [],
        "timestamp": "2026-01-01T00:00:00Z",
    }
    legacy = Finding.model_validate(legacy_dict)
    assert legacy.auth_context is None

    # 2. Transition preserves auth_context
    stamped = legacy.model_copy(update={"auth_context": "authenticated"})
    transitioned = stamped.transition(FindingStatus.rejected, severity=None)
    assert transitioned.auth_context == "authenticated"

    # 3. Runner central stamping: unauthenticated vs cross_account vs authenticated
    def _scan_with_idor(resp_a, resp_b, resp_anon):
        transport_mock = MagicMock(spec=PinnedTransport)
        transport_mock.audit_log = MagicMock(events=[])
        transport_mock.ssl_context_factory = None
        transport_mock.resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

        def _req(method, target, **kwargs):
            hdrs = dict(kwargs.get("headers") or {})
            if target.path == "/api/obj":
                if hdrs.get("Authorization") == "Bearer A":
                    return resp_a
                if hdrs.get("Authorization") == "Bearer B":
                    return resp_b
                return resp_anon
            return NetworkResponse(
                status_code=200, headers=[("Content-Type", "text/html")], body=b"ok", final_url="https://lab.test/"
            )

        transport_mock.request.side_effect = _req
        cfg = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["lab.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [443]},
            ),
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=True),
                cookies=ToggleCheckConfig(enabled=False),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
                multi_account_idor=MultiAccountIDORConfig(
                    enabled=True,
                    path="/api/obj",
                    account_a_headers={"Authorization": "Bearer A"},
                    account_b_headers={"Authorization": "Bearer B"},
                ),
            ),
            targets=["https://lab.test/"],
        )
        return run_scan(cfg, transport=transport_mock)

    ok_a = NetworkResponse(status_code=200, headers=[], body=b'{"owner":"alice","secret":"xyz"}', final_url="https://lab.test/api/obj")
    deny = NetworkResponse(status_code=403, headers=[], body=b"forbidden", final_url="https://lab.test/api/obj")

    # Case A: cross-account access confirmed -> cross_account; headers -> unauthenticated
    rep_cross = _scan_with_idor(ok_a, ok_a, deny)
    hdrs_f = [f for f in rep_cross.findings if f.check == "headers"]
    assert hdrs_f and all(f.auth_context == "unauthenticated" for f in hdrs_f)
    bola_cross = [f for f in rep_cross.findings if f.check == "multi_account_idor"][0]
    assert bola_cross.reason_code == "cross_account_object_access"
    assert bola_cross.auth_context == "cross_account"

    # Case B: public without auth -> unauthenticated
    rep_pub = _scan_with_idor(ok_a, ok_a, ok_a)
    bola_pub = [f for f in rep_pub.findings if f.check == "multi_account_idor"][0]
    assert bola_pub.reason_code == "object_public_without_auth"
    assert bola_pub.auth_context == "unauthenticated"

    # Case C: account A fails baseline -> authenticated (A credentials tested)
    rep_fail = _scan_with_idor(deny, deny, deny)
    bola_fail = [f for f in rep_fail.findings if f.check == "multi_account_idor"][0]
    assert bola_fail.reason_code == "ownership_baseline_failed"
    assert bola_fail.auth_context == "authenticated"


def test_crawled_js_bundles_scanned_by_secrets_and_js_deps_only():
    """Item 1.4: Crawled same-origin JS bodies reach secrets_scan & js_dependency_scan without entering targets_to_scan."""
    from challenger.config import CrawlerConfig, JSDependencyScanConfig, SecretsConfig, XSSCheckConfig

    fake_aws_key = "AKIA" + "X7Q2M9RZ4BCD8WYP"
    html = (
        b"<html><head>"
        b'<script src="/static/app.js"></script>'
        b'<script src="/vendor/bundle.js"></script>'
        b"</head><body><a href=\"/about\">About</a></body></html>"
    )
    app_js = f'const cfg = {{ awsKey: "{fake_aws_key}", endpoint: "/api/v1/health" }};\n'.encode()
    vendor_js = b"/*! jQuery v3.4.1 | (c) JS Foundation */\nwindow.jQuery = {};\n"

    requested_paths: list[tuple[str, str, str]] = []
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    def _req(method, target, **kwargs):
        requested_paths.append((method, target.path, target.query))
        if target.path == "/static/app.js":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/javascript")],
                body=app_js,
                final_url="https://lab.test/static/app.js",
            )
        if target.path == "/vendor/bundle.js":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/javascript")],
                body=vendor_js,
                final_url="https://lab.test/vendor/bundle.js",
            )
        if target.path == "/about":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=b"<html><body>About</body></html>",
                final_url="https://lab.test/about",
            )
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=html,
            final_url="https://lab.test/",
        )

    transport_mock.request.side_effect = _req
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        crawler=CrawlerConfig(enabled=True, js_mining=True, max_pages=10, max_depth=1),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            xss=XSSCheckConfig(enabled=True),
            secrets=SecretsConfig(enabled=True),
            js_dependency_scan=JSDependencyScanConfig(enabled=True),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock.config = cfg

    report = run_scan(cfg, transport=transport_mock)

    # 1. JS bundle URLs must NOT enter targets_scanned or receive active probe queries
    assert not any(u.endswith(".js") for u in report.targets_scanned)
    js_requests = [r for r in requested_paths if r[1].endswith(".js")]
    assert len(js_requests) == 2
    assert all(m == "GET" and q == "" for m, _, q in js_requests)

    # 2. secrets_scan confirms leaked key in /static/app.js with redacted evidence only
    secret_findings = [
        f for f in report.findings
        if f.check == "secrets_scan" and f.status == FindingStatus.confirmed
    ]
    assert len(secret_findings) == 1
    assert secret_findings[0].target_url == "https://lab.test/static/app.js"
    assert secret_findings[0].auth_context == "unauthenticated"
    assert fake_aws_key not in report.model_dump_json()

    # 3. js_dependency_scan confirms vulnerable jQuery banner in /vendor/bundle.js
    js_dep_findings = [
        f for f in report.findings
        if f.check == "js_dependency_scan" and f.status == FindingStatus.confirmed
    ]
    assert len(js_dep_findings) == 1
    assert js_dep_findings[0].rule_id == "vulnerable_js_library"
    assert js_dep_findings[0].target_url == "https://lab.test/vendor/bundle.js"
    assert "CVE-2020-11022" in js_dep_findings[0].references
    assert js_dep_findings[0].auth_context == "unauthenticated"


def test_crawled_js_bundles_respect_size_cap():
    """Item 1.4: JS bundle inspection enforces a byte cap before running secrets_scan."""
    from challenger.config import CrawlerConfig, SecretsConfig

    fake_aws_key = "AKIA" + "X7Q2M9RZ4BCD8WYP"
    oversized_js = (b"// " + b"A" * 200 + b"\n" + f'const secret = "{fake_aws_key}";\n'.encode())
    html = b'<html><head><script src="/static/huge.js"></script></head><body>Ok</body></html>'

    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    def _req(method, target, **kwargs):
        if target.path == "/static/huge.js":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/javascript")],
                body=oversized_js,
                final_url="https://lab.test/static/huge.js",
            )
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=html,
            final_url="https://lab.test/",
        )

    transport_mock.request.side_effect = _req
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        limits=LimitsConfig(max_response_bytes=128),
        crawler=CrawlerConfig(enabled=True, js_mining=True, max_pages=5, max_depth=1),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            secrets=SecretsConfig(enabled=True),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock.config = cfg

    report = run_scan(cfg, transport=transport_mock)
    assert not any(f.check == "secrets_scan" and f.status == FindingStatus.confirmed for f in report.findings)
    assert fake_aws_key not in report.model_dump_json()


def test_runner_sensitive_paths_flags_crawled_and_js_mined_artifacts():
    """Item 2.3 integration: runner feeds crawled & JS-mined URLs into sensitive_paths."""
    from challenger.config import CrawlerConfig, SensitivePathsConfig

    html = b'<html><head><script src="/app.js"></script></head><body><a href="/ftp">FTP</a></body></html>'
    js_body = b'const dumpUrl = "/backups/dump.tar.gz";'
    ftp_listing = b"<html><head><title>Index of /ftp</title></head><body><h1>Index of /ftp</h1><a href='readme.txt'>readme.txt</a></body></html>"
    gz_dump = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03secret_tar_payload"

    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    def _req(method, target, **kwargs):
        if target.path == "/app.js":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "application/javascript")], body=js_body, final_url="https://lab.test/app.js")
        if target.path == "/ftp":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "text/html")], body=ftp_listing, final_url="https://lab.test/ftp")
        if target.path == "/backups/dump.tar.gz":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "application/gzip")], body=gz_dump, final_url="https://lab.test/backups/dump.tar.gz")
        if target.path == "/":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "text/html")], body=html, final_url="https://lab.test/")
        return NetworkResponse(status_code=404, headers=[("Content-Type", "text/plain")], body=b"not found", final_url=f"https://lab.test{target.path}")

    transport_mock.request.side_effect = _req
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        crawler=CrawlerConfig(enabled=True, js_mining=True, max_pages=10, max_depth=2),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sensitive_paths=SensitivePathsConfig(enabled=True, paths=["robots.txt"]),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock.config = cfg

    report = run_scan(cfg, transport=transport_mock)
    sp_confirmed = {f.stable_key: f for f in report.findings if f.check == "sensitive_paths" and f.status == FindingStatus.confirmed}
    assert "ftp" in sp_confirmed
    assert sp_confirmed["ftp"].target_url == "https://lab.test/ftp"
    assert "backups/dump.tar.gz" in sp_confirmed
    assert sp_confirmed["backups/dump.tar.gz"].target_url == "https://lab.test/backups/dump.tar.gz"
    assert "secret_tar_payload" not in report.model_dump_json()


def test_runner_populates_attack_surface_endpoints_without_extra_probes_or_consumption():
    """Item 2.5: Populate read-only attack_surface.endpoints from crawl/js/openapi without extra probes or check consumption."""
    from challenger.config import CrawlerConfig, SensitivePathsConfig, XSSCheckConfig

    html = (
        b'<html><head><script src="/app.js"></script></head>'
        b'<body><form method="POST" action="/login"><input name="user"><input name="pass"></form></body></html>'
    )
    js_body = b'axios.post("/api/checkout", { coupon: c, qty: 1 });'
    openapi_doc = (
        b'{"openapi":"3.0.1","paths":{"/api/admin/export":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"format":{"type":"string"}}}}}}}}}}'
    )

    requested_paths: list[str] = []
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    def _req(method, target, **kwargs):
        requested_paths.append(target.path)
        if target.path == "/app.js":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "application/javascript")], body=js_body, final_url="https://lab.test/app.js")
        if target.path == "/openapi.json":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "application/json")], body=openapi_doc, final_url="https://lab.test/openapi.json")
        if target.path == "/":
            return NetworkResponse(status_code=200, headers=[("Content-Type", "text/html")], body=html, final_url="https://lab.test/")
        return NetworkResponse(status_code=404, headers=[("Content-Type", "text/plain")], body=b"not found", final_url=f"https://lab.test{target.path}")

    transport_mock.request.side_effect = _req
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        crawler=CrawlerConfig(enabled=True, js_mining=True, collect_forms=True, max_pages=10, max_depth=1),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            xss=XSSCheckConfig(enabled=True),
            sensitive_paths=SensitivePathsConfig(enabled=True, paths=["openapi.json"]),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock.config = cfg

    report = run_scan(cfg, transport=transport_mock)
    endpoints = report.attack_surface.get("endpoints", [])
    by_key = {(e["url"], e["method"], e["source"]): e["params"] for e in endpoints}

    assert by_key[("https://lab.test/login", "POST", "form")] == ["user", "pass"]
    assert by_key[("https://lab.test/api/checkout", "POST", "js-mining")] == ["coupon", "qty"]
    assert by_key[("https://lab.test/api/admin/export", "POST", "openapi")] == ["format"]

    # Must NOT probe openapi.json twice and must NOT consume /api/admin/export in active checks yet
    assert requested_paths.count("/openapi.json") == 1
    assert "/api/admin/export" not in requested_paths


def test_parallel_timing_confirmation_reverified_serially_is_marked():
    """Item 3.1: Parallel timing confirmation that reproduces serially gets marked for exploitable_by_anyone."""
    from challenger.config import LimitsConfig, ParamProbeCheckConfig, VerificationConfig
    from challenger.report import is_exploitable_by_anyone

    class _FakeSleepTransport:
        audit_log = MagicMock(events=[])
        ssl_context_factory = None
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

        def request(self, method, target, **kwargs):
            q = target.query or ""
            elapsed = 2500.0 if "sleep" in q.lower() else 10.0
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=b"<html>ok</html>",
                final_url=f"https://lab.test{target.path}",
                elapsed_ms=elapsed,
            )

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"], allowed_ports_by_scheme={"https": [443]}),
        limits=LimitsConfig(max_concurrent_targets=2, requests_per_second=100.0),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            cmdi=ParamProbeCheckConfig(enabled=True),
        ),
        verification=VerificationConfig(timing_reverify_enabled=True),
        targets=["https://lab.test/a?host=127.0.0.1", "https://lab.test/b?host=127.0.0.1"],
    )
    report = run_scan(cfg, transport=_FakeSleepTransport())
    cmdi_confirmed = [f for f in report.findings if f.rule_id == "cmdi_time_based" and f.status == FindingStatus.confirmed]
    assert cmdi_confirmed
    assert all(is_exploitable_by_anyone(f) for f in cmdi_confirmed)








