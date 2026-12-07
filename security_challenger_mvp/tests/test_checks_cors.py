from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.cors import CorsCheck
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
from challenger.net.ratelimit import RateLimitExceeded
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("cors-pki")
    return PKIFixture(tmp_path)


def make_mock_transport(responses_by_origin: dict[str, NetworkResponse | Exception]) -> MagicMock:
    transport = MagicMock(spec=PinnedTransport)

    def request_mock(method: str, target: Target, *, headers=None, body=None):
        origin = None
        if headers:
            for k, v in headers:
                if k.lower() == "origin":
                    origin = v
                    break
        resp = responses_by_origin.get(origin)
        if isinstance(resp, Exception):
            raise resp
        return resp

    transport.request.side_effect = request_mock
    return transport


def make_context(transport: MagicMock) -> CheckContext:
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        checks=ChecksConfig(cors=ToggleCheckConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    return CheckContext(
        run_id="cors-test-run",
        target=Target("https", "lab.test", 443),
        response=None,
        config=config,
        transport=transport,
        now=lambda: datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc),
    )


def test_cors_both_reflected_with_credentials():
    # Both A and B reflected with ACAC: true
    resp_a = NetworkResponse(
        status_code=200,
        headers=[
            ("Access-Control-Allow-Origin", "https://evil.invalid"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin"),
        ],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resp_b = NetworkResponse(
        status_code=200,
        headers=[
            ("Access-Control-Allow-Origin", "https://attacker.invalid"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin"),
        ],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resp_c = NetworkResponse(
        status_code=200,
        headers=[],
        body=b"OK",
        final_url="https://lab.test/",
    )
    transport = make_mock_transport({
        "https://evil.invalid": resp_a,
        "https://attacker.invalid": resp_b,
        "null": resp_c,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.confirmed
    assert two_marker.severity == Severity.high
    assert two_marker.confidence == Confidence.high
    assert two_marker.reason_code == "reflected_with_credentials"
    assert "tested simple-request response behavior" in two_marker.rationale

    # null origin was not reflected -> rejected
    null_f = [f for f in res.findings if "null-origin" in f.id][0]
    assert null_f.status == FindingStatus.rejected


def test_cors_both_reflected_no_credentials():
    resp_a = NetworkResponse(
        status_code=200,
        headers=[("Access-Control-Allow-Origin", "https://evil.invalid")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resp_b = NetworkResponse(
        status_code=200,
        headers=[("Access-Control-Allow-Origin", "https://attacker.invalid")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resp_c = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    transport = make_mock_transport({
        "https://evil.invalid": resp_a,
        "https://attacker.invalid": resp_b,
        "null": resp_c,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.confirmed
    assert two_marker.severity == Severity.low
    assert two_marker.confidence == Confidence.high
    assert two_marker.reason_code == "reflected_no_credentials"


def test_cors_one_marker_reflected_inconclusive():
    resp_a = NetworkResponse(
        status_code=200,
        headers=[("Access-Control-Allow-Origin", "https://evil.invalid")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resp_b = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    resp_c = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    transport = make_mock_transport({
        "https://evil.invalid": resp_a,
        "https://attacker.invalid": resp_b,
        "null": resp_c,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.inconclusive
    assert two_marker.reason_code == "origin_dependent_behavior"


def test_cors_neither_reflected_rejected():
    resp = NetworkResponse(
        status_code=200,
        headers=[("Access-Control-Allow-Origin", "https://trusted.example.com")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    transport = make_mock_transport({
        "https://evil.invalid": resp,
        "https://attacker.invalid": resp,
        "null": resp,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.rejected

    null_f = [f for f in res.findings if "null-origin" in f.id][0]
    assert null_f.status == FindingStatus.rejected


def test_cors_malformed_duplicate_headers():
    resp_a = NetworkResponse(
        status_code=200,
        headers=[
            ("Access-Control-Allow-Origin", "https://evil.invalid"),
            ("Access-Control-Allow-Origin", "https://attacker.invalid"),
        ],
        body=b"OK",
        final_url="https://lab.test/",
    )
    resp_b = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    resp_c = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    transport = make_mock_transport({
        "https://evil.invalid": resp_a,
        "https://attacker.invalid": resp_b,
        "null": resp_c,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.inconclusive
    assert two_marker.reason_code == "malformed_cors_headers"


def test_cors_wildcard_with_credentials_invalid():
    resp = NetworkResponse(
        status_code=200,
        headers=[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
        body=b"OK",
        final_url="https://lab.test/",
    )
    transport = make_mock_transport({
        "https://evil.invalid": resp,
        "https://attacker.invalid": resp,
        "null": resp,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    # Reflected predicate is rejected (wildcard is not reflection)
    assert two_marker.status == FindingStatus.rejected

    # Observation wildcard_with_credentials_invalid recorded
    wildcard_obs = [o for o in res.observations if o.kind == "wildcard_with_credentials_invalid"]
    assert len(wildcard_obs) >= 1


def test_cors_null_origin_independence():
    # A and B neither reflected -> rejected
    resp_ab = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    # null reflected with credentials
    resp_c = NetworkResponse(
        status_code=200,
        headers=[
            ("Access-Control-Allow-Origin", "null"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
        body=b"OK",
        final_url="https://lab.test/",
    )
    transport = make_mock_transport({
        "https://evil.invalid": resp_ab,
        "https://attacker.invalid": resp_ab,
        "null": resp_c,
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.rejected

    null_f = [f for f in res.findings if "null-origin" in f.id][0]
    assert null_f.status == FindingStatus.confirmed
    assert null_f.severity == Severity.high
    assert null_f.confidence == Confidence.high
    assert null_f.reason_code == "null_origin_with_credentials"


def test_cors_request_failed_error():
    transport = make_mock_transport({
        "https://evil.invalid": OSError("Connection reset"),
        "https://attacker.invalid": NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/"),
        "null": NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/"),
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.error
    assert two_marker.reason_code == "request_failed"


def test_cors_rate_limited_error():
    transport = make_mock_transport({
        "https://evil.invalid": RateLimitExceeded("Rate limit exceeded"),
        "https://attacker.invalid": NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/"),
        "null": NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/"),
    })
    ctx = make_context(transport)
    res = CorsCheck().run(ctx)

    two_marker = [f for f in res.findings if "two-marker" in f.id][0]
    assert two_marker.status == FindingStatus.error
    assert two_marker.reason_code == "rate_limited"


def test_cors_marker_origins_never_connected(pki):
    """Assert marker domains are never connected to (only target pinned IP connects)."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        cors_mode="reflect_credentials",
        response_body=b"OK",
    )
    connected_ips: list[tuple[str, int]] = []
    resolved_hostnames: list[str] = []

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

        class TrackingResolver(FakeResolver):
            def resolve(self, hostname: str, port: int) -> list[str]:
                resolved_hostnames.append(hostname)
                return super().resolve(hostname, port)

        import ssl
        def test_ssl_ctx():
            ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        transport = PinnedTransport(
            config,
            resolver=TrackingResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
            connect_observer=lambda ip, port: connected_ips.append((ip, port)),
        )

        ctx = CheckContext(
            run_id="tracking-cors",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )

        res = CorsCheck().run(ctx)

        # 6 probes were made (3 simple GET probes + 3 OPTIONS preflight probes)
        assert len(connected_ips) == 6
        # Every single connection was strictly to 127.0.0.1 on the server port
        for ip, port in connected_ips:
            assert ip == "127.0.0.1"
            assert port == server.port

        # Resolver was ONLY ever called for lab.test, NEVER for marker domains
        assert set(resolved_hostnames) == {"lab.test"}
        for marker in ["evil.invalid", "attacker.invalid"]:
            assert marker not in resolved_hostnames

        # Both markers reflected with credentials on fixture
        two_marker = [f for f in res.findings if "two-marker" in f.id][0]
        assert two_marker.status == FindingStatus.confirmed
        assert two_marker.reason_code == "reflected_with_credentials"

    finally:
        server.close()


def test_cors_preflight_permissive_variant(pki):
    """Fixture variant 1: Permissive preflight allows method GET, content-type header, and origin reflection."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, cors_mode="preflight_permissive")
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
        ctx = CheckContext(
            run_id="preflight-permissive-run",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )
        res = CorsCheck().run(ctx)
        pf_f = [f for f in res.findings if f.rule_id == "cors_preflight"][0]
        assert pf_f.status == FindingStatus.confirmed
        assert pf_f.severity == Severity.high
        assert pf_f.reason_code == "preflight_permissive_with_credentials"
        assert "preflight permits arbitrary origin" in pf_f.rationale

        pf_obs = [o for o in res.observations if o.kind == "cors_preflight_response"]
        assert len(pf_obs) == 3
        for obs in pf_obs:
            assert obs.evidence["allows_method_get"] is True
            assert obs.evidence["allows_header_content_type"] is True
            assert obs.evidence["preflight_status"] == "permissive"
    finally:
        server.close()


def test_cors_preflight_restrictive_variant(pki):
    """Fixture variant 2: Restrictive preflight omits GET and content-type."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, cors_mode="preflight_restrictive")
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
        ctx = CheckContext(
            run_id="preflight-restrictive-run",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )
        res = CorsCheck().run(ctx)
        pf_f = [f for f in res.findings if f.rule_id == "cors_preflight"][0]
        assert pf_f.status == FindingStatus.rejected
        assert pf_f.reason_code == "preflight_restrictive"

        pf_obs = [o for o in res.observations if o.kind == "cors_preflight_response"]
        assert len(pf_obs) == 3
        for obs in pf_obs:
            assert obs.evidence["allows_method_get"] is False
            assert obs.evidence["allows_header_content_type"] is False
            assert obs.evidence["preflight_status"] == "restrictive"
    finally:
        server.close()


def test_cors_preflight_missing_variant(pki):
    """Fixture variant 3: Missing preflight response omits CORS headers on OPTIONS."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, cors_mode="preflight_missing")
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
        ctx = CheckContext(
            run_id="preflight-missing-run",
            target=Target("https", "lab.test", server.port),
            response=None,
            config=config,
            transport=transport,
        )
        res = CorsCheck().run(ctx)
        pf_f = [f for f in res.findings if f.rule_id == "cors_preflight"][0]
        assert pf_f.status == FindingStatus.rejected
        assert pf_f.reason_code == "preflight_missing"

        pf_obs = [o for o in res.observations if o.kind == "cors_preflight_response"]
        assert len(pf_obs) == 3
        for obs in pf_obs:
            assert obs.evidence["preflight_status"] == "missing"
    finally:
        server.close()


def test_cors_regex_bypass_suffix_and_prefix_with_credentials():
    deny_resp = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    for bypass_origin in (
        "https://lab.test.evil.invalid",
        "https://evil-lab.test",
        "https://labxtest",
    ):
        bypass_resp = NetworkResponse(
            status_code=200,
            headers=[
                ("Access-Control-Allow-Origin", bypass_origin),
                ("Access-Control-Allow-Credentials", "true"),
                ("Vary", "Origin"),
            ],
            body=b"OK",
            final_url="https://lab.test/",
        )
        transport = make_mock_transport({
            "https://evil.invalid": deny_resp,
            "https://attacker.invalid": deny_resp,
            "null": deny_resp,
            bypass_origin: bypass_resp,
        })
        res = CorsCheck().run(make_context(transport))
        regex_f = [f for f in res.findings if f.stable_key == "regex_bypass_reflection"]
        assert len(regex_f) == 1, f"expected regex_bypass finding for {bypass_origin}"
        assert regex_f[0].status == FindingStatus.confirmed
        assert regex_f[0].severity == Severity.high
        assert regex_f[0].reason_code == "regex_bypass_with_credentials"


def test_cors_regex_bypass_no_credentials_is_low():
    deny_resp = NetworkResponse(status_code=200, headers=[], body=b"OK", final_url="https://lab.test/")
    bypass_resp = NetworkResponse(
        status_code=200,
        headers=[("Access-Control-Allow-Origin", "https://evil-lab.test")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    transport = make_mock_transport({
        "https://evil.invalid": deny_resp,
        "https://attacker.invalid": deny_resp,
        "null": deny_resp,
        "https://evil-lab.test": bypass_resp,
    })
    res = CorsCheck().run(make_context(transport))
    regex_f = [f for f in res.findings if f.stable_key == "regex_bypass_reflection"]
    assert len(regex_f) == 1
    assert regex_f[0].status == FindingStatus.confirmed
    assert regex_f[0].severity == Severity.low
    assert regex_f[0].reason_code == "regex_bypass_no_credentials"
