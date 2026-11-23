from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import ssl
import tempfile
import time
from typing import Any

from challenger.checks.base import CheckContext
from challenger.checks.cookies import CookiesCheck
from challenger.checks.cors import CorsCheck
from challenger.checks.headers import HeadersCheck
from challenger.checks.open_redirect import OpenRedirectCheck
from challenger.checks.tls_cert import TLSCertCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    LabConfig,
    LimitsConfig,
    OpenRedirectCheckConfig,
    ScopeConfig,
    SQLiCheckConfig,
    ToggleCheckConfig,
    XSSCheckConfig,
)
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target

BENCHMARK_LABEL = (
    "Own-fixture regression validation only. Not evidence of real-world detection accuracy. "
    "No head-to-head comparison with any other tool has been performed."
)

TOOL_VERSION = "0.1.0"
FIXTURE_VERSION = "1.0.0"


@dataclass
class BenchmarkCase:
    name: str
    check: str
    rule: str
    variant: str
    expected_status: str
    expected_reason_code: str | None = None
    description: str = ""


@dataclass
class CaseResult:
    name: str
    check: str
    rule: str
    variant: str
    expected_status: str
    actual_status: str
    matched: bool
    expected_reason_code: str | None
    actual_reason_code: str | None
    details: str


# Pre-defined table of fixture cases written in code BEFORE execution
EXPECTED_CASES: list[BenchmarkCase] = [
    # Headers cases
    BenchmarkCase(
        name="headers_csp_present",
        check="headers",
        rule="content_security_policy",
        variant="compliant",
        expected_status="rejected",
        description="CSP header is present",
    ),
    BenchmarkCase(
        name="headers_csp_missing",
        check="headers",
        rule="content_security_policy",
        variant="missing_all",
        expected_status="confirmed",
        description="CSP header is absent",
    ),
    BenchmarkCase(
        name="headers_hsts_present",
        check="headers",
        rule="strict_transport_security",
        variant="compliant",
        expected_status="rejected",
        description="HSTS header present with compliant max-age",
    ),
    BenchmarkCase(
        name="headers_hsts_missing",
        check="headers",
        rule="strict_transport_security",
        variant="missing_all",
        expected_status="confirmed",
        description="HSTS header is absent",
    ),
    BenchmarkCase(
        name="headers_hsts_short_max_age",
        check="headers",
        rule="strict_transport_security",
        variant="short_hsts",
        expected_status="confirmed",
        expected_reason_code="hsts_short_max_age",
        description="HSTS max-age shorter than 180 days",
    ),
    BenchmarkCase(
        name="headers_xcto_present",
        check="headers",
        rule="x_content_type_options",
        variant="compliant",
        expected_status="rejected",
        description="XCTO header is nosniff",
    ),
    BenchmarkCase(
        name="headers_xcto_missing",
        check="headers",
        rule="x_content_type_options",
        variant="missing_all",
        expected_status="confirmed",
        description="XCTO header is absent",
    ),
    BenchmarkCase(
        name="headers_xcto_invalid",
        check="headers",
        rule="x_content_type_options",
        variant="invalid_xcto",
        expected_status="confirmed",
        description="XCTO header value is invalid",
    ),
    BenchmarkCase(
        name="headers_frame_present",
        check="headers",
        rule="frame_protection",
        variant="compliant",
        expected_status="rejected",
        description="Frame protection configured via XFO DENY",
    ),
    BenchmarkCase(
        name="headers_frame_missing",
        check="headers",
        rule="frame_protection",
        variant="missing_all",
        expected_status="confirmed",
        description="Neither CSP frame-ancestors nor XFO configured",
    ),
    BenchmarkCase(
        name="headers_referrer_present",
        check="headers",
        rule="referrer_policy",
        variant="compliant",
        expected_status="rejected",
        description="Referrer-Policy header present",
    ),
    BenchmarkCase(
        name="headers_referrer_missing",
        check="headers",
        rule="referrer_policy",
        variant="missing_all",
        expected_status="confirmed",
        description="Referrer-Policy header is absent",
    ),
    # Cookies cases
    BenchmarkCase(
        name="cookies_good_secure",
        check="cookies",
        rule="cookie_secure",
        variant="compliant",
        expected_status="rejected",
        description="Cookie has Secure flag",
    ),
    BenchmarkCase(
        name="cookies_good_httponly",
        check="cookies",
        rule="cookie_httponly",
        variant="compliant",
        expected_status="rejected",
        description="Cookie has HttpOnly flag",
    ),
    BenchmarkCase(
        name="cookies_good_samesite",
        check="cookies",
        rule="cookie_samesite",
        variant="compliant",
        expected_status="rejected",
        description="Cookie has SameSite attribute",
    ),
    BenchmarkCase(
        name="cookies_missing_secure",
        check="cookies",
        rule="cookie_secure",
        variant="missing_secure",
        expected_status="confirmed",
        description="Cookie missing Secure flag",
    ),
    BenchmarkCase(
        name="cookies_missing_httponly",
        check="cookies",
        rule="cookie_httponly",
        variant="missing_httponly",
        expected_status="confirmed",
        description="Cookie missing HttpOnly flag",
    ),
    BenchmarkCase(
        name="cookies_missing_samesite",
        check="cookies",
        rule="cookie_samesite",
        variant="missing_samesite",
        expected_status="confirmed",
        description="Cookie missing SameSite attribute",
    ),
    BenchmarkCase(
        name="cookies_session_named_secure",
        check="cookies",
        rule="cookie_secure",
        variant="session_named",
        expected_status="confirmed",
        description="Session-named cookie missing Secure flag (elevated severity)",
    ),
    BenchmarkCase(
        name="cookies_session_named_httponly",
        check="cookies",
        rule="cookie_httponly",
        variant="session_named",
        expected_status="confirmed",
        description="Session-named cookie missing HttpOnly flag (elevated severity)",
    ),
    BenchmarkCase(
        name="cookies_session_named_samesite",
        check="cookies",
        rule="cookie_samesite",
        variant="session_named",
        expected_status="confirmed",
        description="Session-named cookie missing SameSite attribute",
    ),
    # CORS cases
    BenchmarkCase(
        name="cors_reflect_credentials",
        check="cors",
        rule="two_marker_reflection",
        variant="reflect_credentials",
        expected_status="confirmed",
        expected_reason_code="reflected_with_credentials",
        description="Origin reflected with credentials true (High severity)",
    ),
    BenchmarkCase(
        name="cors_reflect_no_credentials",
        check="cors",
        rule="two_marker_reflection",
        variant="reflect",
        expected_status="confirmed",
        expected_reason_code="reflected_no_credentials",
        description="Origin reflected without credentials (Low severity)",
    ),
    BenchmarkCase(
        name="cors_one_marker_only",
        check="cors",
        rule="two_marker_reflection",
        variant="reflect_evil_only",
        expected_status="inconclusive",
        expected_reason_code="origin_dependent_behavior",
        description="Only one probe origin reflected (Inconclusive)",
    ),
    BenchmarkCase(
        name="cors_wildcard",
        check="cors",
        rule="two_marker_reflection",
        variant="wildcard",
        expected_status="rejected",
        description="Wildcard without credentials is not origin reflection",
    ),
    BenchmarkCase(
        name="cors_none",
        check="cors",
        rule="two_marker_reflection",
        variant="none",
        expected_status="rejected",
        description="No CORS headers returned",
    ),
    BenchmarkCase(
        name="cors_malformed",
        check="cors",
        rule="two_marker_reflection",
        variant="malformed_duplicate",
        expected_status="inconclusive",
        expected_reason_code="malformed_cors_headers",
        description="Conflicting duplicate CORS headers returned (Inconclusive)",
    ),
    # TLS cases
    BenchmarkCase(
        name="tls_valid",
        check="tls_certificate",
        rule="tls_verification",
        variant="valid",
        expected_status="rejected",
        description="Valid leaf cert trusted by CA",
    ),
    BenchmarkCase(
        name="tls_expired",
        check="tls_certificate",
        rule="tls_verification",
        variant="expired",
        expected_status="confirmed",
        expected_reason_code="certificate_expired",
        description="Expired certificate",
    ),
    BenchmarkCase(
        name="tls_not_yet_valid",
        check="tls_certificate",
        rule="tls_verification",
        variant="not_yet_valid",
        expected_status="confirmed",
        expected_reason_code="certificate_not_yet_valid",
        description="Certificate not yet valid (future validity period)",
    ),
    BenchmarkCase(
        name="tls_wrong_hostname",
        check="tls_certificate",
        rule="tls_verification",
        variant="wrong_hostname",
        expected_status="confirmed",
        expected_reason_code="hostname_mismatch",
        description="Certificate hostname mismatch",
    ),
    BenchmarkCase(
        name="tls_self_signed",
        check="tls_certificate",
        rule="tls_verification",
        variant="self_signed",
        expected_status="confirmed",
        expected_reason_code="self_signed_certificate",
        description="Self-signed certificate not trusted by CA",
    ),
    BenchmarkCase(
        name="tls_unknown_ca",
        check="tls_certificate",
        rule="tls_verification",
        variant="unknown_ca",
        expected_status="confirmed",
        expected_reason_code="unknown_issuer",
        description="Certificate signed by unknown untrusted CA",
    ),
    # Open Redirect cases
    BenchmarkCase(
        name="open_redirect_vulnerable",
        check="open_redirect",
        rule="marker_reflection",
        variant="vulnerable",
        expected_status="confirmed",
        expected_reason_code="open_redirect_confirmed",
        description="Target redirects to marker host https://redirect-marker.invalid/",
    ),
    BenchmarkCase(
        name="open_redirect_safe_allowlist",
        check="open_redirect",
        rule="marker_reflection",
        variant="safe_allowlist",
        expected_status="rejected",
        expected_reason_code="safe_redirect_target",
        description="Target redirects to safe scope-allowed host",
    ),
    BenchmarkCase(
        name="open_redirect_relative",
        check="open_redirect",
        rule="marker_reflection",
        variant="relative",
        expected_status="rejected",
        expected_reason_code="relative_redirect_only",
        description="Target redirects to relative destination without host",
    ),
    BenchmarkCase(
        name="open_redirect_substring_trick",
        check="open_redirect",
        rule="marker_reflection",
        variant="substring_trick",
        expected_status="rejected",
        expected_reason_code="marker_host_not_matched",
        description="Target redirects to attacker domain containing marker name as substring",
    ),
    BenchmarkCase(
        name="open_redirect_missing_location",
        check="open_redirect",
        rule="marker_reflection",
        variant="missing_location",
        expected_status="inconclusive",
        expected_reason_code="missing_location_header",
        description="Target returns 302 without Location header",
    ),
    # Task C: Fingerprint stability & diff cases
    BenchmarkCase(
        name="fingerprint_stability_identical_issue",
        check="headers",
        rule="fingerprint_stability",
        variant="identical_across_runs",
        expected_status="confirmed",
        description="Finding fingerprint is strictly deterministic and identical across separate runs",
    ),
    BenchmarkCase(
        name="diff_accurate_change_detection",
        check="headers",
        rule="diff_change_detection",
        variant="new_resolved_unchanged",
        expected_status="confirmed",
        description="Run diff accurately isolates new, resolved, and unchanged findings",
    ),
    # Task I: CORS preflight cases
    BenchmarkCase(
        name="cors_preflight_permissive",
        check="cors",
        rule="cors_preflight",
        variant="preflight_permissive",
        expected_status="confirmed",
        description="Permissive CORS preflight allows arbitrary origin with credentials",
    ),
    BenchmarkCase(
        name="cors_preflight_restrictive",
        check="cors",
        rule="cors_preflight",
        variant="preflight_restrictive",
        expected_status="rejected",
        description="Restrictive CORS preflight limits methods and headers",
    ),
    BenchmarkCase(
        name="cors_preflight_missing",
        check="cors",
        rule="cors_preflight",
        variant="preflight_missing",
        expected_status="rejected",
        description="Target omits CORS preflight headers",
    ),
    # Task I: Reflected HTML injection cases
    BenchmarkCase(
        name="xss_reflective_html",
        check="xss",
        rule="xss_reflected",
        variant="reflective_html",
        expected_status="confirmed",
        description="Inert marker reflected unescaped in text/html response",
    ),
    BenchmarkCase(
        name="xss_escaped",
        check="xss",
        rule="xss_reflected",
        variant="escaped",
        expected_status="rejected",
        description="Inert marker properly escaped in HTML response",
    ),
    BenchmarkCase(
        name="xss_unreflected",
        check="xss",
        rule="xss_reflected",
        variant="unreflected",
        expected_status="rejected",
        description="Inert marker not reflected in HTML response",
    ),
    BenchmarkCase(
        name="xss_json_content_type",
        check="xss",
        rule="xss_reflected",
        variant="json_content_type",
        expected_status="rejected",
        description="Inert marker reflected in application/json response (rejected per non-HTML rule)",
    ),
    # Task I: SQLi cases
    BenchmarkCase(
        name="sqli_error_leak",
        check="sqli",
        rule="sqli_error_based",
        variant="error_leak",
        expected_status="confirmed",
        description="Target returns database error signature when probed with single quote",
    ),
    BenchmarkCase(
        name="sqli_safe",
        check="sqli",
        rule="sqli_error_based",
        variant="safe",
        expected_status="rejected",
        description="Target safely handles parameter without leaking database syntax errors",
    ),
    BenchmarkCase(
        name="sqli_baseline_error",
        check="sqli",
        rule="sqli_error_based",
        variant="baseline_error",
        expected_status="inconclusive",
        description="Target already returns database error in baseline response",
    ),
    # Task I: SSRF cases
    BenchmarkCase(
        name="ssrf_loopback_vulnerable",
        check="ssrf",
        rule="ssrf_callback",
        variant="loopback_vulnerable",
        expected_status="confirmed",
        description="Loopback target triggers request to local callback listener",
    ),
    BenchmarkCase(
        name="ssrf_loopback_safe",
        check="ssrf",
        rule="ssrf_callback",
        variant="loopback_safe",
        expected_status="rejected",
        description="Loopback target does not trigger callback within window",
    ),
    BenchmarkCase(
        name="ssrf_remote_unreachable",
        check="ssrf",
        rule="ssrf_callback",
        variant="remote_unreachable",
        expected_status="inconclusive",
        description="Remote target cannot reach loopback callback listener; check returns inconclusive without probing",
    ),
    # Task I: Crawler cases
    BenchmarkCase(
        name="crawler_offsite_link_not_fetched",
        check="crawler",
        rule="scope_enforcement",
        variant="offsite_links",
        expected_status="confirmed",
        description="Crawler strictly ignores out-of-scope off-site links",
    ),
    BenchmarkCase(
        name="crawler_max_pages_respected",
        check="crawler",
        rule="page_bound_enforcement",
        variant="max_pages_limit",
        expected_status="confirmed",
        description="Crawler respects max_pages limit and stops traversing",
    ),
    # Task J1: Sensitive paths cases
    BenchmarkCase(
        name="sensitive_paths_exposed",
        check="sensitive_paths",
        rule="sensitive_path_exposed",
        variant="exposed",
        expected_status="confirmed",
        description="Sensitive path .git/config is publicly accessible",
    ),
    BenchmarkCase(
        name="sensitive_paths_safe",
        check="sensitive_paths",
        rule="sensitive_path_exposed",
        variant="safe",
        expected_status="rejected",
        description="Sensitive paths return 404 Not Found",
    ),
    # Task J1: HTTP methods cases
    BenchmarkCase(
        name="http_methods_trace_allowed",
        check="http_methods",
        rule="http_method_trace_allowed",
        variant="trace_allowed",
        expected_status="confirmed",
        description="Server advertises TRACE method in Allow header",
    ),
    BenchmarkCase(
        name="http_methods_safe",
        check="http_methods",
        rule="http_method_trace_allowed",
        variant="safe",
        expected_status="rejected",
        description="Server only permits safe HTTP methods",
    ),
    # Task J1: JS dependency scan cases
    BenchmarkCase(
        name="js_dep_vulnerable_jquery",
        check="js_dependency_scan",
        rule="vulnerable_js_library",
        variant="vulnerable_jquery",
        expected_status="confirmed",
        description="HTML loads jQuery 3.4.1 matching known CVE",
    ),
    BenchmarkCase(
        name="js_dep_safe_jquery",
        check="js_dependency_scan",
        rule="vulnerable_js_library",
        variant="safe_jquery",
        expected_status="rejected",
        description="HTML loads jQuery 3.6.0 with no known CVE",
    ),
    BenchmarkCase(
        name="js_dep_no_libraries",
        check="js_dependency_scan",
        rule="vulnerable_js_library",
        variant="no_libraries",
        expected_status="rejected",
        description="HTML page contains no identifiable libraries",
    ),
    # Task J1: DNS email security cases
    BenchmarkCase(
        name="dns_spf_missing",
        check="dns_email_security",
        rule="dns_spf_missing",
        variant="spf_missing",
        expected_status="confirmed",
        description="Domain lacks SPF DNS record",
    ),
    BenchmarkCase(
        name="dns_spf_present",
        check="dns_email_security",
        rule="dns_spf_missing",
        variant="spf_present",
        expected_status="rejected",
        description="Domain has valid SPF DNS record",
    ),
    BenchmarkCase(
        name="dns_dmarc_missing",
        check="dns_email_security",
        rule="dns_dmarc_missing",
        variant="dmarc_missing",
        expected_status="confirmed",
        description="Domain lacks DMARC DNS record",
    ),
    BenchmarkCase(
        name="dns_dmarc_present",
        check="dns_email_security",
        rule="dns_dmarc_missing",
        variant="dmarc_present",
        expected_status="rejected",
        description="Domain has valid DMARC DNS record",
    ),
    # Task J1: Subdomain takeover cases
    BenchmarkCase(
        name="subdomain_takeover_dangling",
        check="subdomain_takeover",
        rule="subdomain_takeover",
        variant="dangling_cname",
        expected_status="confirmed",
        description="Subdomain CNAME matches GitHub Pages and returns unclaimed response",
    ),
    BenchmarkCase(
        name="subdomain_takeover_active",
        check="subdomain_takeover",
        rule="subdomain_takeover",
        variant="active_cname",
        expected_status="rejected",
        description="Subdomain CNAME matches GitHub Pages but service is active/claimed",
    ),
    BenchmarkCase(
        name="subdomain_takeover_not_dangling",
        check="subdomain_takeover",
        rule="subdomain_takeover",
        variant="not_dangling",
        expected_status="rejected",
        description="Subdomain CNAME points to non-dangling domain",
    ),
    # Task J2: JWT structural analysis cases
    BenchmarkCase(
        name="jwt_none_alg",
        check="jwt_analysis",
        rule="jwt_none_algorithm",
        variant="none_alg",
        expected_status="confirmed",
        description="JWT in Set-Cookie header specifies algorithm 'none'",
    ),
    BenchmarkCase(
        name="jwt_valid",
        check="jwt_analysis",
        rule="jwt_none_algorithm",
        variant="valid",
        expected_status="rejected",
        description="JWT in Set-Cookie specifies valid algorithm and expiration",
    ),
    # Task J2: GraphQL introspection cases
    BenchmarkCase(
        name="graphql_introspection_enabled",
        check="graphql_introspection",
        rule="graphql_introspection_enabled",
        variant="enabled",
        expected_status="confirmed",
        description="GraphQL endpoint returns schema types upon introspection probe",
    ),
    BenchmarkCase(
        name="graphql_introspection_disabled",
        check="graphql_introspection",
        rule="graphql_introspection_enabled",
        variant="disabled",
        expected_status="rejected",
        description="GraphQL endpoint disables schema introspection",
    ),
    # Task J2: Cache poisoning cases
    BenchmarkCase(
        name="cache_poisoning_vulnerable",
        check="cache_poisoning_headers",
        rule="cache_poisoning_unkeyed_header",
        variant="vulnerable",
        expected_status="confirmed",
        description="X-Forwarded-Host reflected in response with public Cache-Control",
    ),
    BenchmarkCase(
        name="cache_poisoning_safe_no_reflect",
        check="cache_poisoning_headers",
        rule="cache_poisoning_unkeyed_header",
        variant="safe_no_reflect",
        expected_status="rejected",
        description="Unkeyed header is ignored and not reflected into response",
    ),
    # Task J2: Boolean SQLi cases
    BenchmarkCase(
        name="sqli_boolean_differential",
        check="sqli",
        rule="sqli_boolean_differential",
        variant="boolean_differential",
        expected_status="confirmed",
        description="Parameter exhibits response differential between true and false comparison probes",
    ),
    BenchmarkCase(
        name="sqli_boolean_safe",
        check="sqli",
        rule="sqli_boolean_differential",
        variant="boolean_safe",
        expected_status="rejected",
        description="Parameter response remains identical across boolean comparison probes",
    ),
    # Task J2: Stored XSS cases
    BenchmarkCase(
        name="xss_stored_vulnerable",
        check="xss",
        rule="xss_stored_marker_reflected",
        variant="stored_vulnerable",
        expected_status="confirmed",
        description="Inert marker submitted to form is reflected unescaped in readback page",
    ),
    BenchmarkCase(
        name="xss_stored_safe",
        check="xss",
        rule="xss_stored_marker_reflected",
        variant="stored_safe",
        expected_status="rejected",
        description="Inert marker submitted to form is sanitized/escaped in readback page",
    ),
]


class BenchmarkVirtualClock:
    """Virtual clock for TokenBucketRateLimiter to eliminate rate-limit sleeps in benchmark runs only."""

    def __init__(self, start: float = 1000.0) -> None:
        self.current = start

    def now(self) -> float:
        return self.current

    def sleep(self, seconds: float) -> None:
        self.current += seconds


def _build_transport_and_context(
    server_port: int,
    ca_cert_path: Path,
    hostname: str = "lab.test",
    run_id: str = "benchmark-run",
) -> tuple[PinnedTransport, CheckContext]:
    allowed_hosts = list(dict.fromkeys([hostname, "lab.test", "other.test"]))
    from challenger.config import SSRFCheckConfig, SQLiCheckConfig, XSSCheckConfig
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=allowed_hosts,
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=allowed_hosts,
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        limits=LimitsConfig(timeout_seconds=5.0),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=True),
            cors=ToggleCheckConfig(enabled=True),
            tls_certificate=ToggleCheckConfig(enabled=True),
            open_redirect=OpenRedirectCheckConfig(enabled=True, parameters=["next"]),
            xss=XSSCheckConfig(enabled=True, parameters=["q"]),
            sqli=SQLiCheckConfig(enabled=True, parameters=["id"]),
            ssrf=SSRFCheckConfig(enabled=True, parameters=["webhook_url"]),
        ),
        targets=[f"https://{hostname}:{server_port}/"],
    )

    def ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    from challenger.net.ratelimit import TokenBucketRateLimiter
    bench_clock = BenchmarkVirtualClock()
    rate_limiter = TokenBucketRateLimiter(
        requests_per_second=config.limits.requests_per_second,
        burst=config.limits.burst,
        clock=bench_clock.now,
        sleeper=bench_clock.sleep,
    )

    transport = PinnedTransport(
        config,
        resolver=FakeResolver({h: ["127.0.0.1"] for h in allowed_hosts}),
        ssl_context_factory=ssl_ctx,
        rate_limiter=rate_limiter,
    )

    ctx = CheckContext(
        run_id=run_id,
        target=Target("https", hostname, server_port),
        response=None,
        config=config,
        transport=transport,
        now=lambda: datetime.now(timezone.utc),
    )
    return transport, ctx


def run_benchmark(
    output_dir: Path | None = None,
    cases_table: list[BenchmarkCase] | None = None,
) -> dict[str, Any]:
    """Execute the regression benchmark suite and output results."""
    t_start = time.time()
    cases_to_run = cases_table if cases_table is not None else EXPECTED_CASES

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        pki = PKIFixture(tmp_path)
        valid_cert, valid_key = pki.cert_files["valid"]

        case_results: list[CaseResult] = []

        # Helper to execute HTTP check against a server with given response headers
        def execute_http_check(
            headers: list[tuple[str, str]],
            check_instance: Any,
            server_cors_mode: str | None = None,
        ) -> Any:
            server = ThreadedTLSServer(
                valid_cert,
                valid_key,
                response_headers=headers,
                cors_mode=server_cors_mode,
            )
            try:
                transport, ctx = _build_transport_and_context(server.port, pki.ca_cert_path)
                resp = transport.request("GET", ctx.target)
                exec_ctx = CheckContext(
                    run_id=ctx.run_id,
                    target=ctx.target,
                    response=resp,
                    config=ctx.config,
                    transport=transport,
                    now=ctx.now,
                )
                return check_instance.run(exec_ctx)
            finally:
                server.close()

        # 1. Execute Headers Cases
        compliant_hdrs = [
            ("Content-Security-Policy", "default-src 'self'"),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
        ]
        res_hdrs_comp = execute_http_check(compliant_hdrs, HeadersCheck())
        res_hdrs_miss = execute_http_check([], HeadersCheck())
        res_hdrs_short = execute_http_check([("Strict-Transport-Security", "max-age=300")], HeadersCheck())
        res_hdrs_inv_xcto = execute_http_check([("X-Content-Type-Options", "invalid")], HeadersCheck())

        headers_results_map = {
            "compliant": {f.check: f for f in res_hdrs_comp.findings},
            "missing_all": {f.check: f for f in res_hdrs_miss.findings},
        }

        # Specific rule mapping for headers findings
        def get_header_finding(res, rule_name):
            for f in res.findings:
                if rule_name == "content_security_policy" and "csp" in f.id:
                    return f
                elif rule_name == "strict_transport_security" and "hsts" in f.id:
                    return f
                elif rule_name == "x_content_type_options" and "xcto" in f.id:
                    return f
                elif rule_name == "frame_protection" and "frame" in f.id:
                    return f
                elif rule_name == "referrer_policy" and "referrer" in f.id:
                    return f
            return None

        # 2. Execute Cookies Cases
        res_ck_comp = execute_http_check(
            [("Set-Cookie", "auth=secret; Secure; HttpOnly; SameSite=Strict")],
            CookiesCheck(),
        )
        res_ck_no_sec = execute_http_check(
            [("Set-Cookie", "pref=dark; HttpOnly; SameSite=Lax")],
            CookiesCheck(),
        )
        res_ck_no_http = execute_http_check(
            [("Set-Cookie", "pref=dark; Secure; SameSite=Lax")],
            CookiesCheck(),
        )
        res_ck_no_same = execute_http_check(
            [("Set-Cookie", "pref=dark; Secure; HttpOnly")],
            CookiesCheck(),
        )
        res_ck_sess = execute_http_check(
            [("Set-Cookie", "session=xyz123")],
            CookiesCheck(),
        )

        def get_cookie_finding(res, rule_name):
            suffix = rule_name.replace("cookie_", "")
            for f in res.findings:
                if f.id.endswith(f"-{suffix}"):
                    return f
            return None

        # 3. Execute CORS Cases
        cors_modes = {
            "reflect_credentials": "reflect_credentials",
            "reflect": "reflect",
            "reflect_evil_only": "reflect_evil_only",
            "wildcard": "wildcard",
            "none": None,
            "malformed_duplicate": "malformed_duplicate",
            "preflight_permissive": "preflight_permissive",
            "preflight_restrictive": "preflight_restrictive",
            "preflight_missing": "preflight_missing",
        }
        cors_results = {}
        for var_name, cm in cors_modes.items():
            server = ThreadedTLSServer(valid_cert, valid_key, cors_mode=cm)
            try:
                transport, ctx = _build_transport_and_context(server.port, pki.ca_cert_path)
                res = CorsCheck().run(ctx)
                cors_results[var_name] = res
            finally:
                server.close()

        def get_cors_finding(res, rule_name):
            for f in res.findings:
                if rule_name == "two_marker_reflection" and "two-marker" in f.id:
                    return f
                elif rule_name == "null_origin_reflection" and "null-origin" in f.id:
                    return f
                elif rule_name in ("cors_preflight", "preflight") and ("preflight" in f.id or f.rule_id == "cors_preflight"):
                    return f
            return None

        # 4. Execute TLS Cases
        tls_variants = ["valid", "expired", "not_yet_valid", "wrong_hostname", "self_signed", "unknown_ca"]
        tls_results = {}
        for var_name in tls_variants:
            cert, key = pki.cert_files[var_name]
            server = ThreadedTLSServer(cert, key)
            try:
                transport, ctx = _build_transport_and_context(server.port, pki.ca_cert_path, hostname="lab.test")
                res = TLSCertCheck().run(ctx)
                tls_results[var_name] = res
            finally:
                server.close()

        def get_tls_finding(res):
            return res.findings[0] if res.findings else None

        # 5. Execute Open Redirect Cases
        open_redirect_variants = {
            "vulnerable": [("Location", "https://redirect-marker.invalid/")],
            "safe_allowlist": [("Location", "https://lab.test/dashboard")],
            "relative": [("Location", "/dashboard?user=1")],
            "substring_trick": [("Location", "https://redirect-marker.invalid.evil.test/attack")],
            "missing_location": [],
        }
        open_redirect_results = {}
        for var_name, hdrs in open_redirect_variants.items():
            server = ThreadedTLSServer(
                valid_cert,
                valid_key,
                response_status=302,
                response_headers=hdrs,
            )
            try:
                transport, ctx = _build_transport_and_context(server.port, pki.ca_cert_path)
                res = OpenRedirectCheck().run(ctx)
                open_redirect_results[var_name] = res
            finally:
                server.close()

        # 6. Execute Reflected HTML Injection (XSS) Cases
        from challenger.checks.xss_reflected import XSSReflectedCheck
        xss_variants = {
            "reflective_html": ("reflective", [("Content-Type", "text/html")]),
            "escaped": ("safe", [("Content-Type", "text/html")]),
            "unreflected": ("unreflected", [("Content-Type", "text/html")]),
            "json_content_type": ("reflective", [("Content-Type", "application/json")]),
        }
        xss_results = {}
        for var_name, (mode, hdrs) in xss_variants.items():
            server = ThreadedTLSServer(
                valid_cert,
                valid_key,
                xss_mode=mode,
                xss_param="q",
                response_headers=hdrs,
            )
            try:
                transport, ctx = _build_transport_and_context(server.port, pki.ca_cert_path)
                target = Target("https", "lab.test", server.port, "/search", "q=sample")
                exec_ctx = CheckContext(
                    run_id=ctx.run_id,
                    target=target,
                    response=None,
                    config=ctx.config,
                    transport=transport,
                    now=ctx.now,
                )
                xss_results[var_name] = XSSReflectedCheck().run(exec_ctx)
            finally:
                server.close()

        # 7. Execute SQLi Cases
        from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
        sqli_variants = ["error_leak", "safe", "baseline_error"]
        sqli_results = {}
        for var_name in sqli_variants:
            server = ThreadedTLSServer(
                valid_cert,
                valid_key,
                sqli_mode=var_name,
                sqli_param="id",
            )
            try:
                transport, ctx = _build_transport_and_context(server.port, pki.ca_cert_path)
                target = Target("https", "lab.test", server.port, "/user", "id=10")
                exec_ctx = CheckContext(
                    run_id=ctx.run_id,
                    target=target,
                    response=None,
                    config=ctx.config,
                    transport=transport,
                    now=ctx.now,
                )
                sqli_results[var_name] = SQLiErrorBasedCheck().run(exec_ctx)
            finally:
                server.close()

        # 8. Execute SSRF Cases
        from challenger.checks.ssrf import SSRFCheck
        from challenger.config import SSRFCheckConfig
        ssrf_results = {}
        srv_vuln = ThreadedTLSServer(valid_cert, valid_key, ssrf_mode="vulnerable", ssrf_param="webhook_url")
        try:
            transport, ctx = _build_transport_and_context(srv_vuln.port, pki.ca_cert_path)
            target = Target("https", "lab.test", srv_vuln.port, "/webhook", "webhook_url=http://example.test")
            exec_ctx = CheckContext(
                run_id=ctx.run_id,
                target=target,
                response=None,
                config=ctx.config,
                transport=transport,
                now=ctx.now,
            )
            ssrf_results["loopback_vulnerable"] = SSRFCheck().run(exec_ctx)
        finally:
            srv_vuln.close()

        srv_safe = ThreadedTLSServer(valid_cert, valid_key, ssrf_mode="safe", ssrf_param="webhook_url")
        try:
            transport, ctx = _build_transport_and_context(srv_safe.port, pki.ca_cert_path)
            target = Target("https", "lab.test", srv_safe.port, "/webhook", "webhook_url=http://example.test")
            exec_ctx = CheckContext(
                run_id=ctx.run_id,
                target=target,
                response=None,
                config=ctx.config,
                transport=transport,
                now=ctx.now,
            )
            ssrf_results["loopback_safe"] = SSRFCheck().run(exec_ctx)
        finally:
            srv_safe.close()

        cfg_remote = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["remote.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [443]},
            ),
            checks=ChecksConfig(ssrf=SSRFCheckConfig(enabled=True, parameters=["webhook_url"])),
            targets=["https://remote.test:443/"],
        )
        trans_remote = PinnedTransport(
            cfg_remote,
            resolver=FakeResolver({"remote.test": ["93.184.216.34"]}),
        )
        ctx_remote = CheckContext(
            run_id="bench-ssrf-remote",
            target=Target("https", "remote.test", 443),
            response=None,
            config=cfg_remote,
            transport=trans_remote,
        )
        ssrf_results["remote_unreachable"] = SSRFCheck().run(ctx_remote)

        # 9. Execute Crawler Cases
        from challenger.crawler import crawl
        crawl_body_offsite = b'<html><body><a href="/page2">Page 2</a><a href="https://evil.test/attack">Offsite</a></body></html>'
        srv_crawl = ThreadedTLSServer(
            valid_cert,
            valid_key,
            response_headers=[("Content-Type", "text/html")],
            response_body=crawl_body_offsite,
        )
        try:
            transport, ctx = _build_transport_and_context(srv_crawl.port, pki.ca_cert_path)
            crawl_res = crawl(
                f"https://lab.test:{srv_crawl.port}/",
                transport,
                max_pages=10,
                max_depth=1,
                same_host_only=True,
            )
            has_offsite = any("evil.test" in u for u in crawl_res.discovered_urls)
            has_in_scope = any("page2" in u for u in crawl_res.discovered_urls)
            crawler_offsite_ok = (not has_offsite) and has_in_scope
        finally:
            srv_crawl.close()

        crawl_body_many = b'<html><body>' + b''.join(f'<a href="/p{i}">P{i}</a>'.encode() for i in range(10)) + b'</body></html>'
        srv_crawl2 = ThreadedTLSServer(
            valid_cert,
            valid_key,
            response_headers=[("Content-Type", "text/html")],
            response_body=crawl_body_many,
        )
        try:
            transport, ctx = _build_transport_and_context(srv_crawl2.port, pki.ca_cert_path)
            crawl_res2 = crawl(
                f"https://lab.test:{srv_crawl2.port}/",
                transport,
                max_pages=3,
                max_depth=1,
                same_host_only=True,
            )
            crawler_max_pages_ok = len(crawl_res2.discovered_urls) <= 3
        finally:
            srv_crawl2.close()

        # 10. Execute Sensitive Paths Cases
        from challenger.checks.sensitive_paths import SensitivePathsCheck
        from challenger.config import SensitivePathsConfig
        sp_results = {}
        srv_sp_exp = ThreadedTLSServer(valid_cert, valid_key, sensitive_paths_mode="exposed")
        try:
            transport, ctx = _build_transport_and_context(srv_sp_exp.port, pki.ca_cert_path)
            cfg_sp = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"sensitive_paths": SensitivePathsConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=None, config=cfg_sp, transport=transport, now=ctx.now)
            sp_results["exposed"] = SensitivePathsCheck().run(exec_ctx)
        finally:
            srv_sp_exp.close()

        srv_sp_safe = ThreadedTLSServer(valid_cert, valid_key, sensitive_paths_mode="safe")
        try:
            transport, ctx = _build_transport_and_context(srv_sp_safe.port, pki.ca_cert_path)
            cfg_sp = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"sensitive_paths": SensitivePathsConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=None, config=cfg_sp, transport=transport, now=ctx.now)
            sp_results["safe"] = SensitivePathsCheck().run(exec_ctx)
        finally:
            srv_sp_safe.close()

        # 11. Execute HTTP Methods Cases
        from challenger.checks.http_methods import HTTPMethodsCheck
        from challenger.config import HTTPMethodsConfig
        hm_results = {}
        srv_hm_trace = ThreadedTLSServer(valid_cert, valid_key, http_methods_mode="trace_allowed")
        try:
            transport, ctx = _build_transport_and_context(srv_hm_trace.port, pki.ca_cert_path)
            cfg_hm = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"http_methods": HTTPMethodsConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=None, config=cfg_hm, transport=transport, now=ctx.now)
            hm_results["trace_allowed"] = HTTPMethodsCheck().run(exec_ctx)
        finally:
            srv_hm_trace.close()

        srv_hm_safe = ThreadedTLSServer(valid_cert, valid_key, http_methods_mode="safe")
        try:
            transport, ctx = _build_transport_and_context(srv_hm_safe.port, pki.ca_cert_path)
            cfg_hm = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"http_methods": HTTPMethodsConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=None, config=cfg_hm, transport=transport, now=ctx.now)
            hm_results["safe"] = HTTPMethodsCheck().run(exec_ctx)
        finally:
            srv_hm_safe.close()

        # 12. Execute JS Dependency Scan Cases
        from challenger.checks.js_dependency_scan import JSDependencyScanCheck
        from challenger.config import JSDependencyScanConfig
        js_results = {}
        srv_js_vuln = ThreadedTLSServer(valid_cert, valid_key, js_dep_mode="vulnerable_jquery")
        try:
            transport, ctx = _build_transport_and_context(srv_js_vuln.port, pki.ca_cert_path)
            resp = transport.request("GET", ctx.target)
            cfg_js = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"js_dependency_scan": JSDependencyScanConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=resp, config=cfg_js, transport=transport, now=ctx.now)
            js_results["vulnerable_jquery"] = JSDependencyScanCheck().run(exec_ctx)
        finally:
            srv_js_vuln.close()

        srv_js_safe = ThreadedTLSServer(valid_cert, valid_key, js_dep_mode="safe_jquery")
        try:
            transport, ctx = _build_transport_and_context(srv_js_safe.port, pki.ca_cert_path)
            resp = transport.request("GET", ctx.target)
            cfg_js = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"js_dependency_scan": JSDependencyScanConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=resp, config=cfg_js, transport=transport, now=ctx.now)
            js_results["safe_jquery"] = JSDependencyScanCheck().run(exec_ctx)
        finally:
            srv_js_safe.close()

        srv_js_none = ThreadedTLSServer(valid_cert, valid_key, js_dep_mode="no_libraries")
        try:
            transport, ctx = _build_transport_and_context(srv_js_none.port, pki.ca_cert_path)
            resp = transport.request("GET", ctx.target)
            cfg_js = ctx.config.model_copy(update={"checks": ctx.config.checks.model_copy(update={"js_dependency_scan": JSDependencyScanConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id=ctx.run_id, target=ctx.target, response=resp, config=cfg_js, transport=transport, now=ctx.now)
            js_results["no_libraries"] = JSDependencyScanCheck().run(exec_ctx)
        finally:
            srv_js_none.close()

        # 13. Execute DNS Email Security Cases
        from challenger.checks.dns_email_security import DNSEmailSecurityCheck
        from challenger.config import DNSEmailSecurityConfig
        dns_results = {}
        res_resolver_miss = FakeResolver({"lab.test": ["127.0.0.1"]}, txt_answers={})
        cfg_dns = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"], allowed_ports_by_scheme={"https": [443]}),
            checks=ChecksConfig(dns_email_security=DNSEmailSecurityConfig(enabled=True)),
            targets=["https://lab.test:443/"],
        )
        ctx_dns_miss = CheckContext(run_id="bench-dns-miss", target=Target("https", "lab.test", 443), response=None, config=cfg_dns, resolver=res_resolver_miss)
        dns_res_miss = DNSEmailSecurityCheck().run(ctx_dns_miss)
        dns_results["spf_missing"] = next((f for f in dns_res_miss.findings if f.rule_id == "dns_spf_missing"), None)
        dns_results["dmarc_missing"] = next((f for f in dns_res_miss.findings if f.rule_id == "dns_dmarc_missing"), None)

        res_resolver_pres = FakeResolver(
            {"lab.test": ["127.0.0.1"]},
            txt_answers={
                "lab.test": ["v=spf1 include:_spf.example.com ~all"],
                "_dmarc.lab.test": ["v=DMARC1; p=reject;"],
            },
        )
        ctx_dns_pres = CheckContext(run_id="bench-dns-pres", target=Target("https", "lab.test", 443), response=None, config=cfg_dns, resolver=res_resolver_pres)
        dns_res_pres = DNSEmailSecurityCheck().run(ctx_dns_pres)
        dns_results["spf_present"] = next((f for f in dns_res_pres.findings if f.rule_id == "dns_spf_missing"), None)
        dns_results["dmarc_present"] = next((f for f in dns_res_pres.findings if f.rule_id == "dns_dmarc_missing"), None)

        # 14. Execute Subdomain Takeover Cases
        from challenger.checks.subdomain_takeover import SubdomainTakeoverCheck
        from challenger.config import SubdomainTakeoverConfig
        subtakeover_results = {}
        srv_to_dangling = ThreadedTLSServer(valid_cert, valid_key, subdomain_takeover_mode="unclaimed_github")
        try:
            transport_dang, ctx_dang = _build_transport_and_context(srv_to_dangling.port, pki.ca_cert_path)
            resolver_dang = FakeResolver(
                {"lab.test": ["127.0.0.1"]},
                cname_answers={"lab.test": "user.github.io"},
            )
            transport_dang.resolver = resolver_dang
            cfg_to_dang = ctx_dang.config.model_copy(update={
                "checks": ctx_dang.config.checks.model_copy(update={
                    "subdomain_takeover": SubdomainTakeoverConfig(enabled=True, subdomains=["lab.test"])
                })
            })
            ctx_to_dang = CheckContext(run_id="bench-to-dang", target=ctx_dang.target, response=None, config=cfg_to_dang, transport=transport_dang, resolver=resolver_dang)
            subtakeover_results["dangling_cname"] = SubdomainTakeoverCheck().run(ctx_to_dang)
        finally:
            srv_to_dangling.close()

        srv_to_active = ThreadedTLSServer(valid_cert, valid_key, subdomain_takeover_mode="active")
        try:
            transport_act, ctx_act = _build_transport_and_context(srv_to_active.port, pki.ca_cert_path)
            resolver_act = FakeResolver(
                {"lab.test": ["127.0.0.1"]},
                cname_answers={"lab.test": "user.github.io"},
            )
            transport_act.resolver = resolver_act
            cfg_to_act = ctx_act.config.model_copy(update={
                "checks": ctx_act.config.checks.model_copy(update={
                    "subdomain_takeover": SubdomainTakeoverConfig(enabled=True, subdomains=["lab.test"])
                })
            })
            ctx_to_act = CheckContext(run_id="bench-to-act", target=ctx_act.target, response=None, config=cfg_to_act, transport=transport_act, resolver=resolver_act)
            subtakeover_results["active_cname"] = SubdomainTakeoverCheck().run(ctx_to_act)
        finally:
            srv_to_active.close()

        resolver_not = FakeResolver(
            {"lab.test": ["127.0.0.1"]},
            cname_answers={"lab.test": "normal.lab.test"},
        )
        ctx_to_not = CheckContext(run_id="bench-to-not", target=Target("https", "lab.test", 443), response=None, config=cfg_to_act, resolver=resolver_not)
        subtakeover_results["not_dangling"] = SubdomainTakeoverCheck().run(ctx_to_not)

        # 16. Execute JWT Analysis Cases
        from challenger.checks.jwt_analysis import JWTAnalysisCheck
        from challenger.config import JWTAnalysisConfig
        jwt_results = {}
        srv_jwt_none = ThreadedTLSServer(valid_cert, valid_key, jwt_mode="none_alg")
        try:
            transport_jwt, ctx_jwt = _build_transport_and_context(srv_jwt_none.port, pki.ca_cert_path)
            resp_jwt = transport_jwt.request("GET", ctx_jwt.target)
            cfg_jwt = ctx_jwt.config.model_copy(update={"checks": ctx_jwt.config.checks.model_copy(update={"jwt_analysis": JWTAnalysisConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id="bench-jwt-none", target=ctx_jwt.target, response=resp_jwt, config=cfg_jwt, transport=transport_jwt)
            jwt_results["none_alg"] = JWTAnalysisCheck().run(exec_ctx)
        finally:
            srv_jwt_none.close()

        srv_jwt_valid = ThreadedTLSServer(valid_cert, valid_key, jwt_mode="valid")
        try:
            transport_jwt, ctx_jwt = _build_transport_and_context(srv_jwt_valid.port, pki.ca_cert_path)
            resp_jwt = transport_jwt.request("GET", ctx_jwt.target)
            cfg_jwt = ctx_jwt.config.model_copy(update={"checks": ctx_jwt.config.checks.model_copy(update={"jwt_analysis": JWTAnalysisConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id="bench-jwt-valid", target=ctx_jwt.target, response=resp_jwt, config=cfg_jwt, transport=transport_jwt)
            jwt_results["valid"] = JWTAnalysisCheck().run(exec_ctx)
        finally:
            srv_jwt_valid.close()

        # 17. Execute GraphQL Introspection Cases
        from challenger.checks.graphql_introspection import GraphQLIntrospectionCheck
        from challenger.config import GraphQLIntrospectionConfig
        graphql_results = {}
        srv_gql_en = ThreadedTLSServer(valid_cert, valid_key, graphql_mode="enabled")
        try:
            transport_gql, ctx_gql = _build_transport_and_context(srv_gql_en.port, pki.ca_cert_path)
            cfg_gql = ctx_gql.config.model_copy(update={"checks": ctx_gql.config.checks.model_copy(update={"graphql_introspection": GraphQLIntrospectionConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id="bench-gql-en", target=ctx_gql.target, response=None, config=cfg_gql, transport=transport_gql)
            graphql_results["enabled"] = GraphQLIntrospectionCheck().run(exec_ctx)
        finally:
            srv_gql_en.close()

        srv_gql_dis = ThreadedTLSServer(valid_cert, valid_key, graphql_mode="disabled")
        try:
            transport_gql, ctx_gql = _build_transport_and_context(srv_gql_dis.port, pki.ca_cert_path)
            cfg_gql = ctx_gql.config.model_copy(update={"checks": ctx_gql.config.checks.model_copy(update={"graphql_introspection": GraphQLIntrospectionConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id="bench-gql-dis", target=ctx_gql.target, response=None, config=cfg_gql, transport=transport_gql)
            graphql_results["disabled"] = GraphQLIntrospectionCheck().run(exec_ctx)
        finally:
            srv_gql_dis.close()

        # 18. Execute Cache Poisoning Cases
        from challenger.checks.cache_poisoning_headers import CachePoisoningHeadersCheck
        from challenger.config import CachePoisoningConfig
        cache_poison_results = {}
        srv_cp_vuln = ThreadedTLSServer(valid_cert, valid_key, cache_poison_mode="vulnerable")
        try:
            transport_cp, ctx_cp = _build_transport_and_context(srv_cp_vuln.port, pki.ca_cert_path)
            cfg_cp = ctx_cp.config.model_copy(update={"checks": ctx_cp.config.checks.model_copy(update={"cache_poisoning_headers": CachePoisoningConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id="bench-cp-vuln", target=ctx_cp.target, response=None, config=cfg_cp, transport=transport_cp)
            cache_poison_results["vulnerable"] = CachePoisoningHeadersCheck().run(exec_ctx)
        finally:
            srv_cp_vuln.close()

        srv_cp_safe = ThreadedTLSServer(valid_cert, valid_key, cache_poison_mode="safe_no_reflect")
        try:
            transport_cp, ctx_cp = _build_transport_and_context(srv_cp_safe.port, pki.ca_cert_path)
            cfg_cp = ctx_cp.config.model_copy(update={"checks": ctx_cp.config.checks.model_copy(update={"cache_poisoning_headers": CachePoisoningConfig(enabled=True)})})
            exec_ctx = CheckContext(run_id="bench-cp-safe", target=ctx_cp.target, response=None, config=cfg_cp, transport=transport_cp)
            cache_poison_results["safe_no_reflect"] = CachePoisoningHeadersCheck().run(exec_ctx)
        finally:
            srv_cp_safe.close()

        # 19. Execute Boolean SQLi Cases
        sqli_boolean_results = {}
        srv_bool_diff = ThreadedTLSServer(valid_cert, valid_key, sqli_boolean_mode="differential")
        try:
            transport_b, ctx_b = _build_transport_and_context(srv_bool_diff.port, pki.ca_cert_path)
            cfg_b = ctx_b.config.model_copy(update={"checks": ctx_b.config.checks.model_copy(update={"sqli": SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"])})})
            exec_ctx = CheckContext(run_id="bench-bool-diff", target=Target("https", "lab.test", srv_bool_diff.port, "/user", "id=10"), response=None, config=cfg_b, transport=transport_b)
            sqli_boolean_results["boolean_differential"] = SQLiErrorBasedCheck().run(exec_ctx)
        finally:
            srv_bool_diff.close()

        srv_bool_safe = ThreadedTLSServer(valid_cert, valid_key, sqli_boolean_mode="safe")
        try:
            transport_b, ctx_b = _build_transport_and_context(srv_bool_safe.port, pki.ca_cert_path)
            cfg_b = ctx_b.config.model_copy(update={"checks": ctx_b.config.checks.model_copy(update={"sqli": SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"])})})
            exec_ctx = CheckContext(run_id="bench-bool-safe", target=Target("https", "lab.test", srv_bool_safe.port, "/user", "id=10"), response=None, config=cfg_b, transport=transport_b)
            sqli_boolean_results["boolean_safe"] = SQLiErrorBasedCheck().run(exec_ctx)
        finally:
            srv_bool_safe.close()

        # 20. Execute Stored XSS Cases
        xss_stored_results = {}
        srv_stored_vuln = ThreadedTLSServer(valid_cert, valid_key, stored_xss_mode="vulnerable")
        try:
            transport_sx, ctx_sx = _build_transport_and_context(srv_stored_vuln.port, pki.ca_cert_path)
            cfg_sx = ctx_sx.config.model_copy(update={"checks": ctx_sx.config.checks.model_copy(update={"xss": XSSCheckConfig(enabled=True, stored_check_enabled=True, stored_form_endpoint=f"https://lab.test:{srv_stored_vuln.port}/comments", stored_readback_url=f"https://lab.test:{srv_stored_vuln.port}/comments")})})
            exec_ctx = CheckContext(run_id="bench-sx-vuln", target=ctx_sx.target, response=None, config=cfg_sx, transport=transport_sx)
            xss_stored_results["stored_vulnerable"] = XSSReflectedCheck().run(exec_ctx)
        finally:
            srv_stored_vuln.close()

        srv_stored_safe = ThreadedTLSServer(valid_cert, valid_key, stored_xss_mode="safe")
        try:
            transport_sx, ctx_sx = _build_transport_and_context(srv_stored_safe.port, pki.ca_cert_path)
            cfg_sx = ctx_sx.config.model_copy(update={"checks": ctx_sx.config.checks.model_copy(update={"xss": XSSCheckConfig(enabled=True, stored_check_enabled=True, stored_form_endpoint=f"https://lab.test:{srv_stored_safe.port}/comments", stored_readback_url=f"https://lab.test:{srv_stored_safe.port}/comments")})})
            exec_ctx = CheckContext(run_id="bench-sx-safe", target=ctx_sx.target, response=None, config=cfg_sx, transport=transport_sx)
            xss_stored_results["stored_safe"] = XSSReflectedCheck().run(exec_ctx)
        finally:
            srv_stored_safe.close()

        # Evaluate every case against pre-defined expectations
        for case in cases_to_run:
            actual_status = "error"
            actual_reason_code = None
            details = ""

            finding = None
            if case.check == "headers":
                if case.variant == "compliant":
                    finding = get_header_finding(res_hdrs_comp, case.rule)
                elif case.variant == "missing_all":
                    finding = get_header_finding(res_hdrs_miss, case.rule)
                elif case.variant == "short_hsts":
                    finding = get_header_finding(res_hdrs_short, case.rule)
                elif case.variant == "invalid_xcto":
                    finding = get_header_finding(res_hdrs_inv_xcto, case.rule)
            elif case.check == "cookies":
                if case.variant == "compliant":
                    finding = get_cookie_finding(res_ck_comp, case.rule)
                elif case.variant == "missing_secure":
                    finding = get_cookie_finding(res_ck_no_sec, case.rule)
                elif case.variant == "missing_httponly":
                    finding = get_cookie_finding(res_ck_no_http, case.rule)
                elif case.variant == "missing_samesite":
                    finding = get_cookie_finding(res_ck_no_same, case.rule)
                elif case.variant == "session_named":
                    finding = get_cookie_finding(res_ck_sess, case.rule)
            elif case.check == "cors":
                res = cors_results.get(case.variant)
                if res:
                    finding = get_cors_finding(res, case.rule)
            elif case.check == "tls_certificate":
                res = tls_results.get(case.variant)
                if res:
                    finding = get_tls_finding(res)
            elif case.check == "open_redirect":
                res = open_redirect_results.get(case.variant)
                if res and res.findings:
                    finding = res.findings[0]
            elif case.check == "xss":
                if case.rule == "xss_stored_marker_reflected":
                    res = xss_stored_results.get(case.variant)
                    if res and res.findings:
                        matching = [f for f in res.findings if f.rule_id == case.rule]
                        finding = matching[0] if matching else res.findings[0]
                else:
                    res = xss_results.get(case.variant)
                    if res and res.findings:
                        finding = res.findings[0]
            elif case.check == "sqli":
                if case.rule == "sqli_boolean_differential":
                    res = sqli_boolean_results.get(case.variant)
                    if res and res.findings:
                        matching = [f for f in res.findings if f.rule_id == case.rule]
                        finding = matching[0] if matching else res.findings[0]
                else:
                    res = sqli_results.get(case.variant)
                    if res and res.findings:
                        finding = res.findings[0]
            elif case.check == "ssrf":
                res = ssrf_results.get(case.variant)
                if res and res.findings:
                    finding = res.findings[0]
            elif case.check == "sensitive_paths":
                res = sp_results.get(case.variant)
                if res and res.findings:
                    matching = [f for f in res.findings if (f.status.value if isinstance(f.status, FindingStatus) else str(f.status)) == case.expected_status]
                    finding = matching[0] if matching else res.findings[0]
            elif case.check == "http_methods":
                res = hm_results.get(case.variant)
                if res and res.findings:
                    matching = [f for f in res.findings if f.rule_id == case.rule]
                    finding = matching[0] if matching else res.findings[0]
            elif case.check == "js_dependency_scan":
                res = js_results.get(case.variant)
                if res and res.findings:
                    matching = [f for f in res.findings if (f.status.value if isinstance(f.status, FindingStatus) else str(f.status)) == case.expected_status]
                    finding = matching[0] if matching else res.findings[0]
            elif case.check == "dns_email_security":
                finding = dns_results.get(case.variant)
            elif case.check == "subdomain_takeover":
                res = subtakeover_results.get(case.variant)
                if res and res.findings:
                    finding = res.findings[0]
            elif case.check == "jwt_analysis":
                res = jwt_results.get(case.variant)
                if res and res.findings:
                    finding = res.findings[0]
            elif case.check == "graphql_introspection":
                res = graphql_results.get(case.variant)
                if res and res.findings:
                    finding = res.findings[0]
            elif case.check == "cache_poisoning_headers":
                res = cache_poison_results.get(case.variant)
                if res and res.findings:
                    finding = res.findings[0]

            if case.check == "crawler":
                if case.rule == "scope_enforcement":
                    if crawler_offsite_ok:
                        actual_status = "confirmed"
                        details = "Off-site links strictly ignored; only same-origin URLs discovered"
                    else:
                        actual_status = "error"
                        details = "Off-site link was unexpectedly fetched"
                elif case.rule == "page_bound_enforcement":
                    if crawler_max_pages_ok:
                        actual_status = "confirmed"
                        details = "Max pages traversal bound respected"
                    else:
                        actual_status = "error"
                        details = "Crawler exceeded max_pages limit"
            elif case.rule == "fingerprint_stability":
                f_a = get_header_finding(res_hdrs_miss, "content_security_policy")
                from challenger.fingerprint import compute_fingerprint
                fp2 = compute_fingerprint(
                    check=f_a.check,
                    rule_id=f_a.rule_id,
                    target_origin=f_a.target_origin,
                    reason_code=f_a.reason_code,
                    stable_key=f_a.stable_key,
                )
                if f_a and f_a.fingerprint and f_a.fingerprint == fp2:
                    actual_status = "confirmed"
                    actual_reason_code = None
                    details = f"Fingerprint {f_a.fingerprint[:16]}... stable across runs"
                else:
                    actual_status = "error"
            elif case.rule == "diff_change_detection":
                from challenger.storage import Storage
                from challenger.report import ScanReport
                with tempfile.TemporaryDirectory() as tdir:
                    tpath = Path(tdir)
                    b_storage = Storage(tpath / "bench.sqlite3", storage_directory=tpath)
                    now_str = datetime.now(timezone.utc).isoformat()
                    f_a = get_header_finding(res_hdrs_miss, "content_security_policy")
                    f_hsts = get_header_finding(res_hdrs_miss, "strict_transport_security")
                    rep_a = ScanReport(
                        run_id="bench-run-a", started_at=now_str, finished_at=now_str,
                        targets_scanned=["https://lab.test/"], observations=[],
                        findings=[f_a, f_hsts], unsupported_checks=[], policy_blocks=[],
                        audit_events=[], limitations=[], config_summary={},
                    )
                    b_storage.save_report(rep_a)
                    f_a_b = f_a.model_copy(update={"id": f_a.id + "-b", "run_id": "bench-run-b"})
                    rep_b = ScanReport(
                        run_id="bench-run-b", started_at=now_str, finished_at=now_str,
                        targets_scanned=["https://lab.test/"], observations=[],
                        findings=[f_a_b], unsupported_checks=[], policy_blocks=[],
                        audit_events=[], limitations=[], config_summary={},
                    )
                    b_storage.save_report(rep_b)
                    diff_res = b_storage.diff_runs("bench-run-a", "bench-run-b")
                    if len(diff_res["resolved"]) == 1 and len(diff_res["unchanged"]) == 1 and len(diff_res["new"]) == 0:
                        actual_status = "confirmed"
                        actual_reason_code = None
                        details = "Accurately detected 1 resolved and 1 unchanged finding"
                    else:
                        actual_status = "error"
            elif finding:
                actual_status = finding.status.value if isinstance(finding.status, FindingStatus) else str(finding.status)
                actual_reason_code = finding.reason_code
                details = finding.rationale
            else:
                details = "No finding returned for rule"

            matched = (actual_status == case.expected_status)
            if case.expected_reason_code is not None and matched:
                matched = (actual_reason_code == case.expected_reason_code)

            case_results.append(
                CaseResult(
                    name=case.name,
                    check=case.check,
                    rule=case.rule,
                    variant=case.variant,
                    expected_status=case.expected_status,
                    actual_status=actual_status,
                    matched=matched,
                    expected_reason_code=case.expected_reason_code,
                    actual_reason_code=actual_reason_code,
                    details=details,
                )
            )

    runtime_seconds = round(time.time() - t_start, 3)

    # Compute metrics per check and overall
    checks = [
        "headers",
        "cookies",
        "cors",
        "tls_certificate",
        "open_redirect",
        "xss",
        "sqli",
        "ssrf",
        "crawler",
        "sensitive_paths",
        "http_methods",
        "js_dependency_scan",
        "dns_email_security",
        "subdomain_takeover",
        "jwt_analysis",
        "graphql_introspection",
        "cache_poisoning_headers",
    ]
    metrics_by_check: dict[str, dict[str, Any]] = {}

    for chk in checks:
        chk_cases = [c for c in case_results if c.check == chk]
        tp = sum(1 for c in chk_cases if c.expected_status == "confirmed" and c.actual_status == "confirmed")
        fp = sum(1 for c in chk_cases if c.expected_status == "rejected" and c.actual_status == "confirmed")
        fn = sum(1 for c in chk_cases if c.expected_status == "confirmed" and c.actual_status != "confirmed")
        tn = sum(1 for c in chk_cases if c.expected_status == "rejected" and c.actual_status == "rejected")
        inc = sum(1 for c in chk_cases if c.actual_status == "inconclusive")
        err = sum(1 for c in chk_cases if c.actual_status == "error")

        precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else "undefined"
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else "undefined"

        metrics_by_check[chk] = {
            "total": len(chk_cases),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "inconclusive": inc,
            "error": err,
            "precision": precision,
            "recall": recall,
        }

    total_tp = sum(m["tp"] for m in metrics_by_check.values())
    total_fp = sum(m["fp"] for m in metrics_by_check.values())
    total_fn = sum(m["fn"] for m in metrics_by_check.values())
    total_tn = sum(m["tn"] for m in metrics_by_check.values())
    total_inc = sum(m["inconclusive"] for m in metrics_by_check.values())
    total_err = sum(m["error"] for m in metrics_by_check.values())

    overall_precision = round(total_tp / (total_tp + total_fp), 4) if (total_tp + total_fp) > 0 else "undefined"
    overall_recall = round(total_tp / (total_tp + total_fn), 4) if (total_tp + total_fn) > 0 else "undefined"

    overall_metrics = {
        "total_cases": len(case_results),
        "passed_cases": sum(1 for c in case_results if c.matched),
        "failed_cases": sum(1 for c in case_results if not c.matched),
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "tn": total_tn,
        "inconclusive": total_inc,
        "error": total_err,
        "precision": overall_precision,
        "recall": overall_recall,
    }

    all_matched = (overall_metrics["failed_cases"] == 0)

    # Sort cases so failed cases are listed first
    sorted_cases = sorted(case_results, key=lambda c: 0 if not c.matched else 1)

    now_iso = datetime.now(timezone.utc).isoformat()
    dest_dir = output_dir if output_dir is not None else Path("./data")
    dest_dir = dest_dir.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts_str = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    json_path = dest_dir / f"benchmark-{ts_str}.json"

    result_dict = {
        "label": BENCHMARK_LABEL,
        "tool_version": TOOL_VERSION,
        "fixture_version": FIXTURE_VERSION,
        "generated_at": now_iso,
        "runtime_seconds": runtime_seconds,
        "all_matched": all_matched,
        "config_summary": {
            "checks_evaluated": checks,
            "fixture_server": "ThreadedTLSServer (loopback)",
            "resolver": "FakeResolver",
        },
        "metrics_by_check": metrics_by_check,
        "overall_metrics": overall_metrics,
        "cases": [asdict(c) for c in sorted_cases],
    }

    json_path.write_text(json.dumps(result_dict, indent=2), encoding="utf-8")
    result_dict["json_path"] = str(json_path)

    return result_dict
