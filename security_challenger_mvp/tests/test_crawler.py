from pathlib import Path
import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    CrawlerConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
)
from challenger.crawler import HTMLLinkExtractor, crawl, is_in_scope_and_same_origin
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("crawler-pki")
    return PKIFixture(tmp_path)


def test_html_link_extractor_relative_and_absolute_resolution():
    extractor = HTMLLinkExtractor(base_url="https://lab.test/section/index.html")
    html = """
    <html>
      <body>
        <a href="page1.html">Relative Page 1</a>
        <a href="/about">Root Relative</a>
        <a href="https://lab.test/contact?param=value#section2">Absolute Same Host with Fragment</a>
        <a href="https://external.invalid/out">External</a>
        <a href="javascript:void(0)">JS Link</a>
        <a href="mailto:admin@lab.test">Mail Link</a>
        <a href="#anchor-only">Anchor</a>
      </body>
    </html>
    """
    extractor.feed(html)
    assert "https://lab.test/section/page1.html" in extractor.links
    assert "https://lab.test/about" in extractor.links
    assert "https://lab.test/contact?param=value" in extractor.links
    assert "https://external.invalid/out" in extractor.links
    # Fragment stripped
    assert not any("#" in link for link in extractor.links)
    # Filtered pseudo schemes
    assert not any(link.startswith(("javascript:", "mailto:")) for link in extractor.links)


def test_scope_and_same_origin_validation():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443, 8443]},
        ),
    )
    seed_target = Target(scheme="https", hostname="lab.test", port=443, path="/")

    # Valid same-origin
    valid, target = is_in_scope_and_same_origin("https://lab.test/page", seed_target, config)
    assert valid is True
    assert target.path == "/page"

    # Off-site host -> rejected
    valid, _ = is_in_scope_and_same_origin("https://evil.invalid/page", seed_target, config)
    assert valid is False

    # Different scheme (http) -> rejected
    valid, _ = is_in_scope_and_same_origin("http://lab.test/page", seed_target, config)
    assert valid is False

    # Different port -> rejected (same-origin policy requires same port)
    valid, _ = is_in_scope_and_same_origin("https://lab.test:8443/page", seed_target, config)
    assert valid is False


def test_crawler_stays_within_scope_and_ignores_offsite(pki):
    """Crawler MUST ignore off-site links and NEVER connect to them."""
    cert, key = pki.cert_files["valid"]

    # Hand-crafted multi-page handler
    def custom_handler(origin: str | None) -> list[tuple[str, str]]:
        return []

    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[("Content-Type", "text/html")],
        cors_mode="reflect",
        response_body=b"""
        <html>
          <body>
            <h1>Welcome to Lab</h1>
            <a href="/page1">Internal Page 1</a>
            <a href="/page2">Internal Page 2</a>
            <a href="https://evil.invalid/steal">Off-site Evil</a>
            <a href="https://attacker.invalid/exfil">Off-site Attacker</a>
            <a href="http://lab.test/insecure">Insecure HTTP</a>
            <a href="https://lab.test:9999/other-port">Wrong Port</a>
          </body>
        </html>
        """,
    )

    resolved_hosts: list[str] = []
    connected_destinations: list[tuple[str, int]] = []

    class TrackingResolver(FakeResolver):
        def resolve(self, hostname: str, port: int) -> list[str]:
            resolved_hosts.append(hostname)
            return super().resolve(hostname, port)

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
            crawler=CrawlerConfig(enabled=True, max_pages=10, max_depth=2),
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
            resolver=TrackingResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
            connect_observer=lambda ip, port: connected_destinations.append((ip, port)),
        )

        seed_url = f"https://lab.test:{server.port}/"
        res = crawl(seed_url, transport, max_pages=10, max_depth=2)

        # Off-site URLs must NOT be in discovered URLs
        assert f"https://lab.test:{server.port}/" in res.discovered_urls
        assert f"https://lab.test:{server.port}/page1" in res.discovered_urls
        assert f"https://lab.test:{server.port}/page2" in res.discovered_urls
        assert "https://evil.invalid/steal" not in res.discovered_urls
        assert "https://attacker.invalid/exfil" not in res.discovered_urls

        # Resolver was NEVER called for evil.invalid or attacker.invalid
        assert "evil.invalid" not in resolved_hosts
        assert "attacker.invalid" not in resolved_hosts

        # All network connections were strictly to 127.0.0.1:server.port
        for ip, port in connected_destinations:
            assert ip == "127.0.0.1"
            assert port == server.port
    finally:
        server.close()


def test_crawler_respects_max_pages(pki):
    """Crawler stops strictly at max_pages even if more links are discovered."""
    cert, key = pki.cert_files["valid"]
    # Generates 20 links
    links_html = "".join(f'<a href="/subpage_{i}">Link {i}</a>\n' for i in range(20))
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[("Content-Type", "text/html")],
        response_body=f"<html><body>{links_html}</body></html>".encode("utf-8"),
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

        seed_url = f"https://lab.test:{server.port}/"
        res = crawl(seed_url, transport, max_pages=4, max_depth=2)

        # Must not exceed max_pages
        assert len(res.pages) == 4
        assert len(res.discovered_urls) == 4
    finally:
        server.close()


def test_crawler_respects_max_depth(pki):
    """Crawler does not extract links beyond max_depth."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[("Content-Type", "text/html")],
        response_body=b'<html><body><a href="/d1">D1</a></body></html>',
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

        seed_url = f"https://lab.test:{server.port}/"
        # Depth 0 only -> seed page only, does not follow /d1
        res = crawl(seed_url, transport, max_pages=10, max_depth=0)
        assert len(res.pages) == 1
        assert res.discovered_urls == [seed_url]
    finally:
        server.close()


def test_runner_integrates_crawler(pki):
    """Test that runner automatically scans crawled URLs when crawler.enabled=True."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[("Content-Type", "text/html")],
        response_body=b'<html><body><a href="/blog">Blog</a><a href="/login">Login</a></body></html>',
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
            crawler=CrawlerConfig(enabled=True, max_pages=5, max_depth=1),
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
        # Runner should have scanned seed + discovered pages /blog and /login
        assert len(report.targets_scanned) >= 3
        assert f"https://lab.test:{server.port}/" in report.targets_scanned
        assert f"https://lab.test:{server.port}/blog" in report.targets_scanned
        assert f"https://lab.test:{server.port}/login" in report.targets_scanned
    finally:
        server.close()


def test_crawler_dedups_catchall_keeps_seed_robots_sitemap_and_distinct():
    """Near-duplicate catch-all HTML must not enter pages/discovered_urls or attack_surface.query_params,
    while seed, robots.txt/sitemap.xml URLs, and distinct pages are always preserved."""
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test/"],
    )
    catchall_html = (
        "<html><head><title>App Shell</title></head><body>"
        "Navigation header footer sidebar copyright company platform dashboard "
        "loading application bundle interactive client router fallback shell "
        "<a href='/dup1?leak=1'>Dup1</a> <a href='/dup2'>Dup2</a> <a href='/distinct'>Distinct</a>"
        "</body></html>"
    ).encode("utf-8")
    near_dup_html = (
        "<html><head><title>App Shell</title></head><body>"
        "Navigation header footer sidebar copyright company platform dashboard "
        "loading application bundle interactive client router fallback shell "
        "<a href='/dup1?leak=1'>Dup1</a> <a href='/dup2'>Dup2</a> <a href='/distinct'>Distinct</a> extra"
        "</body></html>"
    ).encode("utf-8")
    distinct_html = (
        "<html><head><title>Admin Diagnostics Console</title></head><body>"
        "Database telemetry worker queue partition metrics cluster shard latency "
        "throughput certificate rotation audit ledger webhook dispatcher healthcheck "
        "queue depth consumer lag memory pressure socket pool statistics"
        "</body></html>"
    ).encode("utf-8")

    routes = {
        "/": (200, "text/html", catchall_html),
        "/dup1": (200, "text/html", catchall_html),
        "/dup2": (200, "text/html", near_dup_html),
        "/distinct": (200, "text/html", distinct_html),
        "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /from-robots\n"),
        "/sitemap.xml": (
            200,
            "application/xml",
            b'<?xml version="1.0"?><urlset><url><loc>https://lab.test/from-sitemap</loc></url></urlset>',
        ),
        "/from-robots": (200, "text/html", catchall_html),
        "/from-sitemap": (200, "text/html", catchall_html),
    }

    class _MockTransport:
        config = cfg

        def request(self, method: str, target: Target, **kwargs) -> NetworkResponse:
            status, ct, body = routes.get(target.path, (404, "text/plain", b"not found"))
            return NetworkResponse(
                status_code=status,
                headers=[("Content-Type", ct)],
                body=body,
                final_url=f"https://lab.test{target.path}",
            )

    res = crawl(
        "https://lab.test/",
        _MockTransport(),
        max_pages=20,
        max_depth=2,
        content_similarity=True,
        known_files=True,
    )

    assert "https://lab.test/" in res.discovered_urls
    assert "https://lab.test/distinct" in res.discovered_urls
    assert "https://lab.test/from-robots" in res.discovered_urls
    assert "https://lab.test/from-sitemap" in res.discovered_urls
    assert "https://lab.test/dup1?leak=1" not in res.discovered_urls
    assert "https://lab.test/dup2" not in res.discovered_urls
    assert "https://lab.test/dup1" not in res.attack_surface.query_params
