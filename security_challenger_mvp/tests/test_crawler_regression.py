"""Phase 0 regression tests for multi-page discovery, headless+static merge,
SimHash boilerplate resilience, redirect adoption, and error warnings.

Fixture site contains >= 12 distinct linked pages sharing common HTML template
chrome (header/nav/footer/CSS/meta), including plain HTML links (depth 1 & 2),
robots.txt & sitemap.xml entries, external JS bundle endpoints, and CSR-injected
links + fetch() XHR endpoints.
"""

from __future__ import annotations

from pathlib import Path
import ssl
import tempfile

import pytest

from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.crawler import crawl
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

HTML = [("Content-Type", "text/html; charset=utf-8")]
JS = [("Content-Type", "application/javascript")]
TEXT = [("Content-Type", "text/plain")]
XML = [("Content-Type", "application/xml")]

SHARED_HEAD_AND_NAV = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{title} - Acme Platform Portal</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 0; padding: 0; color: #1e293b; }}
    .site-header {{ background: #0f172a; color: #f8fafc; padding: 12px 24px; display: flex; gap: 16px; }}
    .site-nav a {{ color: #cbd5e1; text-decoration: none; margin-right: 12px; font-weight: 500; }}
    .site-footer {{ background: #f1f5f9; padding: 24px; margin-top: 40px; font-size: 13px; color: #64748b; }}
    .container {{ max-width: 960px; margin: 24px auto; padding: 0 16px; }}
  </style>
  <script src="/static/app.js"></script>
</head>
<body>
  <header class="site-header">
    <div class="brand">Acme Enterprise Platform</div>
    <nav class="site-nav" aria-label="Main navigation">
      <a href="/">Home</a>
      <a href="/about">About Us</a>
      <a href="/pricing">Pricing Plans</a>
      <a href="/blog">Engineering Blog</a>
      <a href="/contact">Contact Support</a>
      <a href="/faq">Frequently Asked Questions</a>
      <a href="/docs">Documentation</a>
    </nav>
  </header>
  <main class="container">
    <h1>{heading}</h1>
    {body}
  </main>
  <footer class="site-footer">
    <p>Copyright 2026 Acme Enterprise Platform Inc. All rights reserved. Terms of Service | Privacy Policy | Security Center | Status Page | System Documentation.</p>
    <p>Global cloud platform infrastructure observability analytics deployment automation compliance portal.</p>
  </footer>
</body>
</html>
"""


def _render_page(title: str, heading: str, body: str) -> bytes:
    return SHARED_HEAD_AND_NAV.format(title=title, heading=heading, body=body).encode("utf-8")


PLAIN_HTML_ROUTES: dict[str, bytes] = {
    "/": _render_page(
        "Home",
        "Welcome to Acme Platform",
        """
        <p>Start exploring our developer cloud platform, tutorials, and guides.</p>
        <div id="csr-mount"></div>
        <script>
          document.addEventListener('DOMContentLoaded', function () {
            document.getElementById('csr-mount').innerHTML =
              '<a href="/csr-dashboard">Open Live Dashboard</a> ' +
              '<a href="/csr-settings">Workspace Settings</a>';
            fetch('/api/csr-metrics').catch(function () {});
          });
        </script>
        """,
    ),
    "/about": _render_page(
        "About",
        "About Our Organization",
        """
        <p>Learn about Acme leadership, engineering culture, and open roles.</p>
        <ul>
          <li><a href="/team">Meet the Team</a></li>
          <li><a href="/careers">Careers & Openings</a></li>
        </ul>
        """,
    ),
    "/pricing": _render_page(
        "Pricing",
        "Transparent Usage Pricing",
        "<p>Starter, Growth, and Enterprise tiers billed monthly or annually.</p>",
    ),
    "/blog": _render_page(
        "Blog",
        "Engineering Articles",
        "<p>Deep dives into distributed scheduling and zero-trust gateways.</p>",
    ),
    "/contact": _render_page(
        "Contact",
        "Contact Our Solutions Team",
        """
        <p>Reach out with technical questions or enterprise onboarding needs.</p>
        <form action="/contact/submit" method="POST">
          <input name="email" type="email" />
          <input name="message" type="text" />
          <button type="submit">Send Inquiry</button>
        </form>
        """,
    ),
    "/faq": _render_page(
        "FAQ",
        "Frequently Asked Questions",
        "<p>Answers covering SLA guarantees, SOC2 reports, and billing cycles.</p>",
    ),
    "/docs": _render_page(
        "Docs",
        "Developer Documentation Hub",
        """
        <p>Guides and SDK references for building against Acme REST APIs.</p>
        <ul>
          <li><a href="/docs/quickstart">Quickstart Tutorial</a></li>
          <li><a href="/docs/api?ver=2">API Reference v2</a></li>
        </ul>
        """,
    ),
    "/team": _render_page(
        "Team",
        "Leadership & Core Maintainers",
        "<p>Meet the architects behind our security and runtime engines.</p>",
    ),
    "/careers": _render_page(
        "Careers",
        "Join Our Remote Engineering Team",
        "<p>Open positions across backend Go, Python security, and TypeScript UI.</p>",
    ),
    "/docs/quickstart": _render_page(
        "Quickstart",
        "Five-Minute CLI Quickstart",
        "<p>Install the CLI package, export your token, and deploy a sandbox service.</p>",
    ),
    "/docs/api": _render_page(
        "API v2",
        "REST API Version 2 Reference",
        "<p>Pagination, idempotency keys, webhook verification signatures, and rate limits.</p>",
    ),
    "/csr-dashboard": _render_page(
        "CSR Dashboard",
        "Client-Rendered Telemetry Dashboard",
        '<p>Live node telemetry overview. <a href="/csr-reports">Download Reports</a></p>',
    ),
    "/csr-settings": _render_page(
        "CSR Settings",
        "Client-Rendered Workspace Settings",
        "<p>Configure SSO providers, webhook secrets, and retention windows.</p>",
    ),
    "/csr-reports": _render_page(
        "CSR Reports",
        "Exportable Audit Archives",
        "<p>Weekly PDF and SARIF compliance exports generated per workspace.</p>",
    ),
    "/robots-hidden": _render_page(
        "Hidden Diagnostics",
        "Robots Disallowed Path",
        "<p>Internal staging diagnostics route declared in robots.txt.</p>",
    ),
    "/sitemap-archive": _render_page(
        "Sitemap Archive",
        "Historical Release Archive",
        "<p>Complete release archive indexed via sitemap.xml.</p>",
    ),
}


def _playwright_available() -> bool:
    try:
        from challenger.ui_forge import is_playwright_chromium_available

        return is_playwright_chromium_available()
    except Exception:
        return False


requires_browser = pytest.mark.skipif(
    not _playwright_available(), reason="playwright/chromium not installed"
)


@pytest.fixture(scope="module")
def regression_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("crawler-regression-pki"))


def _build_fixture_server(pki: PKIFixture) -> ThreadedTLSServer:
    cert, key = pki.cert_files["valid"]
    srv = ThreadedTLSServer(cert, key, response_headers=HTML, response_body=b"<html></html>")

    def router(method: str, path: str):
        clean_path = path.split("?", 1)[0]
        if clean_path == "/robots.txt":
            return 200, TEXT, b"User-agent: *\nDisallow: /robots-hidden\n"
        if clean_path == "/sitemap.xml":
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f"<url><loc>https://lab.test:{srv.port}/sitemap-archive</loc></url>"
                "</urlset>"
            ).encode("utf-8")
            return 200, XML, body
        if clean_path == "/static/app.js":
            return 200, JS, b'fetch("/api/v1/catalog").then(r => r.json());'
        if clean_path == "/api/csr-metrics":
            return 200, [("Content-Type", "application/json")], b'{"ok": true}'
        if clean_path in PLAIN_HTML_ROUTES:
            return 200, HTML, PLAIN_HTML_ROUTES[clean_path]
        return 404, HTML, _render_page("Not Found", "Page Missing", "<p>Unknown route.</p>")

    srv.router = router
    return srv


def _make_regression_config(
    port: int,
    tmp_path: Path,
    *,
    headless: bool,
    hosts: list[str] | None = None,
    seed_host: str = "lab.test",
) -> AppConfig:
    allowed = hosts or ["lab.test"]
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=allowed,
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=allowed,
            allowed_ports_by_scheme={"https": [port]},
        ),
        limits=LimitsConfig(timeout_seconds=5.0, requests_per_second=50.0, burst=50),
        crawler=CrawlerConfig(
            enabled=True,
            max_pages=40,
            max_depth=3,
            same_host_only=True,
            content_similarity=True,
            known_files=True,
            js_mining=True,
            collect_forms=True,
            headless=headless,
        ),
        checks=ChecksConfig(
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
        ),
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
        targets=[f"https://{seed_host}:{port}/"],
    )


def _make_transport(pki: PKIFixture, cfg: AppConfig, hosts: list[str] | None = None) -> PinnedTransport:
    host_map = {h: ["127.0.0.1"] for h in (hosts or ["lab.test"])}

    def ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(cfg, resolver=FakeResolver(host_map), ssl_context_factory=ssl_ctx)


def test_crawler_regression_static_mode_discovers_all_plain_pages_with_simhash(regression_pki, tmp_path):
    """Static-only mode (headless=False, content_similarity=True) must not drop
    distinct templated HTML pages sharing header/nav/footer chrome."""
    srv = _build_fixture_server(regression_pki)
    try:
        cfg = _make_regression_config(srv.port, tmp_path, headless=False)
        transport = _make_transport(regression_pki, cfg)
        res = crawl(
            cfg.targets[0],
            transport,
            max_pages=cfg.crawler.max_pages,
            max_depth=cfg.crawler.max_depth,
            content_similarity=cfg.crawler.content_similarity,
            known_files=cfg.crawler.known_files,
            js_mining=cfg.crawler.js_mining,
            collect_forms=cfg.crawler.collect_forms,
            headless=False,
        )
        base = f"https://lab.test:{srv.port}"
        expected_static = [
            f"{base}/",
            f"{base}/about",
            f"{base}/pricing",
            f"{base}/blog",
            f"{base}/contact",
            f"{base}/faq",
            f"{base}/docs",
            f"{base}/team",
            f"{base}/careers",
            f"{base}/docs/quickstart",
            f"{base}/docs/api?ver=2",
            f"{base}/robots-hidden",
            f"{base}/sitemap-archive",
        ]
        missing = [u for u in expected_static if u not in res.discovered_urls]
        assert not missing, (
            f"Static mode missed {len(missing)}/{len(expected_static)} URLs "
            f"(discovered={len(res.discovered_urls)}): {missing}"
        )
        assert f"{base}/api/v1/catalog" in res.attack_surface.js_endpoints
        assert any(f.action.endswith("/contact/submit") for f in res.attack_surface.forms)
    finally:
        srv.close()


@requires_browser
def test_crawler_regression_headless_merges_static_and_csr_pages(regression_pki, tmp_path):
    """Headless mode must merge static + JS-rendered discovery so it sees BOTH
    CSR routes (/csr-dashboard, /csr-settings, /csr-reports, /api/csr-metrics) AND
    static known_files/js_mining/HTML links (>= 15 URLs total)."""
    srv = _build_fixture_server(regression_pki)
    try:
        cfg = _make_regression_config(srv.port, tmp_path, headless=True)
        transport = _make_transport(regression_pki, cfg)
        res = crawl(
            cfg.targets[0],
            transport,
            max_pages=cfg.crawler.max_pages,
            max_depth=cfg.crawler.max_depth,
            content_similarity=cfg.crawler.content_similarity,
            known_files=cfg.crawler.known_files,
            js_mining=cfg.crawler.js_mining,
            collect_forms=cfg.crawler.collect_forms,
            headless=True,
        )
        base = f"https://lab.test:{srv.port}"
        expected_all = [
            f"{base}/",
            f"{base}/about",
            f"{base}/pricing",
            f"{base}/blog",
            f"{base}/contact",
            f"{base}/faq",
            f"{base}/docs",
            f"{base}/team",
            f"{base}/careers",
            f"{base}/docs/quickstart",
            f"{base}/docs/api?ver=2",
            f"{base}/robots-hidden",
            f"{base}/sitemap-archive",
            f"{base}/csr-dashboard",
            f"{base}/csr-settings",
            f"{base}/csr-reports",
        ]
        missing = [u for u in expected_all if u not in res.discovered_urls]
        assert not missing, (
            f"Headless merged mode missed {len(missing)}/{len(expected_all)} URLs "
            f"(discovered={len(res.discovered_urls)}): {missing}"
        )
        assert f"{base}/api/v1/catalog" in res.attack_surface.js_endpoints
        assert f"{base}/api/csr-metrics" in res.attack_surface.js_endpoints
    finally:
        srv.close()


@requires_browser
def test_crawler_regression_headless_adopts_seed_redirect(regression_pki, tmp_path):
    """If seed redirects to an in-scope canonical host (e.g. lab.test -> canonical.lab.test),
    headless crawl must adopt the canonical origin instead of dropping all links to 1 URL."""
    srv = _build_fixture_server(regression_pki)
    try:
        # Rewrite server router to issue a cross-host in-scope redirect on /
        # for the initial non-canonical host via Host header inspection is not
        # available in srv.router(method, path), so redirect /seed -> www.lab.test/.
        base_orig_router = srv.router

        def redirect_router(method: str, path: str):
            clean = path.split("?", 1)[0]
            if clean == "/seed-redirect":
                return (
                    302,
                    [("Location", f"https://www.lab.test:{srv.port}/"), ("Content-Type", "text/html")],
                    b"<html>redirecting</html>",
                )
            return base_orig_router(method, path)

        srv.router = redirect_router
        cfg = _make_regression_config(
            srv.port,
            tmp_path,
            headless=True,
            hosts=["lab.test", "www.lab.test"],
            seed_host="lab.test",
        )
        # Note: static transport uses PKI cert issued for lab.test, whereas headless
        # ignores HTTPS errors; test crawl_headless directly here so TLS CN on www.lab.test
        # doesn't fail PinnedTransport CN verification, while verifying redirect adoption.
        from challenger.crawler_headless import crawl_headless

        resolver = FakeResolver({"lab.test": ["127.0.0.1"], "www.lab.test": ["127.0.0.1"]})
        res = crawl_headless(
            f"https://lab.test:{srv.port}/seed-redirect",
            cfg,
            max_pages=20,
            max_depth=2,
            same_host_only=True,
            resolver=resolver,
        )
        www_base = f"https://www.lab.test:{srv.port}"
        assert any(u.startswith(www_base) and "/about" in u for u in res.discovered_urls), (
            f"Redirected headless crawl collapsed (discovered={len(res.discovered_urls)}): {res.discovered_urls}"
        )
        assert len(res.discovered_urls) >= 8, res.discovered_urls
    finally:
        srv.close()


def test_crawler_headless_failure_warns_and_preserves_static_coverage(regression_pki, tmp_path, monkeypatch):
    """When headless fails to launch or crashes, crawl(headless=True) must emit a
    crawler_warning surfaced in config_summary['warnings'] and preserve full static coverage."""
    srv = _build_fixture_server(regression_pki)
    try:
        import challenger.crawler_headless as ch

        def _boom(*args, **kwargs):
            raise RuntimeError("chromium crashed at launch")

        monkeypatch.setattr(ch, "crawl_headless", _boom)

        cfg = _make_regression_config(srv.port, tmp_path, headless=True)
        transport = _make_transport(regression_pki, cfg)
        report = run_scan(cfg, transport=transport)

        warnings = report.config_summary.get("warnings") or []
        assert any(
            "RuntimeError" in w.get("error_class", "") or "RuntimeError" in w.get("message", "")
            for w in warnings
        ), warnings
        assert any(
            obs.kind == "crawler_warning" for obs in report.observations
        ), report.observations
        # Static discovery must still survive headless failure (>= 12 URLs)
        assert len(report.targets_scanned) >= 12, report.targets_scanned
    finally:
        srv.close()


def test_crawler_root_302_relative_redirect_and_webpack_chunk_mining(regression_pki, tmp_path, monkeypatch):
    """Root 302 -> login.php (relative Location) and headless-discovered webpack chunks
    must both be followed/mined instead of stalling at the 302 or initial empty XHRs."""
    routes: dict[str, tuple[int, list[tuple[str, str]], bytes]] = {
        "/": (302, [("Location", "login.php"), ("Content-Type", "text/html")], b""),
        "/login.php": (
            200,
            HTML,
            b"<html><head><script src='/static/js/main.8c78.js'></script></head>"
            b"<body><a href='setup.php'>Setup</a><a href='instructions.php'>Docs</a></body></html>",
        ),
        "/setup.php": (200, HTML, b"<html><body>Setup DB</body></html>"),
        "/instructions.php": (200, HTML, b"<html><body>Instructions</body></html>"),
        "/static/js/main.8c78.js": (
            200,
            JS,
            b'var chunks="/static/js/lazy.chunk.js";fetch("/identity/api/auth/login",{method:"POST",body:JSON.stringify({email:"a",password:"b"})});',
        ),
        "/static/js/lazy.chunk.js": (
            200,
            JS,
            b'axios.get("/workshop/api/orders/recent");',
        ),
        "/static/js/runtime-injected.js": (
            200,
            JS,
            b'fetch("/community/api/posts");',
        ),
    }
    cert, key = regression_pki.cert_files["valid"]
    srv = ThreadedTLSServer(cert, key, response_headers=HTML, response_body=b"<html></html>")
    srv.router = lambda method, path: routes.get(path.split("?", 1)[0], (404, HTML, b"not found"))
    try:
        import challenger.crawler_headless as ch
        from challenger.crawler import CrawledPage, CrawlResult as _CrawlResult
        from challenger.discovery.attack import AttackSurface

        def _fake_headless(seed_url, config, **kwargs):
            surf = AttackSurface()
            base = f"https://lab.test:{srv.port}"
            return _CrawlResult(
                seed_url=seed_url,
                pages=[],
                discovered_urls=[],
                attack_surface=surf,
                script_urls=[f"{base}/static/js/runtime-injected.js"],
            )

        monkeypatch.setattr(ch, "crawl_headless", _fake_headless)
        cfg = _make_regression_config(srv.port, tmp_path, headless=True)
        transport = _make_transport(regression_pki, cfg)
        res = crawl(
            cfg.targets[0],
            transport,
            max_pages=20,
            max_depth=2,
            known_files=False,
            js_mining=True,
            headless=True,
        )
        base = f"https://lab.test:{srv.port}"
        assert f"{base}/login.php" in res.discovered_urls
        assert f"{base}/setup.php" in res.discovered_urls
        assert f"{base}/instructions.php" in res.discovered_urls
        # All three JS bundles/chunks (initial + lazy chunk + headless-discovered runtime chunk) mined
        mined_urls = {b.url for b in res.js_bundles}
        assert f"{base}/static/js/main.8c78.js" in mined_urls
        assert f"{base}/static/js/lazy.chunk.js" in mined_urls
        assert f"{base}/static/js/runtime-injected.js" in mined_urls
        # Endpoints inside all chunks surfaced, without .js files polluting js_endpoints
        assert f"{base}/identity/api/auth/login" in res.attack_surface.js_endpoints
        assert f"{base}/workshop/api/orders/recent" in res.attack_surface.js_endpoints
        assert f"{base}/community/api/posts" in res.attack_surface.js_endpoints
        assert not any(ep.endswith(".js") for ep in res.attack_surface.js_endpoints)
    finally:
        srv.close()
