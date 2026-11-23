"""Integration tests for the aggressive crawler discovery features.

Uses the local TLS lab server with a path router so each endpoint can serve
distinct content (robots.txt, sitemaps, JS bundles, forms, throttle responses).
"""

import ssl

import pytest

from challenger.config import AppConfig, AuthorizationConfig, CrawlerConfig, LabConfig, ScopeConfig
from challenger.crawler import crawl
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

HTML = [("Content-Type", "text/html")]
JS = [("Content-Type", "application/javascript")]
TEXT = [("Content-Type", "text/plain")]
XML = [("Content-Type", "application/xml")]


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("discovery-pki")
    return PKIFixture(tmp_path)


def _make_transport(pki, config, server):
    def test_ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(
        config,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=test_ssl_ctx,
    )


def _make_config(server, **crawler_kwargs) -> AppConfig:
    return AppConfig(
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
        crawler=CrawlerConfig(enabled=True, **crawler_kwargs),
        targets=[f"https://lab.test:{server.port}/"],
    )


def _start_server(pki, router):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, response_headers=HTML, response_body=b"<html></html>")
    server.router = router
    return server


def test_known_files_seed_crawl(pki):
    def router(method, path):
        if path == "/robots.txt":
            body = f"User-agent: *\nDisallow: /admin/\nSitemap: https://lab.test:{server.port}/sitemap.xml\n"
            return 200, TEXT, body.encode()
        if path == "/sitemap.xml":
            body = (
                '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f"<url><loc>https://lab.test:{server.port}/about</loc></url>"
                f"<url><loc>https://lab.test:{server.port}/contact</loc></url>"
                "</urlset>"
            )
            return 200, XML, body.encode()
        return 200, HTML, b"<html><body>page</body></html>"

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=20, max_depth=2, known_files=True)
        transport = _make_transport(pki, config, server)
        res = crawl(f"https://lab.test:{server.port}/", transport, max_pages=20, max_depth=2, known_files=True)

        assert f"https://lab.test:{server.port}/admin/" in res.discovered_urls
        assert f"https://lab.test:{server.port}/about" in res.discovered_urls
        assert f"https://lab.test:{server.port}/contact" in res.discovered_urls
    finally:
        server.close()


def test_js_mining_discovers_api_endpoints(pki):
    def router(method, path):
        if path == "/":
            return 200, HTML, b'<html><body><script src="/app.js"></script></body></html>'
        if path == "/app.js":
            return 200, JS, b'fetch("/api/v1/users"); axios.post("/api/login", d);'
        return 200, HTML, b"<html><body>page</body></html>"

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=20, max_depth=2)
        transport = _make_transport(pki, config, server)
        res = crawl(f"https://lab.test:{server.port}/", transport, max_pages=20, max_depth=2, js_mining=True)

        assert f"https://lab.test:{server.port}/api/v1/users" in res.attack_surface.js_endpoints
        assert f"https://lab.test:{server.port}/api/login" in res.attack_surface.js_endpoints
        # mined endpoints are followed by the crawler too
        assert f"https://lab.test:{server.port}/api/v1/users" in res.discovered_urls
    finally:
        server.close()


def test_forms_are_collected_into_attack_surface(pki):
    def router(method, path):
        return 200, HTML, (
            b'<html><body>'
            b'<form action="/search" method="get"><input name="q"><input name="cat"></form>'
            b'<form action="/login" method="post"><input name="u"><input type="password" name="p"></form>'
            b"</body></html>"
        )

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=5, max_depth=1)
        transport = _make_transport(pki, config, server)
        res = crawl(f"https://lab.test:{server.port}/", transport, max_pages=5, max_depth=1)

        assert len(res.attack_surface.forms) == 2
        get_form = next(f for f in res.attack_surface.forms if f.method == "GET")
        assert get_form.field_names() == ["q", "cat"]
        targets = res.attack_surface.get_form_targets()
        assert targets == [f"https://lab.test:{server.port}/search?q=&cat="]
        summary = res.attack_surface.summary()
        assert summary["forms"] == 2
        assert summary["unique_params"] == 4
    finally:
        server.close()


def test_filter_similar_dedupes_numeric_id_pages(pki):
    links = "".join(f'<a href="/users/{i}">u{i}</a>' for i in range(8))

    def router(method, path):
        return 200, HTML, f"<html><body>{links}</body></html>".encode()

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=20, max_depth=2)
        transport = _make_transport(pki, config, server)
        res = crawl(
            f"https://lab.test:{server.port}/", transport,
            max_pages=20, max_depth=2, filter_similar=True,
        )
        user_pages = [p for p in res.pages if "/users/" in p.url]
        assert len(user_pages) == 1  # /users/0 crawled, /users/1..7 same shape
    finally:
        server.close()


def test_out_scope_patterns_block_paths(pki):
    def router(method, path):
        return 200, HTML, b'<html><body><a href="/public/a">p</a><a href="/admin/b">a</a></body></html>'

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=10, max_depth=2)
        transport = _make_transport(pki, config, server)
        res = crawl(
            f"https://lab.test:{server.port}/", transport,
            max_pages=10, max_depth=2, out_scope_patterns=[r"/admin"],
        )
        assert f"https://lab.test:{server.port}/public/a" in res.discovered_urls
        assert f"https://lab.test:{server.port}/admin/b" not in res.discovered_urls
    finally:
        server.close()


def test_depth_first_strategy_order(pki):
    def router(method, path):
        if path == "/":
            return 200, HTML, b'<html><body><a href="/a">a</a><a href="/b">b</a></body></html>'
        if path == "/b":
            return 200, HTML, b'<html><body><a href="/b/y">y</a></body></html>'
        return 200, HTML, b"<html><body>leaf</body></html>"

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=10, max_depth=3)
        transport = _make_transport(pki, config, server)
        res = crawl(
            f"https://lab.test:{server.port}/", transport,
            max_pages=10, max_depth=3, strategy="depth-first",
        )
        base = f"https://lab.test:{server.port}"
        assert res.discovered_urls == [f"{base}/", f"{base}/b", f"{base}/b/y", f"{base}/a"]
    finally:
        server.close()


def test_throttle_backoff_retries_429_then_succeeds(pki):
    attempts = {"count": 0}

    def router(method, path):
        if path == "/flaky":
            attempts["count"] += 1
            if attempts["count"] < 3:
                return 429, TEXT, b"slow down"
            return 200, HTML, b"<html><body>ok</body></html>"
        return 200, HTML, b'<html><body><a href="/flaky">f</a></body></html>'

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=5, max_depth=1)
        transport = _make_transport(pki, config, server)
        res = crawl(
            f"https://lab.test:{server.port}/", transport,
            max_pages=5, max_depth=1, throttle_retries=2, throttle_backoff=0.01,
        )
        flaky = next(p for p in res.pages if p.url.endswith("/flaky"))
        assert flaky.error is None
        assert flaky.response is not None and flaky.response.status_code == 200
        assert attempts["count"] == 3
    finally:
        server.close()


def test_crawler_adopts_redirect_target_as_base(pki):
    def router(method, path):
        if path == "/":
            return 301, [("Location", "/landing"), ("Content-Type", "text/plain")], b""
        if path == "/landing":
            return 200, HTML, b'<html><body><a href="/page1">one</a></body></html>'
        return 200, HTML, b"<html><body>leaf</body></html>"

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=10, max_depth=2)
        transport = _make_transport(pki, config, server)
        res = crawl(f"https://lab.test:{server.port}/", transport, max_pages=10, max_depth=2)

        base = f"https://lab.test:{server.port}"
        # Seed redirected to /landing: crawler re-bases and crawls from there
        assert f"{base}/landing" in res.discovered_urls
        assert f"{base}/page1" in res.discovered_urls
    finally:
        server.close()


def test_runner_expands_targets_with_form_and_js_discovery(pki):
    def router(method, path):
        if path == "/":
            return 200, HTML, (
                b'<html><body>'
                b'<form action="/search" method="get"><input name="q"></form>'
                b'<script src="/app.js"></script>'
                b"</body></html>"
            )
        if path == "/app.js":
            return 200, JS, b'fetch("/api/v1/users");'
        return 200, HTML, b"<html><body>page</body></html>"

    server = _start_server(pki, router)
    try:
        config = _make_config(server, max_pages=10, max_depth=1, js_mining=True)
        transport = _make_transport(pki, config, server)
        report = run_scan(config, transport=transport)

        base = f"https://lab.test:{server.port}"
        assert f"{base}/search?q=" in report.targets_scanned
        assert f"{base}/api/v1/users" in report.targets_scanned

        surface_obs = [o for o in report.observations if o.kind == "attack_surface_summary"]
        assert surface_obs, "expected an attack surface summary observation"
        assert surface_obs[0].kill_chain_phase.value == "reconnaissance"
        assert surface_obs[0].evidence["forms"] == 1
        assert surface_obs[0].evidence["js_endpoints"] == 1
    finally:
        server.close()
