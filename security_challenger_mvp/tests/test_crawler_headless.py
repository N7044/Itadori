"""Headless crawler mode: scope predicate + browser-rendered discovery."""

import os
from pathlib import Path
import ssl
import tempfile

import pytest

from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    CrawlerConfig,
    LabConfig,
    ScopeConfig,
)
from challenger.crawler import crawl
from challenger.crawler_headless import crawl_headless, is_browser_request_allowed
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


# --- Scope predicate (pure, no browser) ---

def test_hostless_urls_allowed():
    assert is_browser_request_allowed("data:text/html,x", "lab.test", {"lab.test"}, True)
    assert is_browser_request_allowed("about:blank", "lab.test", {"lab.test"}, True)


def test_seed_host_allowed_when_same_host_only():
    assert is_browser_request_allowed("https://lab.test/app.js", "lab.test", {"lab.test"}, True)


def test_other_scope_host_blocked_when_same_host_only():
    assert not is_browser_request_allowed(
        "https://api.lab.test/x", "lab.test", {"lab.test", "api.lab.test"}, True
    )


def test_other_scope_host_allowed_when_not_same_host_only():
    assert is_browser_request_allowed(
        "https://api.lab.test/x", "lab.test", {"lab.test", "api.lab.test"}, False
    )


def test_out_of_scope_host_blocked():
    assert not is_browser_request_allowed("https://evil.invalid/x", "lab.test", {"lab.test"}, False)


def test_headless_config_default_off():
    assert CrawlerConfig().headless is False


# --- Browser-rendered discovery (requires playwright + chromium) ---

def _playwright_available() -> bool:
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False
    root = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    candidates = [root] if root else []
    candidates.append(r"D:\Apps\ms-playwright")
    for base in candidates:
        if base and any(Path(base).glob("chromium-*")):
            return True
    return False


requires_browser = pytest.mark.skipif(
    not _playwright_available(), reason="playwright/chromium not installed"
)


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


SPA_BODY = b"""<html><head><title>spa</title></head>
<body><div id="app"></div>
<script>
document.addEventListener('DOMContentLoaded', function () {
  document.getElementById('app').innerHTML =
    '<a href="/spa-route">client route</a>' +
    '<form action="/spa-submit" method="get"><input name="q"></form>';
});
</script>
</body></html>"""


def _lab_config(port: int) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        crawler=CrawlerConfig(enabled=True, headless=True, max_pages=5),
        targets=[f"https://lab.test:{port}/"],
    )


@requires_browser
def test_headless_discovers_client_side_surface(pki):
    """CSR-injected links/forms are invisible to static parsing; headless sees them."""

    def router(method, path):
        if path == "/":
            return 200, [("Content-Type", "text/html")], SPA_BODY
        return 200, [("Content-Type", "text/html")], b"<html>plain</html>"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _lab_config(srv.port)
        seed = f"https://lab.test:{srv.port}/"

        # Static crawler sees NO client-side surface
        transport = PinnedTransport(
            cfg,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
        )
        static_result = crawl(seed, transport, max_pages=3, max_depth=2)
        assert not any("spa-route" in u for u in static_result.discovered_urls)
        assert len(static_result.attack_surface.forms) == 0

        # Headless crawler renders the DOM and finds both
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        result = crawl_headless(seed, cfg, max_pages=3, max_depth=2, resolver=resolver)
        assert any("spa-route" in u for u in result.discovered_urls), result.discovered_urls
        assert any("spa-submit" in f.action for f in result.attack_surface.forms)
    finally:
        srv.close()


@requires_browser
def test_headless_stays_in_scope(pki):
    """Links to out-of-scope hosts must not be fetched by the browser crawl."""

    def router(method, path):
        if path == "/":
            return (
                200,
                [("Content-Type", "text/html")],
                b'<html><a href="https://evil.invalid/x">evil</a>'
                b'<a href="/local">local</a></html>',
            )
        return 200, [("Content-Type", "text/html")], b"<html>ok</html>"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _lab_config(srv.port)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        result = crawl_headless(
            f"https://lab.test:{srv.port}/", cfg, max_pages=5, max_depth=2, resolver=resolver
        )
        visited_urls = {p.url for p in result.pages}
        assert not any("evil.invalid" in u for u in visited_urls)
        assert any("/local" in u for u in visited_urls)
    finally:
        srv.close()
