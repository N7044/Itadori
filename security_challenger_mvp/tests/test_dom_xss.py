"""Tests for browser-verified DOM XSS (#1)."""

import os
from pathlib import Path
import ssl
import tempfile
import urllib.parse

import pytest

from challenger.checks.base import CheckContext
from challenger.checks.dom_xss import DOMXSSCheck, build_payloads
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    DOMXSSConfig,
    LabConfig,
    ScopeConfig,
)
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import Target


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


def test_build_payloads_carry_canary_and_token():
    payloads = build_payloads("tok123")
    assert len(payloads) >= 2
    for payload, token in payloads:
        assert "__challenger_dom_xss" in payload
        assert token == "tok123" and token in payload


VULN_PAGE = b"""<html><body>
<script>
// Vulnerable sink: writes the 'q' query parameter straight into the DOM.
const q = new URLSearchParams(location.search).get('q') || '';
document.write(q);
</script>
</body></html>"""

HASH_VULN_PAGE = b"""<html><body>
<script>
// Vulnerable fragment sink.
document.write(decodeURIComponent(location.hash.slice(1)));
</script>
</body></html>"""

SAFE_PAGE = b"""<html><body>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
const div = document.createElement('div');
div.textContent = q;  // safe: text node, no markup interpretation
document.body.appendChild(div);
</script>
</body></html>"""


def _ctx(port: int, path: str, query: str, *, probe_hash: bool = False) -> CheckContext:
    cfg = AppConfig(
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
        checks=ChecksConfig(
            dom_xss=DOMXSSConfig(enabled=True, parameters=["q"], probe_hash=probe_hash)
        ),
        targets=[f"https://lab.test:{port}/"],
    )
    return CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=port, path=path, query=query),
        response=None,
        config=cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
    )


@requires_browser
def test_dom_xss_confirmed_when_browser_executes(pki):
    def router(method, path):
        return 200, [("Content-Type", "text/html")], VULN_PAGE

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        result = DOMXSSCheck().run(_ctx(srv.port, "/", "q=hello"))
    finally:
        srv.close()

    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, [(f.reason_code, f.rationale) for f in result.findings]
    assert confirmed[0].reason_code == "payload_executed_in_browser"
    assert confirmed[0].severity == "high"


@requires_browser
def test_dom_xss_rejected_when_sink_is_safe(pki):
    def router(method, path):
        return 200, [("Content-Type", "text/html")], SAFE_PAGE

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        result = DOMXSSCheck().run(_ctx(srv.port, "/", "q=hello"))
    finally:
        srv.close()

    assert result.findings, "expected verdict findings"
    assert all(f.status == FindingStatus.rejected for f in result.findings), [
        (f.status, f.reason_code) for f in result.findings
    ]


@requires_browser
def test_dom_xss_fragment_probe(pki):
    def router(method, path):
        return 200, [("Content-Type", "text/html")], HASH_VULN_PAGE

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        result = DOMXSSCheck().run(_ctx(srv.port, "/", "", probe_hash=True))
    finally:
        srv.close()

    frag = [f for f in result.findings if "fragment" in f.stable_key]
    assert frag, [f.stable_key for f in result.findings]
    assert frag[0].status == FindingStatus.confirmed


def test_dom_xss_disabled_by_default():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
    )
    result = DOMXSSCheck().run(ctx)
    assert result.findings == [] and result.observations == []
