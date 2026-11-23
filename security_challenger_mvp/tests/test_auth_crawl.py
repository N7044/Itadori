"""Authenticated crawling tests: login bootstrap, session threading, privacy."""

import json
import ssl
import tempfile
from pathlib import Path

import pytest

from challenger.config import (
    AppConfig,
    AuthConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    LabConfig,
    ScopeConfig,
)
from challenger.crawler import crawl
from challenger.discovery.auth import (
    cookie_header_value,
    perform_form_login,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

PASSWORD = "Sup3rSecret!"
COOKIE_VALUE = "abc123sessionsecret"


def test_cookie_header_value_parses_and_strips_attributes():
    header, names = cookie_header_value([
        "session=tok123; Path=/; HttpOnly; Secure",
        "prefs=dark; SameSite=Lax",
        "session=dup-ignored; Path=/",
        "no-equals-sign",
    ])
    assert names == ["session", "prefs"]
    assert header == "session=tok123; prefs=dark"


def test_cookie_header_value_empty():
    assert cookie_header_value([]) == ("", [])


def test_auth_config_requires_fields_when_enabled():
    with pytest.raises(ValueError, match="login_url"):
        AuthConfig(enabled=True, username="u", password="p")
    with pytest.raises(ValueError, match="required"):
        AuthConfig(enabled=True, login_url="https://lab.test/login", username="", password="p")
    with pytest.raises(ValueError, match="success_regex"):
        AuthConfig(
            enabled=True,
            login_url="https://lab.test/login",
            username="u",
            password="p",
            success_regex="([unclosed",
        )
    with pytest.raises(ValueError, match="extra_fields"):
        AuthConfig(
            enabled=True,
            login_url="https://lab.test/login",
            username="u",
            password="p",
            extra_fields={"bad\rkey": "x"},
        )


def test_auth_config_disabled_skips_validation():
    cfg = AuthConfig(enabled=False)
    assert cfg.login_url == ""


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_cfg(port: int, auth: AuthConfig | None = None) -> AppConfig:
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
        crawler=CrawlerConfig(enabled=True, max_pages=6, auth=auth or AuthConfig()),
        targets=[f"https://lab.test:{port}/"],
    )


def _make_transport(cfg: AppConfig, pki) -> PinnedTransport:
    return PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
    )


def _auth(port: int, **kwargs) -> AuthConfig:
    return AuthConfig(
        enabled=True,
        login_url=f"https://lab.test:{port}/login",
        username="annie",
        password=PASSWORD,
        username_field="email",
        password_field="password",
        **kwargs,
    )


def test_form_login_success_harvests_session(pki):
    def router(method, path):
        if method == "POST" and path == "/login":
            return 200, [("Set-Cookie", f"session={COOKIE_VALUE}; Path=/; HttpOnly")], b"welcome annie"
        return 404, [], b"nope"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        session = perform_form_login(_make_transport(_make_cfg(srv.port), pki), _auth(srv.port))
        assert session.success
        assert session.cookie_names == ["session"]
        assert session.cookie_header == f"session={COOKIE_VALUE}"
        # Evidence carries names/outcomes only — never the password or cookie value.
        ev = json.dumps(session.evidence())
        assert PASSWORD not in ev and COOKIE_VALUE not in ev
        assert "session" in session.evidence()["cookie_names"]
    finally:
        srv.close()


def test_form_login_success_regex_gates(pki):
    def router(method, path):
        if method == "POST" and path == "/login":
            return 200, [], b"logout"
        return 404, [], b"nope"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        transport = _make_transport(_make_cfg(srv.port), pki)
        ok = perform_form_login(transport, _auth(srv.port, success_regex="logout"))
        assert ok.success
        bad = perform_form_login(transport, _auth(srv.port, success_regex="dashboard"))
        assert not bad.success
        assert bad.detail == "success indicator not found"
    finally:
        srv.close()


def test_form_login_out_of_scope_url_never_fires(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    try:
        auth = AuthConfig(
            enabled=True,
            login_url="https://evil.test/login",
            username="u",
            password="p",
        )
        session = perform_form_login(_make_transport(_make_cfg(srv.port), pki), auth)
        assert not session.success
        assert "rejected" in session.detail
        assert srv.raw_requests_received == []  # no socket was touched
    finally:
        srv.close()


def test_crawl_threads_session_cookie_and_records_evidence(pki):
    def router(method, path):
        if method == "POST" and path == "/login":
            return 200, [("Set-Cookie", f"session={COOKIE_VALUE}; Path=/")], b"ok"
        if method == "GET" and path == "/":
            return 200, [("Content-Type", "text/html")], b'<html><a href="/members">m</a></html>'
        if method == "GET" and path == "/members":
            return 200, [("Content-Type", "text/html")], b"<html>members only</html>"
        return 404, [], b"missing"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _make_cfg(srv.port, _auth(srv.port))
        result = crawl(
            f"https://lab.test:{srv.port}/",
            _make_transport(cfg, pki),
            max_pages=6,
            auth=cfg.crawler.auth,
        )
        assert result.auth_evidence is not None
        assert result.auth_evidence["success"] is True
        assert any(p.url.endswith("/members") for p in result.pages)
        # The members fetch carried the session cookie (raw request headers).
        members_reqs = [
            r for r in srv.raw_requests_received if b"GET /members" in r
        ]
        assert members_reqs and any(
            f"session={COOKIE_VALUE}".encode() in r for r in members_reqs
        )
        # Privacy: the cookie value never lands in the stored evidence.
        assert COOKIE_VALUE not in json.dumps(result.auth_evidence)
    finally:
        srv.close()


def test_crawl_failed_login_continues_anonymous(pki):
    def router(method, path):
        if method == "POST" and path == "/login":
            return 401, [], b"denied"
        if method == "GET" and path == "/":
            return 200, [("Content-Type", "text/html")], b"<html>public</html>"
        return 404, [], b"missing"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _make_cfg(srv.port, _auth(srv.port))
        result = crawl(
            f"https://lab.test:{srv.port}/",
            _make_transport(cfg, pki),
            max_pages=4,
            auth=cfg.crawler.auth,
        )
        assert result.auth_evidence is not None
        assert result.auth_evidence["success"] is False
        assert result.pages  # crawl still ran, unauthenticated
    finally:
        srv.close()


def test_runner_emits_auth_login_observation(pki):
    from challenger.runner import run_scan

    def router(method, path):
        if method == "POST" and path == "/login":
            return 200, [("Set-Cookie", f"session={COOKIE_VALUE}; Path=/")], b"ok"
        if method == "GET" and path == "/":
            return 200, [("Content-Type", "text/html")], b"<html>home</html>"
        return 404, [], b"missing"

    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        cfg = _make_cfg(srv.port, _auth(srv.port))
        cfg = cfg.model_copy(update={"checks": ChecksConfig(headers=cfg.checks.headers)})
        report = run_scan(cfg, transport=_make_transport(cfg, pki))
        obs = [o for o in report.observations if o.kind == "auth_login_summary"]
        assert len(obs) == 1
        assert obs[0].evidence["success"] is True
        blob = json.dumps([o.evidence for o in report.observations])
        assert COOKIE_VALUE not in blob and PASSWORD not in blob
    finally:
        srv.close()
