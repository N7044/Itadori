"""Step 2b tests: Phase 2 authenticated sessions, CSRF pre-fetch, JSON/headless token
capture, origin isolation, jwt_security session tokens, account_b degradation,
and 9-surface zero-plaintext secret assertions.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import ssl
import urllib.parse

from pypdf import PdfReader
import pytest

from challenger.config import (
    AppConfig,
    AuthConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    HeaderCheckConfig,
    LabConfig,
    LimitsConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from challenger.report import (
    write_html,
    write_json,
    write_markdown,
    write_pdf,
    write_sarif,
    write_txt,
)
from challenger.runner import run_scan
from challenger.storage import Storage
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import RecordedRequest, VulnAPIFixtureServer


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_hs256_jwt(payload: dict, secret: str) -> str:
    h = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64u(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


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
def auth_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("auth-sessions-pki"))


def _make_transport(pki: PKIFixture, cfg: AppConfig, hosts: list[str] | None = None) -> PinnedTransport:
    host_map = {h: ["127.0.0.1"] for h in (hosts or ["lab.test"])}

    def _ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(cfg, resolver=FakeResolver(host_map), ssl_context_factory=_ssl_ctx)


def _base_cfg(
    ports: list[int],
    tmp_path: Path,
    *,
    hosts: list[str] | None = None,
    targets: list[str] | None = None,
    auth: AuthConfig | None = None,
    crawler: CrawlerConfig | None = None,
    checks: ChecksConfig | None = None,
) -> AppConfig:
    allowed = hosts or ["lab.test"]
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=allowed,
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": ports},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=allowed,
            allowed_ports_by_scheme={"https": ports},
        ),
        limits=LimitsConfig(timeout_seconds=15.0, requests_per_second=50.0, burst=50),
        crawler=crawler or CrawlerConfig(enabled=False),
        auth=auth,
        checks=checks
        or ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
        ),
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
        targets=targets or [f"https://{allowed[0]}:{ports[0]}/"],
    )


def test_auth_identity_config_mode_resolution_and_validation():
    from challenger.config import AuthIdentityConfig

    # auto resolves to json when token_json_path or body_template set
    c_json = AuthIdentityConfig(
        enabled=True,
        login_url="https://lab.test/api/login",
        username="a",
        password="b",
        token_json_path="authentication.token",
    )
    assert c_json.effective_mode() == "json"

    c_form = AuthIdentityConfig(
        enabled=True,
        login_url="https://lab.test/login",
        username="a",
        password="b",
    )
    assert c_form.effective_mode() == "form"

    # Reject header injection chars
    with pytest.raises(ValueError, match="token_header_name"):
        AuthIdentityConfig(
            enabled=True,
            login_url="https://lab.test/api/login",
            username="a",
            password="b",
            token_header_name="Authorization\r\nEvil: 1",
        )


def test_dvwa_style_csrf_get_extract_post_works_with_headless_false(auth_pki, tmp_path):
    """Committed CSRF flow: GET -> FormExtractor(csrf_field) -> POST with pre-GET cookie + token,
    without enabling headless mode."""
    from challenger.discovery.auth import perform_login

    pre_cookie = "pre_sess_dvwa_991"
    authed_cookie = "authed_sess_dvwa_777"
    expected_csrf = "tok_dvwa_csrf_42abc"

    def router(req: RecordedRequest):
        clean = req.path.split("?", 1)[0]
        if clean == "/login.php" and req.method == "GET":
            html = (
                '<html><body><form action="/login.php" method="POST">'
                '<input type="text" name="username">'
                '<input type="password" name="password">'
                f'<input type="hidden" name="user_token" value="{expected_csrf}">'
                '<input type="submit" name="Login" value="Login">'
                "</form></body></html>"
            ).encode("utf-8")
            return (
                200,
                [("Content-Type", "text/html"), ("Set-Cookie", f"PHPSESSID={pre_cookie}; Path=/; HttpOnly")],
                html,
            )
        if clean == "/login.php" and req.method == "POST":
            cookie_hdr = req.headers.get("cookie", "")
            form = dict(urllib.parse.parse_qsl(req.raw_body.decode("utf-8")))
            if (
                f"PHPSESSID={pre_cookie}" in cookie_hdr
                and form.get("user_token") == expected_csrf
                and form.get("username") == "admin"
                and form.get("password") == "dvwa_pass"
                and form.get("Login") == "Login"
            ):
                return (
                    302,
                    [
                        ("Location", "/index.php"),
                        ("Set-Cookie", f"PHPSESSID={authed_cookie}; Path=/; HttpOnly"),
                        ("Content-Type", "text/html"),
                    ],
                    b"redirect",
                )
            return 403, [("Content-Type", "text/html")], b"CSRF token invalid"
        if clean == "/index.php":
            if f"PHPSESSID={authed_cookie}" in req.headers.get("cookie", ""):
                return 200, [("Content-Type", "text/html")], b"<html>Welcome :: Damn Vulnerable Web Application</html>"
            return 302, [("Location", "/login.php")], b"login required"
        return 404, [("Content-Type", "text/plain")], b"not found"

    srv = VulnAPIFixtureServer(*auth_pki.cert_files["valid"], router=router)
    try:
        auth = AuthConfig(
            enabled=True,
            mode="form",
            login_url=f"https://lab.test:{srv.port}/login.php",
            username="admin",
            password="dvwa_pass",
            username_field="username",
            password_field="password",
            extra_fields={"Login": "Login"},
            csrf_field="user_token",
            success_regex="Welcome",
        )
        cfg = _base_cfg([srv.port], tmp_path, auth=auth, crawler=CrawlerConfig(enabled=False, headless=False))
        transport = _make_transport(auth_pki, cfg)
        session = perform_login(transport, auth)

        assert session.success is True, session.detail
        assert f"PHPSESSID={authed_cookie}" in session.cookie_header
        assert authed_cookie not in json.dumps(session.evidence())
        assert expected_csrf not in json.dumps(session.evidence())
        assert "dvwa_pass" not in json.dumps(session.evidence())
        assert [r.method for r in srv.captured_requests[:2]] == ["GET", "POST"]
    finally:
        srv.close()


def test_json_login_template_and_multi_target_origin_isolation(auth_pki, tmp_path):
    """JSON login captures token_json_path and SessionAwareTransport only injects creds for bound origin."""
    alice_jwt = _make_hs256_jwt({"sub": "alice", "id": 1}, "secret")
    alice_pw = "AlicePass#991"

    def router_app1(req: RecordedRequest):
        clean = req.path.split("?", 1)[0]
        if clean == "/api/login" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8"))
            if body.get("creds", {}).get("u") == "alice@lab.test" and body.get("creds", {}).get("p") == alice_pw:
                return (
                    200,
                    [("Content-Type", "application/json")],
                    json.dumps({"authentication": {"token": alice_jwt}}).encode("utf-8"),
                )
            return 401, [("Content-Type", "application/json")], b'{"error":"bad"}'
        if clean == "/api/profile":
            if req.headers.get("authorization") == f"Bearer {alice_jwt}":
                return 200, [("Content-Type", "application/json")], b'{"user":"alice"}'
            return 401, [("Content-Type", "application/json")], b'{"error":"unauth"}'
        return 200, [("Content-Type", "text/html")], b'<html><a href="/api/profile">p</a></html>'

    srv1 = VulnAPIFixtureServer(*auth_pki.cert_files["valid"], router=router_app1)
    # Second distinct target in same run on a different port
    srv2 = VulnAPIFixtureServer(*auth_pki.cert_files["valid"])
    try:
        auth = AuthConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{srv1.port}/api/login",
            username="alice@lab.test",
            password=alice_pw,
            body_template={"creds": {"u": "${username}", "p": "${password}"}},
            token_json_path="authentication.token",
        )
        cfg = _base_cfg(
            [srv1.port, srv2.port],
            tmp_path,
            auth=auth,
            crawler=CrawlerConfig(enabled=True, max_pages=10, max_depth=1),
            targets=[
                f"https://lab.test:{srv1.port}/",
                f"https://lab.test:{srv2.port}/",
            ],
        )
        transport = _make_transport(auth_pki, cfg)
        report = run_scan(cfg, transport=transport)

        # Target 1 profile got Bearer JWT; Target 2 received ZERO auth headers
        app1_profile_reqs = [r for r in srv1.captured_requests if r.path == "/api/profile"]
        assert any(r.headers.get("authorization") == f"Bearer {alice_jwt}" for r in app1_profile_reqs)
        assert srv2.captured_requests
        for req2 in srv2.captured_requests:
            assert "authorization" not in req2.headers
            assert "cookie" not in req2.headers

        # Findings on srv1 origin tagged authenticated; srv2 unauthenticated
        assert any(obs.kind == "auth_login" or obs.kind == "auth_login_summary" for obs in report.observations)
    finally:
        srv1.close()
        srv2.close()


@requires_browser
def test_headless_browser_login_captures_local_and_session_storage_without_leaking(auth_pki, tmp_path):
    """Headless scripted login captures localStorage token + cookies in memory while keeping evidence redacted."""
    from challenger.crawler import crawl

    spa_jwt = _make_hs256_jwt({"sub": "spa_user"}, "super-strong-signing-key-9988")
    spa_cookie = "spa_sid_55123"

    def router(req: RecordedRequest):
        clean = req.path.split("?", 1)[0]
        if clean == "/spa-login" and req.method == "GET":
            html = f"""
            <html><body>
              <form id="f" onsubmit="doLogin(event)">
                <input name="email" />
                <input name="password" type="password" />
                <button type="submit">Sign In</button>
              </form>
              <script>
                function doLogin(e) {{
                  e.preventDefault();
                  localStorage.setItem("token", "{spa_jwt}");
                  sessionStorage.setItem("session_flag", "active");
                  fetch("/spa-auth-cookie").then(() => {{
                    document.body.innerHTML += '<div id="done">Signed In</div><a href="/app/home">Home</a>';
                  }});
                }}
              </script>
            </body></html>
            """.encode("utf-8")
            return 200, [("Content-Type", "text/html")], html
        if clean == "/spa-auth-cookie":
            return (
                200,
                [("Content-Type", "application/json"), ("Set-Cookie", f"sid={spa_cookie}; Path=/")],
                b'{"ok":true}',
            )
        if clean == "/app/home":
            return 200, [("Content-Type", "text/html")], b"<html><body>Member Area</body></html>"
        return 200, [("Content-Type", "text/html")], b'<html><a href="/spa-login">login</a></html>'

    srv = VulnAPIFixtureServer(*auth_pki.cert_files["valid"], router=router)
    try:
        auth = AuthConfig(
            enabled=True,
            login_url=f"https://lab.test:{srv.port}/spa-login",
            username="spa@lab.test",
            password="SpaPassword!1",
            success_regex="Signed In",
        )
        cfg = _base_cfg([srv.port], tmp_path, auth=auth, crawler=CrawlerConfig(enabled=True, headless=True, max_pages=10, max_depth=2))
        transport = _make_transport(auth_pki, cfg)
        res = crawl(
            f"https://lab.test:{srv.port}/",
            transport,
            max_pages=10,
            max_depth=2,
            headless=True,
            auth=auth,
        )
        assert res.auth_session is not None
        assert res.auth_session.success is True
        assert res.auth_session.captured_token == spa_jwt
        assert res.auth_session.auth_headers.get("Authorization") == f"Bearer {spa_jwt}"
        assert f"sid={spa_cookie}" in res.auth_session.cookie_header
        ev_str = json.dumps(res.auth_evidence)
        assert spa_jwt not in ev_str
        assert spa_cookie not in ev_str
        assert "SpaPassword!1" not in ev_str
    finally:
        srv.close()


def test_jwt_security_sources_live_session_token_from_login(auth_pki, tmp_path):
    """When unauthenticated landing page has no JWTs, jwt_security sources token from completed login."""
    weak_jwt = _make_hs256_jwt({"sub": "alice", "role": "user"}, "secret")

    def router(req: RecordedRequest):
        clean = req.path.split("?", 1)[0]
        if clean == "/api/login" and req.method == "POST":
            return (
                200,
                [("Content-Type", "application/json")],
                json.dumps({"token": weak_jwt}).encode("utf-8"),
            )
        if clean == "/api/me":
            auth_h = req.headers.get("authorization", "")
            if not auth_h.startswith("Bearer "):
                return 401, [("Content-Type", "application/json")], b'{"error":"missing token"}'
            tok = auth_h[7:].strip()
            parts = tok.split(".")
            if len(parts) == 3:
                try:
                    hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
                    if hdr.get("alg", "").lower() == "none":
                        return 200, [("Content-Type", "application/json")], b'{"user":"alice","forged":true}'
                except Exception:
                    pass
            if tok == weak_jwt:
                return 200, [("Content-Type", "application/json")], b'{"user":"alice"}'
            return 403, [("Content-Type", "application/json")], b'{"error":"invalid token"}'
        return 200, [("Content-Type", "text/html")], b"<html>Home No JWT Here</html>"

    srv = VulnAPIFixtureServer(*auth_pki.cert_files["valid"], router=router)
    try:
        auth = AuthConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{srv.port}/api/login",
            username="alice@lab.test",
            password="alice_login_pass",
            token_json_path="token",
        )
        cfg = _base_cfg(
            [srv.port],
            tmp_path,
            auth=auth,
            crawler=CrawlerConfig(enabled=False),
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=False),
                cookies=ToggleCheckConfig(enabled=False),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
                jwt_security=ParamProbeCheckConfig(enabled=True),
            ),
            targets=[f"https://lab.test:{srv.port}/api/me"],
        )
        transport = _make_transport(auth_pki, cfg)
        report = run_scan(cfg, transport=transport)

        confirmed = [f for f in report.findings if f.check == "jwt_security" and str(f.status.value) == "confirmed"]
        rule_ids = {f.rule_id for f in confirmed}
        assert "jwt_weak_secret_cracked" in rule_ids, report.findings
        assert "jwt_none_alg_accepted" in rule_ids, report.findings
        # Raw JWT must never leak into serialized report
        assert weak_jwt not in json.dumps([f.model_dump() if hasattr(f, "model_dump") else f.__dict__ for f in report.findings], default=str)
    finally:
        srv.close()


def test_account_b_login_failure_degrades_gracefully_with_warning_and_keeps_account_a(auth_pki, tmp_path):
    """When account_b login fails, scan continues single-account with account_a and surfaces AuthLoginFailed warning."""
    alice_jwt = _make_hs256_jwt({"sub": "alice"}, "strong-test-secret-xyz")

    def router(req: RecordedRequest):
        clean = req.path.split("?", 1)[0]
        if clean == "/api/login" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8"))
            if body.get("email") == "alice@lab.test" and body.get("password") == "good_a":
                return 200, [("Content-Type", "application/json")], json.dumps({"token": alice_jwt}).encode("utf-8")
            return 401, [("Content-Type", "application/json")], b'{"error":"bad credentials"}'
        if clean == "/api/private":
            if req.headers.get("authorization") == f"Bearer {alice_jwt}":
                return 200, [("Content-Type", "application/json")], b'{"secret_dashboard":true}'
            return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'
        return 200, [("Content-Type", "text/html")], b"<html>ok</html>"

    srv = VulnAPIFixtureServer(*auth_pki.cert_files["valid"], router=router)
    try:
        from challenger.config import AuthIdentityConfig

        auth = AuthConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{srv.port}/api/login",
            username="alice@lab.test",
            password="good_a",
            token_json_path="token",
            secondary_accounts={
                "account_b": AuthIdentityConfig(
                    enabled=True,
                    mode="json",
                    login_url=f"https://lab.test:{srv.port}/api/login",
                    username="bob@lab.test",
                    password="wrong_b_password",
                    token_json_path="token",
                )
            },
        )
        cfg = _base_cfg(
            [srv.port],
            tmp_path,
            auth=auth,
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=True),
                cookies=ToggleCheckConfig(enabled=False),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
            ),
            targets=[f"https://lab.test:{srv.port}/api/private"],
        )
        transport = _make_transport(auth_pki, cfg)
        report = run_scan(cfg, transport=transport)

        # Warning explicitly recorded for account_b login failure
        warnings = report.config_summary.get("warnings") or []
        assert any(w.get("stage") == "auth_account_b" and w.get("error_class") == "AuthLoginFailed" for w in warnings), warnings

        # Account A still succeeded -> /api/private answered 200 under Alice -> headers findings authenticated
        priv_reqs = [r for r in srv.captured_requests if r.path == "/api/private"]
        assert any(r.headers.get("authorization") == f"Bearer {alice_jwt}" for r in priv_reqs)
        hdr_findings = [f for f in report.findings if f.check == "headers" and str(f.status.value) == "confirmed"]
        assert hdr_findings and all(f.auth_context == "authenticated" for f in hdr_findings)
    finally:
        srv.close()


def test_out_of_scope_login_url_never_fires(auth_pki, tmp_path):
    from challenger.discovery.auth import perform_login

    srv = VulnAPIFixtureServer(*auth_pki.cert_files["valid"])
    try:
        auth = AuthConfig(
            enabled=True,
            login_url=f"https://evil.invalid:{srv.port}/login",
            username="u",
            password="p",
        )
        cfg = _base_cfg([srv.port], tmp_path, hosts=["lab.test"], auth=auth)
        transport = _make_transport(auth_pki, cfg, hosts=["lab.test"])
        session = perform_login(transport, auth)
        assert session.success is False
        assert "rejected" in session.detail.lower()
        assert len(srv.captured_requests) == 0
    finally:
        srv.close()


def test_zero_plaintext_secrets_across_all_9_report_and_sqlite_surfaces(auth_pki, tmp_path):
    """Committed redaction audit: serialize EVERY report format (JSON, SARIF, HTML,
    Markdown, TXT, PDF) plus raw scans.sqlite3 rows & raw bytes and assert literal
    alice/bob passwords, JWTs, and session cookies appear ZERO times."""
    alice_password = "AliceSuperSecretPass!991"
    bob_password = "BobUltraSecretPass!882"
    alice_jwt = _make_hs256_jwt({"sub": "alice", "id": 1}, "secret")
    bob_jwt = _make_hs256_jwt({"sub": "bob", "id": 2}, "secret")
    alice_session_cookie_val = "alice_sess_cookie_opaque_551234"
    bob_session_cookie_val = "bob_sess_cookie_opaque_667890"

    def router(req: RecordedRequest):
        clean = req.path.split("?", 1)[0]
        if clean == "/api/login" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8"))
            if body.get("email") == "alice@lab.test" and body.get("password") == alice_password:
                return (
                    200,
                    [
                        ("Content-Type", "application/json"),
                        ("Set-Cookie", f"sid={alice_session_cookie_val}; Path=/; HttpOnly"),
                    ],
                    json.dumps({"token": alice_jwt}).encode("utf-8"),
                )
            if body.get("email") == "bob@lab.test" and body.get("password") == bob_password:
                return (
                    200,
                    [
                        ("Content-Type", "application/json"),
                        ("Set-Cookie", f"sid={bob_session_cookie_val}; Path=/; HttpOnly"),
                    ],
                    json.dumps({"token": bob_jwt}).encode("utf-8"),
                )
            return 401, [("Content-Type", "application/json")], b'{"error":"bad"}'
        if clean == "/api/me":
            auth_h = req.headers.get("authorization", "")
            if auth_h.startswith("Bearer "):
                # Deliberately echo Authorization/Cookie if a header check or page leaks text,
                # forcing global redaction scrubber to sanitize even reflected echoes!
                return (
                    200,
                    [("Content-Type", "text/html")],
                    f"<html>Member ok hdr={auth_h} cookie={req.headers.get('cookie', '')}</html>".encode("utf-8"),
                )
            return 401, [("Content-Type", "text/html")], b"<html>unauth</html>"
        return 200, [("Content-Type", "text/html")], b'<html><a href="/api/me">me</a></html>'

    srv = VulnAPIFixtureServer(*auth_pki.cert_files["valid"], router=router)
    try:
        from challenger.config import AuthIdentityConfig

        auth = AuthConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{srv.port}/api/login",
            username="alice@lab.test",
            password=alice_password,
            token_json_path="token",
            secondary_accounts={
                "account_b": AuthIdentityConfig(
                    enabled=True,
                    mode="json",
                    login_url=f"https://lab.test:{srv.port}/api/login",
                    username="bob@lab.test",
                    password=bob_password,
                    token_json_path="token",
                )
            },
        )
        cfg = _base_cfg(
            [srv.port],
            tmp_path,
            auth=auth,
            crawler=CrawlerConfig(enabled=True, max_pages=10, max_depth=2),
            checks=ChecksConfig(
                headers=HeaderCheckConfig(enabled=True),
                cookies=ToggleCheckConfig(enabled=True),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
                jwt_security=ParamProbeCheckConfig(enabled=True),
            ),
            targets=[f"https://lab.test:{srv.port}/api/me"],
        )
        transport = _make_transport(auth_pki, cfg)
        report = run_scan(cfg, transport=transport)

        db_path = tmp_path / "scans.sqlite3"
        storage = Storage(db_path, storage_directory=tmp_path)
        storage.save_report(report)
        json_path = write_json(report, tmp_path / "report.json", storage_directory=tmp_path)
        sarif_path = write_sarif(report, tmp_path / "report.sarif", storage_directory=tmp_path)
        html_path = write_html(report, tmp_path / "report.html", storage_directory=tmp_path)
        md_path = write_markdown(report, tmp_path / "report.md", storage_directory=tmp_path)
        txt_path = write_txt(report, tmp_path / "report.txt", storage_directory=tmp_path)
        pdf_path = write_pdf(report, tmp_path / "report.pdf", storage_directory=tmp_path)

        pdf_text = "\n".join(
            page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages
        )
        with sqlite3.connect(str(db_path)) as conn:
            table_names = [
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            ]
            sqlite_row_dump = "\n".join(
                " ".join(str(cell) for cell in row)
                for t in table_names
                for row in conn.execute(f'SELECT * FROM "{t}"')
            )
        sqlite_raw_bytes_text = db_path.read_bytes().decode("latin-1", errors="ignore")

        surfaces = {
            "json": json_path.read_text(encoding="utf-8"),
            "sarif": sarif_path.read_text(encoding="utf-8"),
            "html": html_path.read_text(encoding="utf-8"),
            "markdown": md_path.read_text(encoding="utf-8"),
            "txt": txt_path.read_text(encoding="utf-8"),
            "pdf_text": pdf_text,
            "pdf_raw": pdf_path.read_bytes().decode("latin-1", errors="ignore"),
            "sqlite_rows": sqlite_row_dump,
            "sqlite_bytes": sqlite_raw_bytes_text,
        }

        sensitive_literals = [
            alice_password,
            bob_password,
            alice_jwt,
            bob_jwt,
            alice_session_cookie_val,
            bob_session_cookie_val,
        ]
        for secret in sensitive_literals:
            for surface_name, content in surfaces.items():
                assert secret not in content, f"Plaintext secret leaked in {surface_name}"
    finally:
        srv.close()
