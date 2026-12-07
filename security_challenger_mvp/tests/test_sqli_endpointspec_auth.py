"""Step 2c tests: SQLi migration to EndpointSpec + send_probe + real authenticated sessions."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import ssl
import urllib.parse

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
    ScopeConfig,
    SQLiCheckConfig,
    ToggleCheckConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import RecordedRequest, VulnAPIFixtureServer


@pytest.fixture(scope="module")
def sqli_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("sqli-auth-pki"))


def _make_auth_json_sqlite_router(port: int, valid_token: str = "jwt-sqli-test-tok-99"):
    """Local TLS app executing real in-memory sqlite3 queries behind Bearer JWT auth."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'widget')")
    conn.commit()

    def _authed(req: RecordedRequest) -> bool:
        return req.headers.get("authorization") == f"Bearer {valid_token}"

    def router(req: RecordedRequest):
        parsed = urllib.parse.urlsplit(req.path)
        clean = parsed.path

        if clean == "/api/login" and req.method == "POST":
            try:
                body = json.loads(req.raw_body.decode("utf-8"))
            except Exception:
                return 400, [("Content-Type", "application/json")], b'{"error":"bad json"}'
            if body.get("email") == "alice@lab.test" and body.get("password") == "AlicePass!123":
                return (
                    200,
                    [("Content-Type", "application/json")],
                    json.dumps({"token": valid_token}).encode("utf-8"),
                )
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid login"}'

        if clean == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/api/feedback": {
                        "post": {
                            "security": [{"bearerAuth": []}],
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "author": {"type": "string", "default": "alice"},
                                                "comment": {"type": "string", "default": "great"},
                                            }
                                        }
                                    }
                                }
                            },
                        }
                    },
                    "/api/safe/feedback": {
                        "post": {
                            "security": [{"bearerAuth": []}],
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "comment": {"type": "string", "default": "great"},
                                            }
                                        }
                                    }
                                }
                            },
                        }
                    },
                },
            }
            return 200, [("Content-Type", "application/json")], json.dumps(spec).encode("utf-8")

        if clean == "/":
            return (
                200,
                [("Content-Type", "text/html")],
                (
                    "<html><head><title>Auth Shop</title></head><body>"
                    '<a href="/openapi.json">OpenAPI</a>'
                    '<a href="/api/search?q=widget">Search</a>'
                    '<form action="/api/contact" method="POST">'
                    '<input name="name" value="alice" />'
                    '<input name="message" value="hello" />'
                    "</form></body></html>"
                ).encode("utf-8"),
            )

        if clean == "/api/search" and req.method == "GET":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'
            qs = urllib.parse.parse_qs(parsed.query)
            q = (qs.get("q") or [""])[0]
            try:
                rows = conn.execute(f"SELECT name FROM items WHERE name = '{q}'").fetchall()
                return 200, [("Content-Type", "application/json")], json.dumps({"rows": rows}).encode("utf-8")
            except sqlite3.OperationalError as exc:
                return (
                    500,
                    [("Content-Type", "application/json")],
                    json.dumps({"error": f"sqlite3.OperationalError: {exc}"}).encode("utf-8"),
                )

        if clean == "/api/feedback" and req.method == "POST":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'
            try:
                body = json.loads(req.raw_body.decode("utf-8"))
            except Exception:
                return 400, [("Content-Type", "application/json")], b'{"error":"bad json"}'
            comment = str(body.get("comment") or "")
            try:
                rows = conn.execute(f"SELECT name FROM items WHERE name = '{comment}'").fetchall()
                return 200, [("Content-Type", "application/json")], json.dumps({"saved": True, "rows": rows}).encode("utf-8")
            except sqlite3.OperationalError as exc:
                return (
                    500,
                    [("Content-Type", "application/json")],
                    json.dumps({"error": f"sqlite3.OperationalError: {exc}"}).encode("utf-8"),
                )

        if clean == "/api/safe/feedback" and req.method == "POST":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'
            body = json.loads(req.raw_body.decode("utf-8"))
            comment = str(body.get("comment") or "")
            rows = conn.execute("SELECT name FROM items WHERE name = ?", (comment,)).fetchall()
            return 200, [("Content-Type", "application/json")], json.dumps({"saved": True, "rows": rows}).encode("utf-8")

        if clean == "/api/contact" and req.method == "POST":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'
            form = dict(urllib.parse.parse_qsl(req.raw_body.decode("utf-8"), keep_blank_values=True))
            msg = form.get("message", "")
            try:
                rows = conn.execute(f"SELECT name FROM items WHERE name = '{msg}'").fetchall()
                return 200, [("Content-Type", "text/html")], f"<p>ok {len(rows)}</p>".encode("utf-8")
            except sqlite3.OperationalError as exc:
                return (
                    500,
                    [("Content-Type", "text/html")],
                    f"<pre>sqlite3.OperationalError: {exc}</pre>".encode("utf-8"),
                )

        return 404, [("Content-Type", "application/json")], b'{"error":"not found"}'

    return router


def _make_transport(pki: PKIFixture, cfg: AppConfig) -> PinnedTransport:
    def _ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(cfg, resolver=FakeResolver({"lab.test": ["127.0.0.1"]}), ssl_context_factory=_ssl_ctx)


def _cfg(port: int, tmp_path: Path, *, allow_state_changing_probes: bool) -> AppConfig:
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
        limits=LimitsConfig(timeout_seconds=8.0, requests_per_second=50.0, burst=50),
        crawler=CrawlerConfig(enabled=True, max_pages=15, max_depth=2, collect_forms=True),
        auth=AuthConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{port}/api/login",
            username="alice@lab.test",
            password="AlicePass!123",
            token_json_path="token",
        ),
        checks=ChecksConfig(
            allow_state_changing_probes=allow_state_changing_probes,
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sqli=SQLiCheckConfig(
                enabled=True,
                parameters=["q"],
                boolean_pair_enabled=False,
                timing_probe_enabled=False,
            ),
        ),
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
        targets=[f"https://lab.test:{port}/"],
    )


def test_sqli_allow_state_changing_probes_off_skips_post_but_keeps_authed_get(sqli_pki, tmp_path):
    srv = VulnAPIFixtureServer(*sqli_pki.cert_files["valid"], router=_make_auth_json_sqlite_router(0))
    srv.router = _make_auth_json_sqlite_router(srv.port)
    try:
        cfg = _cfg(srv.port, tmp_path, allow_state_changing_probes=False)
        report = run_scan(cfg, transport=_make_transport(sqli_pki, cfg))

        # Only /api/login should ever receive POST when allow_state_changing_probes=False
        post_paths = [r.path for r in srv.captured_requests if r.method == "POST"]
        assert all(p == "/api/login" for p in post_paths), post_paths

        # Authenticated GET /api/search?q= still confirms SQLi
        confirmed = [f for f in report.findings if f.check == "sqli" and str(f.status.value) == "confirmed"]
        assert any("/api/search" in (f.target_url or "") for f in confirmed), confirmed
        assert all(f.auth_context == "authenticated" for f in confirmed)
    finally:
        srv.close()


def test_sqli_probes_authenticated_json_form_and_query_and_rejects_safe_endpoint(sqli_pki, tmp_path):
    srv = VulnAPIFixtureServer(*sqli_pki.cert_files["valid"])
    srv.router = _make_auth_json_sqlite_router(srv.port)
    try:
        cfg = _cfg(srv.port, tmp_path, allow_state_changing_probes=True)
        report = run_scan(cfg, transport=_make_transport(sqli_pki, cfg))

        sqli_findings = [f for f in report.findings if f.check == "sqli"]
        confirmed = [f for f in sqli_findings if str(f.status.value) == "confirmed"]
        rejected = [f for f in sqli_findings if str(f.status.value) == "rejected"]

        confirmed_urls = {f.target_url for f in confirmed}
        assert any(u and "/api/feedback" in u for u in confirmed_urls), confirmed
        assert any(u and "/api/contact" in u for u in confirmed_urls), confirmed
        assert any(u and "/api/search" in u for u in confirmed_urls), confirmed
        assert all(f.auth_context == "authenticated" for f in confirmed)
        assert not any(u and "/api/safe/feedback" in u for u in confirmed_urls)
        assert any(u and "/api/safe/feedback" in u for u in [f.target_url for f in rejected]), rejected
    finally:
        srv.close()
