"""End-to-end verification of the FULL migrated check set in a single authenticated scan."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import ssl
import time
import urllib.parse
from pathlib import Path

import pytest

from challenger.config import (
    AppConfig,
    AuthConfig,
    AuthIdentityConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    HeaderCheckConfig,
    IDORConfig,
    LabConfig,
    LimitsConfig,
    MultiAccountIDORConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
    SQLiCheckConfig,
    ToggleCheckConfig,
    XSSCheckConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import RecordedRequest, VulnAPIFixtureServer


@pytest.fixture(scope="module")
def e2e_full_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("e2e-full-pki"))


def _make_hs256_jwt(sub: str, secret: str = "secret") -> str:
    def _b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    header = _b64({"alg": "HS256", "typ": "JWT"})
    payload = _b64({"sub": sub, "role": "user", "exp": 4102444800})
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    return f"{header}.{payload}.{sig}"


def _make_transport(pki: PKIFixture, cfg: AppConfig) -> PinnedTransport:
    def _ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=_ssl_ctx,
    )


def _make_full_router(alice_jwt: str, bob_jwt: str):
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'widget')")
    conn.commit()

    def _who(req: RecordedRequest) -> str | None:
        auth = req.headers.get("authorization", "")
        if auth == f"Bearer {alice_jwt}":
            return "alice"
        if auth == f"Bearer {bob_jwt}":
            return "bob"
        return None

    def _json_ep(props: dict) -> dict:
        return {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": props}}}}}}

    def _form_ep(props: dict) -> dict:
        return {"post": {"requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {"properties": props}}}}}}

    def router(req: RecordedRequest):
        parsed = urllib.parse.urlsplit(req.path)
        clean = parsed.path

        if clean == "/api/login" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8") or "{}")
            if body.get("email") == "alice@lab.test" and body.get("password") == "AlicePass!123":
                return 200, [("Content-Type", "application/json")], json.dumps({"token": alice_jwt}).encode("utf-8")
            if body.get("email") == "bob@lab.test" and body.get("password") == "BobPass!456":
                return 200, [("Content-Type", "application/json")], json.dumps({"token": bob_jwt}).encode("utf-8")
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid login"}'

        if clean == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/api/feedback": _json_ep({"comment": {"type": "string", "default": "great"}}),
                    "/api/safe/feedback": _json_ep({"comment": {"type": "string", "default": "great"}}),
                    "/api/nosql/auth": _json_ep({"password": {"type": "string", "default": "wrongpass"}}),
                    "/api/xml/parse": {"post": {"requestBody": {"content": {"application/xml": {"schema": {"type": "string"}}}}}},
                    "/api/xss/render": _form_ep({"name": {"type": "string", "default": "alice"}}),
                    "/api/ssti/render": _json_ep({"template": {"type": "string", "default": "hello"}}),
                    "/api/cmd/ping": _json_ep({"host": {"type": "string", "default": "127.0.0.1"}}),
                    "/api/lfi/read": _form_ep({"file": {"type": "string", "default": "readme.txt"}}),
                    "/api/crlf/bounce": _json_ep({"dest": {"type": "string", "default": "/home"}}),
                    "/api/xpath/search": _json_ep({"query": {"type": "string", "default": "alice"}}),
                },
            }
            return 200, [("Content-Type", "application/json")], json.dumps(spec).encode("utf-8")

        if clean == "/":
            return (
                200,
                [("Content-Type", "text/html")],
                (
                    "<html><body>"
                    '<a href="/openapi.json">OpenAPI</a>'
                    '<a href="/api/search?q=widget">Search</a>'
                    '<a href="/api/basket/1">Basket</a>'
                    '<a href="/api/orders/2">Order</a>'
                    "</body></html>"
                ).encode("utf-8"),
            )

        user = _who(req)
        if user is None:
            return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'

        if clean == "/api/search" and req.method == "GET":
            q = (urllib.parse.parse_qs(parsed.query).get("q") or [""])[0]
            try:
                rows = conn.execute(f"SELECT name FROM items WHERE name = '{q}'").fetchall()
                return 200, [("Content-Type", "application/json")], json.dumps({"rows": rows}).encode("utf-8")
            except sqlite3.OperationalError as exc:
                return 500, [("Content-Type", "application/json")], json.dumps({"error": f"sqlite3.OperationalError: {exc}"}).encode("utf-8")

        if clean.startswith("/api/basket/") and req.method == "GET":
            bid = clean.rsplit("/", 1)[-1]
            owner = "alice" if bid == "1" else "bob"
            return 200, [("Content-Type", "application/json")], json.dumps({"basket_id": bid, "owner": owner}).encode("utf-8")

        if clean.startswith("/api/orders/") and req.method == "GET":
            oid = clean.rsplit("/", 1)[-1]
            if user == "alice" and oid == "2":
                return 200, [("Content-Type", "application/json")], json.dumps({"order_id": oid, "owner": "alice"}).encode("utf-8")
            return 403, [("Content-Type", "application/json")], b'{"error":"forbidden"}'

        ct = req.headers.get("content-type", "").lower()
        if "application/json" in ct:
            try:
                body_map = json.loads(req.raw_body.decode("utf-8") or "{}")
            except Exception:
                body_map = {}
        else:
            body_map = dict(urllib.parse.parse_qsl(req.raw_body.decode("utf-8", errors="replace"), keep_blank_values=True))

        if clean == "/api/feedback" and req.method == "POST":
            comment = str(body_map.get("comment", ""))
            try:
                rows = conn.execute(f"SELECT name FROM items WHERE name = '{comment}'").fetchall()
                return 200, [("Content-Type", "application/json")], json.dumps({"saved": True, "rows": rows}).encode("utf-8")
            except sqlite3.OperationalError as exc:
                return 500, [("Content-Type", "application/json")], json.dumps({"error": f"sqlite3.OperationalError: {exc}"}).encode("utf-8")

        if clean == "/api/safe/feedback" and req.method == "POST":
            comment = str(body_map.get("comment", ""))
            rows = conn.execute("SELECT name FROM items WHERE name = ?", (comment,)).fetchall()
            return 200, [("Content-Type", "application/json")], json.dumps({"saved": True, "rows": rows}).encode("utf-8")

        if clean == "/api/nosql/auth" and req.method == "POST":
            pwd = body_map.get("password")
            if isinstance(pwd, dict) and "$ne" in pwd:
                return 200, [("Content-Type", "application/json")], b'{"ok":true,"user":"admin"}'
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid credentials"}'

        if clean == "/api/xml/parse" and req.method == "POST":
            if b"<!ENTITY" in req.raw_body:
                return 200, [("Content-Type", "application/xml")], b"<parsed>root:x:0:0:root:/root:/bin/bash</parsed>"
            return 200, [("Content-Type", "application/xml")], b"<parsed>ok</parsed>"

        if clean == "/api/xss/render" and req.method == "POST":
            name = str(body_map.get("name", ""))
            return 200, [("Content-Type", "text/html")], f"<html><body>Hello {name}</body></html>".encode("utf-8")

        if clean == "/api/ssti/render" and req.method == "POST":
            tpl = str(body_map.get("template", ""))
            out = tpl.replace("{{97*89}}", "8633").replace("{{71*83}}", "5893").replace("{{7*'7'}}", "7777777")
            return 200, [("Content-Type", "text/html")], f"<div>{out}</div>".encode("utf-8")

        if clean == "/api/cmd/ping" and req.method == "POST":
            host = str(body_map.get("host", ""))
            if "; sleep 2" in host:
                time.sleep(1.75)
            return 200, [("Content-Type", "application/json")], b'{"alive":true}'

        if clean == "/api/lfi/read" and req.method == "POST":
            fname = str(body_map.get("file", ""))
            if "etc/passwd" in fname:
                return 200, [("Content-Type", "text/plain")], b"root:x:0:0:root:/root:/bin/bash\n"
            return 200, [("Content-Type", "text/plain")], b"readme"

        if clean == "/api/crlf/bounce" and req.method == "POST":
            dest = str(body_map.get("dest", ""))
            if "\r\nx-challenger-crlf:" in dest.lower():
                tok = dest.split(":", 1)[1].strip()
                return 200, [("Content-Type", "application/json"), ("X-Challenger-CRLF", tok)], b'{"ok":true}'
            return 200, [("Content-Type", "application/json")], b'{"ok":true}'

        if clean == "/api/xpath/search" and req.method == "POST":
            q = str(body_map.get("query", ""))
            if q in ("' or '1'='1", "alice"):
                return 200, [("Content-Type", "application/json")], json.dumps({"users": ["alice", "bob", "charlie", "dave"]}).encode("utf-8")
            return 200, [("Content-Type", "application/json")], b'{"users":[]}'

        return 404, [("Content-Type", "application/json")], b'{"error":"not found"}'

    return router


def test_full_migrated_check_set_against_auth_json_fixture(e2e_full_pki: PKIFixture, tmp_path: Path):
    alice_jwt = _make_hs256_jwt("alice")
    bob_jwt = _make_hs256_jwt("bob")
    srv = VulnAPIFixtureServer(
        *e2e_full_pki.cert_files["valid"],
        router=_make_full_router(alice_jwt, bob_jwt),
    )
    try:
        cfg = AppConfig(
            targets=[f"https://lab.test:{srv.port}/"],
            storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["lab.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [srv.port]},
            ),
            lab=LabConfig(
                enabled=True,
                allow_loopback=True,
                allowed_hosts=["lab.test"],
                allowed_ports_by_scheme={"https": [srv.port]},
            ),
            crawler=CrawlerConfig(enabled=True, max_depth=2, max_pages=15, collect_forms=True),
            limits=LimitsConfig(timeout_seconds=8.0, requests_per_second=100.0, burst=100),
            auth=AuthConfig(
                enabled=True,
                mode="json",
                login_url=f"https://lab.test:{srv.port}/api/login",
                username="alice@lab.test",
                password="AlicePass!123",
                token_json_path="token",
                secondary_accounts={
                    "account_b": AuthIdentityConfig(
                        enabled=True,
                        mode="json",
                        login_url=f"https://lab.test:{srv.port}/api/login",
                        username="bob@lab.test",
                        password="BobPass!456",
                        token_json_path="token",
                    )
                },
            ),
            checks=ChecksConfig(
                allow_state_changing_probes=True,
                headers=HeaderCheckConfig(enabled=False),
                cookies=ToggleCheckConfig(enabled=False),
                cors=ToggleCheckConfig(enabled=False),
                tls_certificate=ToggleCheckConfig(enabled=False),
                sqli=SQLiCheckConfig(enabled=True, parameters=["q"], boolean_pair_enabled=False, timing_probe_enabled=False),
                nosqli=ParamProbeCheckConfig(enabled=True, parameters=["password"]),
                xxe=ParamProbeCheckConfig(enabled=True),
                xss=XSSCheckConfig(enabled=True, parameters=["name"]),
                ssti=ParamProbeCheckConfig(enabled=True, parameters=["template"]),
                cmdi=ParamProbeCheckConfig(enabled=True, parameters=["host"]),
                lfi=ParamProbeCheckConfig(enabled=True, parameters=["file"]),
                crlf_injection=ParamProbeCheckConfig(enabled=True, parameters=["dest"]),
                xpath_injection=ParamProbeCheckConfig(enabled=True, parameters=["query"]),
                idor=IDORConfig(enabled=True, parameters=["id"]),
                multi_account_idor=MultiAccountIDORConfig(enabled=True),
                jwt_security=ParamProbeCheckConfig(enabled=True),
            ),
        )
        report = run_scan(cfg, transport=_make_transport(e2e_full_pki, cfg))

        confirmed_by_check = {}
        for f in report.findings:
            if f.status.value == "confirmed":
                confirmed_by_check.setdefault(f.check, []).append(f)

        expected_checks = {
            "sqli",
            "nosqli",
            "xxe",
            "xss",
            "ssti",
            "cmdi",
            "lfi",
            "crlf_injection",
            "xpath_injection",
            "idor",
            "multi_account_idor",
            "jwt_security",
        }
        assert expected_checks.issubset(confirmed_by_check.keys()), (
            f"Missing confirmed checks: {expected_checks - set(confirmed_by_check.keys())}; "
            f"all findings: {[(f.check, f.status.value, f.reason_code, f.target_url) for f in report.findings]}"
        )
        assert any(
            f.check == "sqli" and f.status.value == "rejected" and "/api/safe/feedback" in (f.target_url or "")
            for f in report.findings
        )
        assert any(
            f.check == "multi_account_idor" and f.status.value == "rejected" and "/api/orders/2" in (f.target_url or "")
            for f in report.findings
        )

        # Ensure zero plaintext credentials/tokens leak anywhere in the report
        serialized = report.model_dump_json()
        for secret in ("AlicePass!123", "BobPass!456", alice_jwt, bob_jwt, "bin/bash"):
            assert secret not in serialized
    finally:
        srv.close()
