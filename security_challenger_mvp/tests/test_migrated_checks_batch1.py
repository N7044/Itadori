"""Batch 2d-1 tests: NoSQLi and XXE migration onto EndpointSpec + send_probe."""

from __future__ import annotations

import json
import ssl
import urllib.parse
from pathlib import Path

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
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import RecordedRequest, VulnAPIFixtureServer


@pytest.fixture(scope="module")
def batch1_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("batch1-pki"))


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


def _make_nosql_xxe_router(valid_token: str = "jwt-batch1-tok-77"):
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
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid"}'

        if clean == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/api/nosql/auth": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "email": {"type": "string", "default": "alice@lab.test"},
                                                "password": {"type": "string", "default": "wrongpass"},
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "/api/safe/nosql/auth": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "email": {"type": "string", "default": "alice@lab.test"},
                                                "password": {"type": "string", "default": "wrongpass"},
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "/api/xml/parse": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/xml": {
                                        "schema": {"type": "string"}
                                    }
                                }
                            }
                        }
                    },
                    "/api/safe/xml/parse": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/xml": {
                                        "schema": {"type": "string"}
                                    }
                                }
                            }
                        }
                    },
                },
            }
            return 200, [("Content-Type", "application/json")], json.dumps(spec).encode("utf-8")

        if clean == "/api/nosql/auth":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"missing token"}'
            if req.method != "POST":
                return 405, [("Content-Type", "application/json")], b'{"error":"method not allowed"}'
            try:
                body = json.loads(req.raw_body.decode("utf-8") or "{}")
            except Exception:
                return 400, [("Content-Type", "application/json")], b'{"error":"bad json"}'
            pwd = body.get("password")
            if isinstance(pwd, dict) and "$ne" in pwd:
                return 200, [("Content-Type", "application/json")], b'{"ok":true,"user":"admin"}'
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid credentials"}'

        if clean == "/api/safe/nosql/auth":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"missing token"}'
            if req.method != "POST":
                return 405, [("Content-Type", "application/json")], b'{"error":"method not allowed"}'
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid credentials"}'

        if clean == "/api/xml/parse":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"missing token"}'
            if req.method != "POST":
                return 405, [("Content-Type", "application/xml")], b"<error>method not allowed</error>"
            if b"<!ENTITY" in req.raw_body:
                return 200, [("Content-Type", "application/xml")], b"<parsed>root:x:0:0:root:/root:/bin/bash</parsed>"
            return 200, [("Content-Type", "application/xml")], b"<parsed>ok</parsed>"

        if clean == "/api/safe/xml/parse":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"missing token"}'
            return 400, [("Content-Type", "application/xml")], b"<error>doctype declaration blocked</error>"

        if clean == "/":
            return (
                200,
                [("Content-Type", "text/html")],
                b'<html><body><h1>Batch 1 Lab</h1><a href="/openapi.json">OpenAPI</a></body></html>',
            )
        return 404, [("Content-Type", "text/plain")], b"not found"

    return router


def _make_cfg(port: int, tmp_path: Path, *, allow_state_changing: bool) -> AppConfig:
    return AppConfig(
        targets=[f"https://lab.test:{port}/"],
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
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
        crawler=CrawlerConfig(enabled=True, max_depth=1, max_pages=10, collect_forms=True),
        limits=LimitsConfig(timeout_seconds=8.0, requests_per_second=50.0, burst=50),
        auth=AuthConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{port}/api/login",
            username="alice@lab.test",
            password="AlicePass!123",
            token_json_path="token",
        ),
        checks=ChecksConfig(
            allow_state_changing_probes=allow_state_changing,
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            nosqli=ParamProbeCheckConfig(enabled=True, parameters=["password"]),
            xxe=ParamProbeCheckConfig(enabled=True),
        ),
    )


def test_nosqli_and_xxe_endpointspec_respects_safety_gate_and_confirms(batch1_pki: PKIFixture, tmp_path: Path):
    srv = VulnAPIFixtureServer(*batch1_pki.cert_files["valid"], router=_make_nosql_xxe_router())
    try:
        cfg_safe = _make_cfg(srv.port, tmp_path / "safe", allow_state_changing=False)
        run_safe = run_scan(cfg_safe, transport=_make_transport(batch1_pki, cfg_safe))
        post_paths_safe = [
            urllib.parse.urlsplit(r.path).path
            for r in srv.captured_requests
            if r.method == "POST"
        ]
        assert "/api/nosql/auth" not in post_paths_safe
        assert "/api/safe/nosql/auth" not in post_paths_safe
        assert "/api/xml/parse" not in post_paths_safe
        assert "/api/safe/xml/parse" not in post_paths_safe
        assert all(
            f.status.value != "confirmed"
            for f in run_safe.findings
            if f.check in ("nosqli", "xxe")
        )

        srv.captured_requests.clear()
        cfg_enabled = _make_cfg(srv.port, tmp_path / "enabled", allow_state_changing=True)
        run_active = run_scan(cfg_enabled, transport=_make_transport(batch1_pki, cfg_enabled))

        # Verify raw JSON wire bytes sent literal "$ne":"" for JSON operator probe
        nosql_posts = [
            r.raw_body.decode("utf-8", errors="replace")
            for r in srv.captured_requests
            if r.method == "POST" and urllib.parse.urlsplit(r.path).path == "/api/nosql/auth"
        ]
        assert any('"$ne":""' in body or '"$ne": ""' in body for body in nosql_posts), (
            f"Expected JSON $ne operator in POST /api/nosql/auth wire bodies, got: {nosql_posts}"
        )

        nosql_confirmed = [
            f
            for f in run_active.findings
            if f.check == "nosqli" and f.status.value == "confirmed"
        ]
        assert len(nosql_confirmed) == 1
        assert "/api/nosql/auth" in (nosql_confirmed[0].target_url or "")

        nosql_safe = [
            f
            for f in run_active.findings
            if f.check == "nosqli" and "/api/safe/nosql/auth" in (f.target_url or "")
        ]
        assert nosql_safe and all(f.status.value == "rejected" for f in nosql_safe)

        xxe_confirmed = [
            f
            for f in run_active.findings
            if f.check == "xxe" and f.status.value == "confirmed"
        ]
        assert len(xxe_confirmed) == 1
        assert "/api/xml/parse" in (xxe_confirmed[0].target_url or "")

        xxe_safe = [
            f
            for f in run_active.findings
            if f.check == "xxe" and "/api/safe/xml/parse" in (f.target_url or "")
        ]
        assert xxe_safe and all(f.status.value == "rejected" for f in xxe_safe)

        # Sensitive file contents and raw auth tokens never appear in observations/findings
        serialized = run_active.model_dump_json()
        assert "bin/bash" not in serialized
        assert "jwt-batch1-tok-77" not in serialized
        assert "AlicePass!123" not in serialized
    finally:
        srv.close()
