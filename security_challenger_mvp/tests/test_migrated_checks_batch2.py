"""Batch 2d-2 tests: XSS, SSTI, CMDi, LFI, CRLF, XPath migration onto EndpointSpec + send_probe."""

from __future__ import annotations

import json
import ssl
import time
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
    XSSCheckConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import RecordedRequest, VulnAPIFixtureServer


@pytest.fixture(scope="module")
def batch2_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("batch2-pki"))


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


def _make_batch2_router(valid_token: str = "jwt-batch2-tok-88"):
    def _authed(req: RecordedRequest) -> bool:
        return req.headers.get("authorization") == f"Bearer {valid_token}"

    def _json_prop_ep(props: dict) -> dict:
        return {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"properties": props}
                        }
                    }
                }
            }
        }

    def _form_prop_ep(props: dict) -> dict:
        return {
            "post": {
                "requestBody": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {"properties": props}
                        }
                    }
                }
            }
        }

    def router(req: RecordedRequest):
        parsed = urllib.parse.urlsplit(req.path)
        clean = parsed.path

        if clean == "/api/login" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8"))
            if body.get("email") == "alice@lab.test" and body.get("password") == "AlicePass!123":
                return 200, [("Content-Type", "application/json")], json.dumps({"token": valid_token}).encode("utf-8")
            return 401, [("Content-Type", "application/json")], b'{"error":"invalid"}'

        if clean == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/api/xss/render": _form_prop_ep({"name": {"type": "string", "default": "alice"}}),
                    "/api/safe/xss/json-echo": _json_prop_ep({"name": {"type": "string", "default": "alice"}}),
                    "/api/ssti/render": _json_prop_ep({"template": {"type": "string", "default": "hello"}}),
                    "/api/safe/ssti/render": _json_prop_ep({"template": {"type": "string", "default": "hello"}}),
                    "/api/cmd/ping": _json_prop_ep({"host": {"type": "string", "default": "127.0.0.1"}}),
                    "/api/safe/cmd/ping": _json_prop_ep({"host": {"type": "string", "default": "127.0.0.1"}}),
                    "/api/lfi/read": _form_prop_ep({"file": {"type": "string", "default": "readme.txt"}}),
                    "/api/safe/lfi/read": _form_prop_ep({"file": {"type": "string", "default": "readme.txt"}}),
                    "/api/crlf/bounce": _json_prop_ep({"dest": {"type": "string", "default": "/home"}}),
                    "/api/safe/crlf/bounce": _json_prop_ep({"dest": {"type": "string", "default": "/home"}}),
                    "/api/xpath/search": _json_prop_ep({"query": {"type": "string", "default": "alice"}}),
                    "/api/safe/xpath/search": _json_prop_ep({"query": {"type": "string", "default": "alice"}}),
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
                    '<a href="/api/crlf/redirect?dest=/home">Redirect</a>'
                    "</body></html>"
                ).encode("utf-8"),
            )

        if clean == "/api/crlf/redirect" and req.method == "GET":
            if not _authed(req):
                return 401, [("Content-Type", "application/json")], b'{"error":"auth"}'
            raw_q = parsed.query
            if "%0d%0ax-challenger-crlf:" in raw_q.lower():
                # Simulate header injection split from URL-decoded CRLF parameter
                after = raw_q.lower().split("%0d%0ax-challenger-crlf:", 1)[1].split("&", 1)[0]
                tok = urllib.parse.unquote(after).strip()
                return 200, [("Content-Type", "text/plain"), ("X-Challenger-CRLF", tok)], b"redirecting"
            return 200, [("Content-Type", "text/plain")], b"redirecting"

        if not _authed(req):
            return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'

        # Parse JSON or Form body helper
        if "application/json" in req.headers.get("content-type", "").lower():
            try:
                body_map = json.loads(req.raw_body.decode("utf-8") or "{}")
            except Exception:
                body_map = {}
        else:
            body_map = dict(urllib.parse.parse_qsl(req.raw_body.decode("utf-8", errors="replace"), keep_blank_values=True))

        if clean == "/api/xss/render" and req.method == "POST":
            name = str(body_map.get("name", ""))
            return 200, [("Content-Type", "text/html")], f"<html><body>Hello {name}</body></html>".encode("utf-8")

        if clean == "/api/safe/xss/json-echo" and req.method == "POST":
            name = str(body_map.get("name", ""))
            return 200, [("Content-Type", "application/json")], json.dumps({"echo": name}).encode("utf-8")

        if clean == "/api/ssti/render" and req.method == "POST":
            tpl = str(body_map.get("template", ""))
            rendered = (
                tpl.replace("{{97*89}}", "8633")
                .replace("{{71*83}}", "5893")
                .replace("{{7*'7'}}", "7777777")
            )
            return 200, [("Content-Type", "text/html")], f"<div>{rendered}</div>".encode("utf-8")

        if clean == "/api/safe/ssti/render" and req.method == "POST":
            tpl = str(body_map.get("template", ""))
            return 200, [("Content-Type", "application/json")], json.dumps({"rendered": tpl}).encode("utf-8")

        if clean == "/api/cmd/ping" and req.method == "POST":
            host = str(body_map.get("host", ""))
            if "; sleep 2" in host:
                time.sleep(1.75)
            return 200, [("Content-Type", "application/json")], b'{"alive":true}'

        if clean == "/api/safe/cmd/ping" and req.method == "POST":
            return 200, [("Content-Type", "application/json")], b'{"alive":true}'

        if clean == "/api/lfi/read" and req.method == "POST":
            fname = str(body_map.get("file", ""))
            if "etc/passwd" in fname or "etc%2fpasswd" in fname.lower():
                return 200, [("Content-Type", "text/plain")], b"root:x:0:0:root:/root:/bin/bash\n"
            return 200, [("Content-Type", "text/plain")], b"readme contents"

        if clean == "/api/safe/lfi/read" and req.method == "POST":
            return 400, [("Content-Type", "text/plain")], b"invalid filename"

        if clean == "/api/crlf/bounce" and req.method == "POST":
            dest = str(body_map.get("dest", ""))
            if "\r\nx-challenger-crlf:" in dest.lower():
                val = dest.split(":", 1)[1].strip()
                return 200, [("Content-Type", "application/json"), ("X-Challenger-CRLF", val)], b'{"ok":true}'
            return 200, [("Content-Type", "application/json")], b'{"ok":true}'

        if clean == "/api/safe/crlf/bounce" and req.method == "POST":
            return 200, [("Content-Type", "application/json")], b'{"ok":true}'

        if clean == "/api/xpath/search" and req.method == "POST":
            q = str(body_map.get("query", ""))
            if q == "' or '1'='1" or q == "alice":
                return (
                    200,
                    [("Content-Type", "application/json")],
                    json.dumps({"users": ["alice", "bob", "charlie", "dave", "eve"]}).encode("utf-8"),
                )
            return 200, [("Content-Type", "application/json")], b'{"users":[]}'

        if clean == "/api/safe/xpath/search" and req.method == "POST":
            return 200, [("Content-Type", "application/json")], b'{"users":[]}'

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
        crawler=CrawlerConfig(enabled=True, max_depth=2, max_pages=15, collect_forms=True),
        limits=LimitsConfig(timeout_seconds=8.0, requests_per_second=100.0, burst=100),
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
            xss=XSSCheckConfig(enabled=True, parameters=["name"]),
            ssti=ParamProbeCheckConfig(enabled=True, parameters=["template"]),
            cmdi=ParamProbeCheckConfig(enabled=True, parameters=["host"]),
            lfi=ParamProbeCheckConfig(enabled=True, parameters=["file"]),
            crlf_injection=ParamProbeCheckConfig(enabled=True, parameters=["dest"]),
            xpath_injection=ParamProbeCheckConfig(enabled=True, parameters=["query"]),
        ),
    )


def test_batch2_checks_respect_safety_gate_and_confirm_across_transports(batch2_pki: PKIFixture, tmp_path: Path):
    srv = VulnAPIFixtureServer(*batch2_pki.cert_files["valid"], router=_make_batch2_router())
    try:
        # 1. allow_state_changing_probes=False: zero non-login POSTs, GET /api/crlf/redirect still confirms
        cfg_safe = _make_cfg(srv.port, tmp_path / "safe", allow_state_changing=False)
        run_safe = run_scan(cfg_safe, transport=_make_transport(batch2_pki, cfg_safe))
        non_login_posts = [
            r.path for r in srv.captured_requests
            if r.method == "POST" and urllib.parse.urlsplit(r.path).path != "/api/login"
        ]
        assert non_login_posts == [], f"Unexpected POST probes with gate off: {non_login_posts}"

        # GET CRLF endpoint should still confirm even with state-changing probes disabled
        assert any(
            f.check == "crlf_injection"
            and f.status.value == "confirmed"
            and "/api/crlf/redirect" in (f.target_url or "")
            for f in run_safe.findings
        )

        # 2. allow_state_changing_probes=True: all 6 checks confirm vulnerable endpoints & reject safe ones
        srv.captured_requests.clear()
        cfg_active = _make_cfg(srv.port, tmp_path / "active", allow_state_changing=True)
        run_active = run_scan(cfg_active, transport=_make_transport(batch2_pki, cfg_active))

        expected_confirmed = {
            ("xss", "/api/xss/render"),
            ("ssti", "/api/ssti/render"),
            ("cmdi", "/api/cmd/ping"),
            ("lfi", "/api/lfi/read"),
            ("crlf_injection", "/api/crlf/bounce"),
            ("xpath_injection", "/api/xpath/search"),
        }
        for check_name, ep_path in expected_confirmed:
            matched = [
                f for f in run_active.findings
                if f.check == check_name and ep_path in (f.target_url or "") and f.status.value == "confirmed"
            ]
            assert matched, (
                f"Expected confirmed {check_name} on {ep_path}; got: "
                f"{[(f.check, f.status.value, f.reason_code, f.target_url) for f in run_active.findings if f.check == check_name]}"
            )

        expected_rejected = {
            ("xss", "/api/safe/xss/json-echo"),
            ("ssti", "/api/safe/ssti/render"),
            ("cmdi", "/api/safe/cmd/ping"),
            ("lfi", "/api/safe/lfi/read"),
            ("crlf_injection", "/api/safe/crlf/bounce"),
            ("xpath_injection", "/api/safe/xpath/search"),
        }
        for check_name, safe_path in expected_rejected:
            safe_findings = [
                f for f in run_active.findings
                if f.check == check_name and safe_path in (f.target_url or "")
            ]
            assert safe_findings and all(f.status.value == "rejected" for f in safe_findings), (
                f"Expected rejected {check_name} on {safe_path}, got: {safe_findings}"
            )

        serialized = run_active.model_dump_json()
        assert "bin/bash" not in serialized
        assert "jwt-batch2-tok-88" not in serialized
        assert "AlicePass!123" not in serialized
    finally:
        srv.close()
