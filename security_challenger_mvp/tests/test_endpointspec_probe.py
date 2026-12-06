"""Step 2a tests: EndpointSpec model, send_probe, allow_state_changing_probes, and OpenAPI wiring."""

from __future__ import annotations

import json
from pathlib import Path
import ssl

import pytest

from challenger.checks.base import CheckContext, CheckResult
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    HeaderCheckConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.discovery.attack import AttackSurface, EndpointEntry, EndpointSpec
from challenger.discovery.forms import FormInfo, InputField
from challenger.discovery.jsminer import extract_js_endpoint_details
from challenger.net.policy import PolicyError
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import VulnAPIFixtureServer, default_vuln_api_router


@pytest.fixture(scope="module")
def api_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("endpointspec-pki"))


def _make_cfg(
    port: int,
    tmp_path: Path,
    *,
    allow_state_changing_probes: bool = False,
    hosts: list[str] | None = None,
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
        checks=ChecksConfig(
            allow_state_changing_probes=allow_state_changing_probes,
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            headers=HeaderCheckConfig(enabled=False),
        ),
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
        targets=[f"https://lab.test:{port}/"],
    )


def _make_transport(pki: PKIFixture, cfg: AppConfig, hosts: list[str] | None = None) -> PinnedTransport:
    host_map = {h: ["127.0.0.1"] for h in (hosts or ["lab.test"])}

    def _ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(cfg, resolver=FakeResolver(host_map), ssl_context_factory=_ssl_ctx)


def test_send_probe_nosqli_ne_operator_raw_wire_json_bytes(api_pki, tmp_path):
    """Verify exact raw serialized JSON wire bytes for nosqli $ne dict operator (NOT stringified)."""
    from challenger.checks.injection_common import send_probe

    srv = VulnAPIFixtureServer(*api_pki.cert_files["valid"], router=default_vuln_api_router)
    try:
        cfg = _make_cfg(srv.port, tmp_path, allow_state_changing_probes=True)
        transport = _make_transport(api_pki, cfg)
        ctx = CheckContext(
            run_id="run-nosqli-wire",
            target=Target(scheme="https", hostname="lab.test", port=srv.port, path="/api/auth/check"),
            response=None,
            config=cfg,
            transport=transport,
        )
        endpoint = EndpointSpec(
            url=f"https://lab.test:{srv.port}/api/auth/check",
            method="POST",
            content_type="application/json",
            body_params=["email", "password"],
            body_defaults={"email": "user@lab.test", "password": "test"},
            source="js-mining",
        )
        resp = send_probe(ctx, endpoint, "json", "email", {"$ne": ""})

        assert resp.status_code == 200
        req = srv.captured_requests[-1]
        assert req.method == "POST"
        assert req.path == "/api/auth/check"
        assert req.headers.get("content-type") == "application/json"

        raw_body = req.raw_body
        assert isinstance(raw_body, bytes)
        assert b'"$ne":""' in raw_body
        assert b'\\"$ne\\"' not in raw_body
        assert raw_body == b'{"email":{"$ne":""},"password":"test"}'
        decoded = json.loads(raw_body.decode("utf-8"))
        assert isinstance(decoded["email"], dict)
        assert decoded["email"] == {"$ne": ""}
    finally:
        srv.close()


def test_allow_state_changing_probes_default_off_blocks_mutating_methods(api_pki, tmp_path):
    """Default ChecksConfig.allow_state_changing_probes must be False and block POST/PUT/PATCH/DELETE."""
    from challenger.checks.injection_common import StateChangingProbeBlocked, send_probe

    assert ChecksConfig().allow_state_changing_probes is False

    srv = VulnAPIFixtureServer(*api_pki.cert_files["valid"], router=default_vuln_api_router)
    try:
        cfg = _make_cfg(srv.port, tmp_path, allow_state_changing_probes=False)
        transport = _make_transport(api_pki, cfg)
        ctx = CheckContext(
            run_id="run-safety",
            target=Target(scheme="https", hostname="lab.test", port=srv.port, path="/"),
            response=None,
            config=cfg,
            transport=transport,
        )

        for verb in ("POST", "PUT", "PATCH", "DELETE"):
            ep = EndpointSpec(
                url=f"https://lab.test:{srv.port}/api/feedback",
                method=verb,
                content_type="application/json",
                body_params=["comment"],
                source="openapi",
            )
            with pytest.raises(StateChangingProbeBlocked):
                send_probe(ctx, ep, "json", "comment", "probe")

        # Zero wire requests emitted for blocked state-changing verbs
        assert len(srv.captured_requests) == 0

        # GET / HEAD read-only probes still run cleanly when flag is OFF
        get_ep = EndpointSpec(
            url=f"https://lab.test:{srv.port}/api/search",
            method="GET",
            query_params=["q"],
            source="crawler",
        )
        resp = send_probe(ctx, get_ep, "query", "q", "hello")
        assert resp.status_code == 200
        assert len(srv.captured_requests) == 1
        assert srv.captured_requests[0].path == "/api/search?q=hello"
    finally:
        srv.close()


def test_send_probe_supports_query_raw_form_multipart_and_path(api_pki, tmp_path):
    """Exercise all 5 ProbeLocation encodings end-to-end against TLS fixture."""
    from challenger.checks.injection_common import send_probe

    srv = VulnAPIFixtureServer(*api_pki.cert_files["valid"])
    try:
        cfg = _make_cfg(srv.port, tmp_path, allow_state_changing_probes=True)
        transport = _make_transport(api_pki, cfg)
        ctx = CheckContext(
            run_id="run-locs",
            target=Target(scheme="https", hostname="lab.test", port=srv.port, path="/"),
            response=None,
            config=cfg,
            transport=transport,
        )

        # 1. query with raw_query=True (preserves %0d%0a without double-encoding)
        q_ep = EndpointSpec(url=f"https://lab.test:{srv.port}/redirect", method="GET", query_params=["next"])
        send_probe(ctx, q_ep, "query", "next", "%0d%0aX-CRLF:%201", raw_query=True)
        assert srv.captured_requests[-1].path == "/redirect?next=%0d%0aX-CRLF:%201"

        # 2. form body preserving sibling defaults
        f_ep = EndpointSpec(
            url=f"https://lab.test:{srv.port}/api/contact",
            method="POST",
            content_type="application/x-www-form-urlencoded",
            body_params=["name", "message"],
            body_defaults={"name": "alice", "message": "hello"},
            source="form",
        )
        send_probe(ctx, f_ep, "form", "message", "test'quote")
        req_f = srv.captured_requests[-1]
        assert req_f.headers.get("content-type") == "application/x-www-form-urlencoded"
        assert req_f.raw_body == b"name=alice&message=test%27quote"

        # 3. multipart body
        m_ep = EndpointSpec(
            url=f"https://lab.test:{srv.port}/api/upload",
            method="POST",
            content_type="multipart/form-data",
            body_params=["title", "note"],
            body_defaults={"title": "doc"},
            source="form",
        )
        send_probe(ctx, m_ep, "multipart", "note", "payload123")
        req_m = srv.captured_requests[-1]
        assert "multipart/form-data; boundary=" in req_m.headers.get("content-type", "")
        assert b'name="title"\r\n\r\ndoc' in req_m.raw_body
        assert b'name="note"\r\n\r\npayload123' in req_m.raw_body

        # 4. path template replacement
        p_ep = EndpointSpec(
            url=f"https://lab.test:{srv.port}/api/basket/{{id}}/items",
            method="GET",
            path_params=["id"],
            source="openapi",
        )
        send_probe(ctx, p_ep, "path", "id", "42")
        assert srv.captured_requests[-1].path == "/api/basket/42/items"
    finally:
        srv.close()


def test_endpointspec_enrichment_from_forms_jsminer_and_openapi_keeps_compat():
    """EndpointEntry aliases EndpointSpec, splits params cleanly, and keeps to_dict keys."""
    assert EndpointEntry is EndpointSpec

    surface = AttackSurface()
    surface.add_form(
        FormInfo(
            action="https://lab.test/api/contact",
            method="POST",
            enctype="multipart/form-data",
            inputs=[
                InputField(name="email", type="email", value="a@lab.test"),
                InputField(name="comment", type="text", value=""),
            ],
            source_url="https://lab.test/",
        )
    )
    js_src = 'fetch("/api/feedback", { method: "POST", body: JSON.stringify({author: "a", comment: "hi"}) });'
    details = extract_js_endpoint_details(js_src, "https://lab.test/app.js")
    surface.add_js_endpoint_details(details, source="js-mining")

    openapi_spec = json.dumps(
        {
            "openapi": "3.0.0",
            "paths": {
                "/api/basket/{id}": {
                    "get": {
                        "security": [{"bearerAuth": []}],
                        "parameters": [
                            {"name": "id", "in": "path", "required": True},
                            {"name": "expand", "in": "query", "schema": {"default": "items"}},
                        ],
                    },
                    "put": {
                        "security": [{"bearerAuth": []}],
                        "parameters": [{"name": "id", "in": "path", "required": True}],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "qty": {"type": "integer", "default": 1},
                                            "note": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        },
                    },
                }
            },
        }
    )
    added = surface.add_openapi_spec(openapi_spec, "https://lab.test/openapi.json")
    assert added == 2

    by_key = {(e.url, e.method): e for e in surface.endpoints}

    form_ep = by_key[("https://lab.test/api/contact", "POST")]
    assert form_ep.content_type == "multipart/form-data"
    assert form_ep.body_params == ["email", "comment"]
    assert form_ep.body_defaults.get("email") == "a@lab.test"
    assert form_ep.params == ["email", "comment"]
    d = form_ep.to_dict()
    assert {"url", "method", "params", "source"}.issubset(d.keys())

    js_ep = by_key[("https://lab.test/api/feedback", "POST")]
    assert js_ep.content_type == "application/json"
    assert js_ep.body_params == ["author", "comment"]

    put_ep = by_key[("https://lab.test/api/basket/{id}", "PUT")]
    assert put_ep.path_params == ["id"]
    assert put_ep.body_params == ["qty", "note"]
    assert put_ep.body_defaults.get("qty") == 1
    assert put_ep.content_type == "application/json"
    assert put_ep.auth_required is True


def test_send_probe_rejects_out_of_scope_target_without_connecting(api_pki, tmp_path):
    from challenger.checks.injection_common import send_probe

    srv = VulnAPIFixtureServer(*api_pki.cert_files["valid"])
    try:
        cfg = _make_cfg(srv.port, tmp_path, allow_state_changing_probes=True, hosts=["lab.test"])
        transport = _make_transport(api_pki, cfg)
        ctx = CheckContext(
            run_id="run-scope",
            target=Target(scheme="https", hostname="lab.test", port=srv.port, path="/"),
            response=None,
            config=cfg,
            transport=transport,
        )
        evil_ep = EndpointSpec(
            url=f"https://evil.invalid:{srv.port}/steal",
            method="POST",
            content_type="application/json",
            body_params=["token"],
        )
        with pytest.raises(PolicyError):
            send_probe(ctx, evil_ep, "json", "token", "x")
        assert len(srv.captured_requests) == 0
    finally:
        srv.close()


def test_runner_parses_openapi_before_checks_and_populates_ctx_endpoints(api_pki, tmp_path, monkeypatch):
    """runner.py must parse OpenAPI docs before running checks so CheckContext.endpoints includes them."""
    from challenger.runner import run_scan

    spec_doc = json.dumps(
        {
            "openapi": "3.0.0",
            "paths": {
                "/api/feedback": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"properties": {"author": {"type": "string"}, "comment": {"type": "string"}}}
                                }
                            }
                        }
                    }
                }
            },
        }
    ).encode("utf-8")

    def router(req):
        clean = req.path.split("?", 1)[0]
        if clean == "/":
            return (
                200,
                [("Content-Type", "text/html")],
                b'<html><a href="/openapi.json">spec</a><a href="/api/feedback">fb</a></html>',
            )
        if clean == "/openapi.json":
            return 200, [("Content-Type", "application/json")], spec_doc
        return 200, [("Content-Type", "application/json")], b'{"ok":true}'

    srv = VulnAPIFixtureServer(*api_pki.cert_files["valid"], router=router)
    try:
        cfg = _make_cfg(srv.port, tmp_path)
        cfg = cfg.model_copy(
            update={
                "crawler": CrawlerConfig(enabled=True, max_pages=10, max_depth=2),
                "checks": cfg.checks.model_copy(update={"headers": cfg.checks.headers.model_copy(update={"enabled": True})}),
            }
        )
        seen_endpoints: list[tuple[str, str, tuple[str, ...]]] = []

        from challenger.checks.headers import HeadersCheck

        orig_run = HeadersCheck.run

        def _spy_run(self, ctx: CheckContext) -> CheckResult:
            for ep in ctx.endpoints:
                seen_endpoints.append((ep.url, ep.method, tuple(ep.body_params)))
            return orig_run(self, ctx)

        monkeypatch.setattr(HeadersCheck, "run", _spy_run)
        transport = _make_transport(api_pki, cfg)
        run_scan(cfg, transport=transport)

        assert any(
            u.endswith("/api/feedback") and m == "POST" and "comment" in bp
            for u, m, bp in seen_endpoints
        ), seen_endpoints
    finally:
        srv.close()


def test_iter_probe_points_respects_flag_and_combines_query_and_body_locations(tmp_path):
    from challenger.checks.injection_common import iter_probe_points

    ep_post = EndpointSpec(
        url="https://lab.test/api/feedback",
        method="POST",
        content_type="application/json",
        body_params=["author", "comment"],
        source="openapi",
    )
    ep_get = EndpointSpec(
        url="https://lab.test/api/feedback",
        method="GET",
        query_params=["page"],
        source="crawler",
    )
    target = Target(scheme="https", hostname="lab.test", port=443, path="/api/feedback", query="filter=new")

    cfg_off = _make_cfg(443, tmp_path, allow_state_changing_probes=False)
    ctx_off = CheckContext(
        run_id="r1",
        target=target,
        response=None,
        config=cfg_off,
        endpoints=(ep_post, ep_get),
    )
    pts_off = iter_probe_points(ctx_off, ["q"])
    assert all(ep.method == "GET" for ep, _, _ in pts_off)
    assert [p for _, loc, p in pts_off if loc == "query"] == ["filter", "q", "page"]

    cfg_on = _make_cfg(443, tmp_path, allow_state_changing_probes=True)
    ctx_on = CheckContext(
        run_id="r2",
        target=target,
        response=None,
        config=cfg_on,
        endpoints=(ep_post, ep_get),
    )
    pts_on = iter_probe_points(ctx_on, ["q"])
    assert any(loc == "json" and p == "comment" and ep.method == "POST" for ep, loc, p in pts_on)
