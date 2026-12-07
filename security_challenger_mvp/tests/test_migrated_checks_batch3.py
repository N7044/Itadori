"""Batch 2d-3 tests: IDOR (query, REST path IDs, body IDs) + MultiAccountIDOR auto-wiring."""

from __future__ import annotations

import json
import ssl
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
    ScopeConfig,
    ToggleCheckConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture
from tests.fixtures.vuln_api_server import RecordedRequest, VulnAPIFixtureServer


@pytest.fixture(scope="module")
def batch3_pki(tmp_path_factory) -> PKIFixture:
    return PKIFixture(tmp_path_factory.mktemp("batch3-pki"))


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


def _make_idor_router(
    alice_token: str = "jwt-alice-b3-991",
    bob_token: str = "jwt-bob-b3-882",
):
    def _who(req: RecordedRequest) -> str | None:
        auth = req.headers.get("authorization", "")
        if auth == f"Bearer {alice_token}":
            return "alice"
        if auth == f"Bearer {bob_token}":
            return "bob"
        return None

    def router(req: RecordedRequest):
        parsed = urllib.parse.urlsplit(req.path)
        clean = parsed.path

        if clean == "/api/login" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8") or "{}")
            email = body.get("email")
            pwd = body.get("password")
            if email == "alice@lab.test" and pwd == "AlicePass!123":
                return 200, [("Content-Type", "application/json")], json.dumps({"token": alice_token}).encode("utf-8")
            if email == "bob@lab.test" and pwd == "BobPass!456":
                return 200, [("Content-Type", "application/json")], json.dumps({"token": bob_token}).encode("utf-8")
            return 401, [("Content-Type", "application/json")], b'{"error":"bad credentials"}'

        if clean == "/openapi.json":
            spec = {
                "openapi": "3.0.0",
                "paths": {
                    "/api/body-note": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "properties": {
                                                "note_id": {"type": "integer", "default": 1},
                                                "action": {"type": "string", "default": "view"},
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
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
                    '<a href="/api/item?id=1">Item 1</a>'
                    '<a href="/api/basket/1">My Basket</a>'
                    '<a href="/api/orders/2">My Order</a>'
                    "</body></html>"
                ).encode("utf-8"),
            )

        user = _who(req)
        if user is None:
            return 401, [("Content-Type", "application/json")], b'{"error":"auth required"}'

        # Vulnerable query IDOR
        if clean == "/api/item" and req.method == "GET":
            qs = urllib.parse.parse_qs(parsed.query)
            iid = (qs.get("id") or ["1"])[0]
            owner = "alice" if iid == "1" else f"user-{iid}"
            return (
                200,
                [("Content-Type", "application/json")],
                json.dumps({"item_id": iid, "owner": owner, "note": f"private-{iid}"}).encode("utf-8"),
            )

        # Vulnerable REST path IDOR (/api/basket/1 owned by alice, /api/basket/2 owned by bob, readable by anyone)
        if clean.startswith("/api/basket/") and req.method == "GET":
            bid = clean.rsplit("/", 1)[-1]
            owner = "alice" if bid == "1" else "bob"
            return (
                200,
                [("Content-Type", "application/json")],
                json.dumps({"basket_id": bid, "owner": owner, "items": [f"item-{bid}"]}).encode("utf-8"),
            )

        # Protected REST path endpoint (/api/orders/2 owned by alice, others 403)
        if clean.startswith("/api/orders/") and req.method == "GET":
            oid = clean.rsplit("/", 1)[-1]
            if user == "alice" and oid == "2":
                return (
                    200,
                    [("Content-Type", "application/json")],
                    json.dumps({"order_id": oid, "owner": "alice", "total": 42}).encode("utf-8"),
                )
            return 403, [("Content-Type", "application/json")], b'{"error":"forbidden"}'

        # Vulnerable JSON body IDOR
        if clean == "/api/body-note" and req.method == "POST":
            body = json.loads(req.raw_body.decode("utf-8") or "{}")
            nid = str(body.get("note_id", "1"))
            owner = "alice" if nid == "1" else f"other-{nid}"
            return (
                200,
                [("Content-Type", "application/json")],
                json.dumps({"note_id": nid, "owner": owner, "content": f"secret-{nid}"}).encode("utf-8"),
            )

        return 404, [("Content-Type", "application/json")], b'{"error":"not found"}'

    return router


def _make_cfg(
    port: int,
    tmp_path: Path,
    *,
    allow_state_changing: bool = False,
    enable_idor: bool = True,
    enable_multi_account: bool = False,
    bob_password: str = "BobPass!456",
) -> AppConfig:
    sec_accounts = {}
    if enable_multi_account:
        sec_accounts["account_b"] = AuthIdentityConfig(
            enabled=True,
            mode="json",
            login_url=f"https://lab.test:{port}/api/login",
            username="bob@lab.test",
            password=bob_password,
            token_json_path="token",
        )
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
            secondary_accounts=sec_accounts,
        ),
        checks=ChecksConfig(
            allow_state_changing_probes=allow_state_changing,
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            idor=IDORConfig(enabled=enable_idor, parameters=["id", "note_id"]),
            multi_account_idor=MultiAccountIDORConfig(enabled=enable_multi_account),
        ),
    )


def test_idor_query_rest_path_and_json_body_with_safety_gate(batch3_pki: PKIFixture, tmp_path: Path):
    srv = VulnAPIFixtureServer(*batch3_pki.cert_files["valid"], router=_make_idor_router())
    try:
        # 1. Safety gate OFF: zero POST probes to /api/body-note, GET query + GET REST path still work
        cfg_safe = _make_cfg(srv.port, tmp_path / "safe", allow_state_changing=False, enable_idor=True)
        run_safe = run_scan(cfg_safe, transport=_make_transport(batch3_pki, cfg_safe))

        body_posts = [r for r in srv.captured_requests if r.method == "POST" and "/api/body-note" in r.path]
        assert body_posts == [], f"Unexpected POST to /api/body-note with gate off: {body_posts}"

        idor_safe_conf = [f for f in run_safe.findings if f.check == "idor" and f.status.value == "confirmed"]
        assert any("/api/item" in (f.target_url or "") for f in idor_safe_conf), run_safe.findings
        assert any("/api/basket/" in (f.target_url or "") for f in idor_safe_conf), run_safe.findings
        assert all(f.severity == "high" for f in idor_safe_conf)

        orders_rejected = [
            f for f in run_safe.findings
            if f.check == "idor" and "/api/orders/" in (f.target_url or "")
        ]
        assert orders_rejected and all(f.status.value == "rejected" for f in orders_rejected)

        # 2. Safety gate ON: JSON body IDOR on /api/body-note ALSO confirmed
        srv.captured_requests.clear()
        cfg_active = _make_cfg(srv.port, tmp_path / "active", allow_state_changing=True, enable_idor=True)
        run_active = run_scan(cfg_active, transport=_make_transport(batch3_pki, cfg_active))
        idor_active_conf = [f for f in run_active.findings if f.check == "idor" and f.status.value == "confirmed"]
        assert any("/api/body-note" in (f.target_url or "") for f in idor_active_conf), idor_active_conf
    finally:
        srv.close()


def test_multi_account_idor_auto_identities_and_auto_paths(batch3_pki: PKIFixture, tmp_path: Path):
    srv = VulnAPIFixtureServer(*batch3_pki.cert_files["valid"], router=_make_idor_router())
    try:
        cfg = _make_cfg(
            srv.port,
            tmp_path / "ma",
            enable_idor=False,
            enable_multi_account=True,
        )
        run = run_scan(cfg, transport=_make_transport(batch3_pki, cfg))

        ma_findings = [f for f in run.findings if f.check == "multi_account_idor"]
        confirmed = [f for f in ma_findings if f.status.value == "confirmed"]
        rejected = [f for f in ma_findings if f.status.value == "rejected"]

        assert any(
            f.reason_code == "cross_account_object_access" and "/api/basket/1" in (f.target_url or "")
            for f in confirmed
        ), ma_findings
        assert any(
            f.reason_code == "cross_account_access_denied" and "/api/orders/2" in (f.target_url or "")
            for f in rejected
        ), ma_findings

        serialized = run.model_dump_json()
        assert "jwt-alice-b3-991" not in serialized
        assert "jwt-bob-b3-882" not in serialized
        assert "AlicePass!123" not in serialized
        assert "BobPass!456" not in serialized
    finally:
        srv.close()


def test_multi_account_idor_explicit_inconclusive_on_account_b_login_failure(
    batch3_pki: PKIFixture, tmp_path: Path
):
    srv = VulnAPIFixtureServer(*batch3_pki.cert_files["valid"], router=_make_idor_router())
    try:
        cfg = _make_cfg(
            srv.port,
            tmp_path / "ma-fail",
            enable_idor=False,
            enable_multi_account=True,
            bob_password="WrongBobPassword!",
        )
        run = run_scan(cfg, transport=_make_transport(batch3_pki, cfg))

        ma_findings = [f for f in run.findings if f.check == "multi_account_idor"]
        assert len(ma_findings) == 1
        assert ma_findings[0].status.value == "inconclusive"
        assert ma_findings[0].reason_code == "account_b_login_failed"
        assert "WrongBobPassword!" not in run.model_dump_json()
    finally:
        srv.close()
