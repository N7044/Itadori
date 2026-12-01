"""Tests for B3 IDORCheck: public-resource candidate downgrade and auth-proven confirmation."""

from __future__ import annotations

import urllib.parse

from challenger.checks.base import CheckContext
from challenger.checks.idor import IDORCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, IDORConfig, ScopeConfig
from challenger.models import FindingStatus, Severity
from challenger.net.soft404 import Soft404Cache
from challenger.net.transport import NetworkResponse, Target
from tests.fixtures.credibility_servers import (
    CatchAllSPATransport,
    PublicResourceTransport,
    _BaseMockTransport,
    build_lab_config,
)


class _AuthGatedNumericIDTransport(_BaseMockTransport):
    """Requires Authorization header; anonymous gets 401 (or 302 -> /login)."""

    def __init__(self, *, anon_status: int = 401, public_mode: bool = False) -> None:
        super().__init__()
        self.anon_status = anon_status
        self.public_mode = public_mode

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        url, hdrs = self._record(method, target, headers, body)
        auth = hdrs.get("authorization", "")
        qs = urllib.parse.parse_qs(target.query or "")
        oid = qs.get("id", ["1"])[0]
        if not self.public_mode and auth != "Bearer alice-token":
            if self.anon_status == 302:
                return NetworkResponse(
                    status_code=302,
                    headers=[("Location", "/login"), ("Content-Type", "text/html")],
                    body=b"Redirecting to /login",
                    final_url=url,
                )
            return NetworkResponse(
                status_code=self.anon_status,
                headers=[("Content-Type", "application/json")],
                body=b'{"error":"unauthorized"}',
                final_url=url,
            )
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "application/json")],
            body=f'{{"account_id": {oid}, "secret_note": "private-{oid}"}}'.encode(),
            final_url=url,
        )


def test_idor_public_resource_is_candidate_never_confirmed(
    public_resource_transport: PublicResourceTransport,
):
    cfg = build_lab_config().model_copy(
        update={"checks": ChecksConfig(idor=IDORConfig(enabled=True, parameters=["id"]))}
    )
    target = Target(scheme="https", hostname="localhost", port=443, path="/items", query="id=2")
    ctx = CheckContext(
        run_id="run-b3-pub",
        target=target,
        response=public_resource_transport.request("GET", target),
        config=cfg,
        transport=public_resource_transport,
        soft_404_cache=Soft404Cache(),
    )
    res = IDORCheck().run(ctx)
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.candidate
    assert f.severity is None
    assert f.reason_code == "idor_public_or_unknown_privacy"


def test_idor_catchall_spa_produces_zero_confirmed_or_candidate(
    catchall_spa_transport: CatchAllSPATransport,
):
    cfg = build_lab_config().model_copy(
        update={"checks": ChecksConfig(idor=IDORConfig(enabled=True, parameters=["id"]))}
    )
    target = Target(scheme="https", hostname="localhost", port=443, path="/items", query="id=2")
    ctx = CheckContext(
        run_id="run-b3-spa",
        target=target,
        response=catchall_spa_transport.request("GET", target),
        config=cfg,
        transport=catchall_spa_transport,
        soft_404_cache=Soft404Cache(),
    )
    res = IDORCheck().run(ctx)
    assert len(res.findings) == 1
    assert res.findings[0].status == FindingStatus.rejected


def test_idor_auth_gated_without_credentials_is_rejected():
    transport = _AuthGatedNumericIDTransport(anon_status=401)
    cfg = build_lab_config().model_copy(
        update={"checks": ChecksConfig(idor=IDORConfig(enabled=True, parameters=["id"]))}
    )
    target = Target(scheme="https", hostname="localhost", port=443, path="/orders", query="id=2")
    ctx = CheckContext(
        run_id="run-b3-noauth",
        target=target,
        response=transport.request("GET", target),
        config=cfg,
        transport=transport,
        soft_404_cache=Soft404Cache(),
    )
    res = IDORCheck().run(ctx)
    assert res.findings[0].status == FindingStatus.rejected


def test_idor_confirmed_only_when_anon_rejected_and_credential_unlocks_neighbors():
    for anon_status in (401, 403, 302):
        transport = _AuthGatedNumericIDTransport(anon_status=anon_status)
        cfg = build_lab_config().model_copy(
            update={
                "checks": ChecksConfig(
                    idor=IDORConfig(
                        enabled=True,
                        parameters=["id"],
                        auth_headers={"Authorization": "Bearer alice-token"},
                    )
                )
            }
        )
        target = Target(scheme="https", hostname="localhost", port=443, path="/orders", query="id=2")
        ctx = CheckContext(
            run_id=f"run-b3-conf-{anon_status}",
            target=target,
            response=transport.request("GET", target),
            config=cfg,
            transport=transport,
            soft_404_cache=Soft404Cache(),
        )
        res = IDORCheck().run(ctx)
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.high
        assert f.reason_code == "idor_object_reference_honored"


def test_idor_with_credentials_but_public_anon_baseline_stays_candidate():
    transport = _AuthGatedNumericIDTransport(public_mode=True)
    cfg = build_lab_config().model_copy(
        update={
            "checks": ChecksConfig(
                idor=IDORConfig(
                    enabled=True,
                    parameters=["id"],
                    auth_headers={"Authorization": "Bearer alice-token"},
                )
            )
        }
    )
    target = Target(scheme="https", hostname="localhost", port=443, path="/items", query="id=2")
    ctx = CheckContext(
        run_id="run-b3-pub-creds",
        target=target,
        response=transport.request("GET", target),
        config=cfg,
        transport=transport,
        soft_404_cache=Soft404Cache(),
    )
    res = IDORCheck().run(ctx)
    f = res.findings[0]
    assert f.status == FindingStatus.candidate
    assert f.severity is None
    assert f.reason_code == "idor_public_or_unknown_privacy"
