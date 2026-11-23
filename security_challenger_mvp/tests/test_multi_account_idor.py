"""Tests for multi-account BOLA/IDOR (#18)."""

from challenger.checks.base import CheckContext
from challenger.checks.multi_account_idor import MultiAccountIDORCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    MultiAccountIDORConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

A_BODY = b'{"order_id": 55, "owner": "alice@example.com", "items": ["x"], "total": 99}'
B_DENIED = b'{"error": "forbidden"}'


class StubTransport:
    def __init__(self, mode: str):
        self.mode = mode  # "vulnerable" | "protected" | "public"
        self.auth_headers_seen: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        hdrs = dict(headers or [])
        auth = hdrs.get("Authorization", "")
        self.auth_headers_seen.append(auth)
        if self.mode == "public":
            return NetworkResponse(status_code=200, headers=[], body=A_BODY, final_url="")
        if not auth:
            return NetworkResponse(status_code=401, headers=[], body=B_DENIED, final_url="")
        if auth == "Bearer token-a":
            return NetworkResponse(status_code=200, headers=[], body=A_BODY, final_url="")
        # account B
        if self.mode == "vulnerable":
            return NetworkResponse(status_code=200, headers=[], body=A_BODY, final_url="")
        return NetworkResponse(status_code=403, headers=[], body=B_DENIED, final_url="")

    def inspect_tls(self, target):
        return None


def _ctx(mode: str) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            multi_account_idor=MultiAccountIDORConfig(
                enabled=True,
                path="/api/orders/55",
                account_a_headers={"Authorization": "Bearer token-a"},
                account_b_headers={"Authorization": "Bearer token-b"},
            )
        ),
        targets=["https://lab.test"],
    )
    return CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=StubTransport(mode),
    )


def test_confirmed_cross_account_access():
    result = MultiAccountIDORCheck().run(_ctx("vulnerable"))
    f = result.findings[0]
    assert f.status == FindingStatus.confirmed
    assert f.reason_code == "cross_account_object_access"
    assert f.severity == "high"


def test_confirmed_critical_when_public():
    result = MultiAccountIDORCheck().run(_ctx("public"))
    f = result.findings[0]
    assert f.status == FindingStatus.confirmed
    assert f.reason_code == "object_public_without_auth"
    assert f.severity == "critical"


def test_rejected_when_protected():
    result = MultiAccountIDORCheck().run(_ctx("protected"))
    f = result.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.reason_code == "cross_account_access_denied"


def test_inconclusive_when_not_configured():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(multi_account_idor=MultiAccountIDORConfig(enabled=True)),
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=StubTransport("vulnerable"),
    )
    result = MultiAccountIDORCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.inconclusive
    assert result.findings[0].reason_code == "accounts_not_configured"


def test_three_fetches_a_b_anonymous():
    transport = StubTransport("vulnerable")
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            multi_account_idor=MultiAccountIDORConfig(
                enabled=True,
                path="/api/orders/55",
                account_a_headers={"Authorization": "Bearer token-a"},
                account_b_headers={"Authorization": "Bearer token-b"},
            )
        ),
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=transport,
    )
    MultiAccountIDORCheck().run(ctx)
    assert transport.auth_headers_seen == ["Bearer token-a", "Bearer token-b", ""]
