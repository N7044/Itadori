"""Tests for web cache deception (#6)."""

from challenger.checks.base import CheckContext
from challenger.checks.cache_deception import CacheDeceptionCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    CacheDeceptionConfig,
    ChecksConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

PRIVATE_BODY = "<html><body>Account settings for user@example.com " + "x" * 200 + "</body></html>"


class StubTransport:
    """Simulates a path-confused origin behind a shared cache."""

    def __init__(self, *, confused: bool, cache_hit: bool, cacheable: bool):
        self.confused = confused
        self.cache_hit = cache_hit
        self.cacheable = cacheable
        self.paths: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.paths.append(target.path)
        is_deception = "/deception-" in (target.path or "")
        base_path = (target.path or "").split("/deception-")[0]

        if target.path == base_path and not is_deception:
            # baseline request for the private page
            if target.path in ("/account", "/profile"):
                return NetworkResponse(
                    status_code=200,
                    headers=[("Content-Type", "text/html")],
                    body=PRIVATE_BODY.encode(),
                    final_url=f"https://lab.test{target.path}",
                )
            return NetworkResponse(status_code=404, headers=[], body=b"", final_url="")

        if is_deception and self.confused and base_path in ("/account", "/profile"):
            headers = [("Content-Type", "text/html")]
            if self.cache_hit:
                headers.append(("X-Cache", "HIT"))
                headers.append(("Age", "42"))
            elif self.cacheable:
                headers.append(("Cache-Control", "public, max-age=3600"))
            else:
                headers.append(("Cache-Control", "private, no-store"))
            return NetworkResponse(
                status_code=200, headers=headers,
                body=PRIVATE_BODY.encode(), final_url="",
            )
        return NetworkResponse(status_code=404, headers=[], body=b"", final_url="")

    def inspect_tls(self, target):
        return None


def _ctx(transport) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            cache_deception=CacheDeceptionConfig(
                enabled=True, private_paths=["/account", "/profile"]
            )
        ),
        targets=["https://lab.test"],
    )
    return CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_confirmed_when_confused_and_cached():
    transport = StubTransport(confused=True, cache_hit=True, cacheable=True)
    result = CacheDeceptionCheck().run(_ctx(transport))
    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, [(f.status, f.reason_code) for f in result.findings]
    assert confirmed[0].reason_code == "private_content_served_from_cache"
    assert confirmed[0].severity == "high"


def test_inconclusive_when_confused_cacheable_but_no_hit():
    transport = StubTransport(confused=True, cache_hit=False, cacheable=True)
    result = CacheDeceptionCheck().run(_ctx(transport))
    statuses = {f.status for f in result.findings}
    assert FindingStatus.confirmed not in statuses
    assert any(
        f.reason_code == "path_confusion_cacheable_not_proven" for f in result.findings
    )


def test_inconclusive_when_confused_but_not_cacheable():
    transport = StubTransport(confused=True, cache_hit=False, cacheable=False)
    result = CacheDeceptionCheck().run(_ctx(transport))
    assert all(f.status == FindingStatus.inconclusive for f in result.findings)
    assert any(
        f.reason_code == "path_confusion_not_cacheable" for f in result.findings
    )


def test_no_findings_when_origin_not_confused():
    transport = StubTransport(confused=False, cache_hit=True, cacheable=True)
    result = CacheDeceptionCheck().run(_ctx(transport))
    assert result.findings == []
    assert result.observations == []


def test_disabled_by_default():
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=StubTransport(confused=True, cache_hit=True, cacheable=True),
    )
    result = CacheDeceptionCheck().run(ctx)
    assert result.findings == [] and result.observations == []
