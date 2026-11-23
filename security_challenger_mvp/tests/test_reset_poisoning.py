"""Tests for password-reset poisoning (#5)."""

from challenger.checks.base import CheckContext
from challenger.checks.reset_poisoning import ResetPoisoningCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    ResetPoisoningConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target


class StubTransport:
    """Echoes a reset link built from the injected Host header when vulnerable."""

    def __init__(self, vulnerable: bool, mode: str = "link"):
        self.vulnerable = vulnerable
        self.mode = mode  # "link" | "other-links" | "none"
        self.seen: list[tuple[str, str]] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        hdrs = dict(headers or [])
        marker = hdrs.get("Host") or hdrs.get("X-Forwarded-Host") or ""
        self.seen.append((target.path, marker))
        if target.path != "/reset":
            return NetworkResponse(status_code=404, headers=[], body=b"", final_url="")
        if self.vulnerable and self.mode == "link" and marker:
            body_html = (
                f'<html><p>Reset email sent!</p>'
                f'<a href="https://{marker}/reset/confirm?token=abc123">reset</a></html>'
            )
            return NetworkResponse(
                status_code=200, headers=[("Content-Type", "text/html")],
                body=body_html.encode(), final_url="",
            )
        if self.vulnerable and self.mode == "other-links" and marker:
            body_html = f'<html><a href="https://{marker}/about">about</a></html>'
            return NetworkResponse(
                status_code=200, headers=[("Content-Type", "text/html")],
                body=body_html.encode(), final_url="",
            )
        return NetworkResponse(
            status_code=200, headers=[("Content-Type", "text/html")],
            body=b"<html><p>If the account exists, email was sent.</p></html>",
            final_url="",
        )

    def inspect_tls(self, target):
        return None


def _ctx(transport, *, enabled=True) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            reset_poisoning=ResetPoisoningConfig(
                enabled=enabled, reset_paths=["/reset"]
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


def test_confirmed_when_reset_link_uses_injected_host():
    result = ResetPoisoningCheck().run(_ctx(StubTransport(vulnerable=True)))
    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, [(f.status, f.reason_code) for f in result.findings]
    assert confirmed[0].reason_code == "reset_link_uses_injected_host"
    assert confirmed[0].severity == "high"


def test_inconclusive_when_host_reflected_without_reset_link():
    result = ResetPoisoningCheck().run(
        _ctx(StubTransport(vulnerable=True, mode="other-links"))
    )
    assert all(f.status == FindingStatus.inconclusive for f in result.findings)
    assert any(f.reason_code == "host_reflected_no_reset_link" for f in result.findings)


def test_rejected_when_host_not_reflected():
    result = ResetPoisoningCheck().run(_ctx(StubTransport(vulnerable=False)))
    assert result.findings[0].status == FindingStatus.rejected
    assert result.findings[0].reason_code == "host_not_reflected"


def test_both_header_variants_probed():
    transport = StubTransport(vulnerable=True)
    ResetPoisoningCheck().run(_ctx(transport))
    # 1 path x 2 headers = 2 probes
    assert len(transport.seen) == 2


def test_disabled_by_default():
    result = ResetPoisoningCheck().run(_ctx(StubTransport(vulnerable=True), enabled=False))
    assert result.findings == [] and result.observations == []
