"""Tests for public OAST callback infrastructure (RemoteCallbackChannel +
PublicCallbackListener) and SSRF public-callback mode."""

import json
import urllib.request
import urllib.error

from challenger.checks.base import CheckContext
from challenger.checks.ssrf import SSRFCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    SSRFCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, Target
from challenger.oob import (
    PublicCallbackListener,
    RemoteCallbackChannel,
)


# ---------- RemoteCallbackChannel (offline, fake fetch) ----------

def _hit_payload(probe_id: str) -> dict:
    return {
        "hits": [
            {
                "timestamp": "2026-01-01T00:00:00+00:00",
                "client_ip": "203.0.113.9",
                "path": f"/{probe_id}",
                "method": "GET",
                "probe_id": probe_id,
                "param": "url",
            }
        ]
    }


def test_remote_channel_builds_callback_urls():
    ch = RemoteCallbackChannel("https://oob.example.com/", api_key="k",
                               fetch=lambda u, h: {"hits": []})
    token = ch.new_token()
    assert ch.callback_url(token) == f"https://oob.example.com/{token}"


def test_remote_channel_rejects_bad_base_url():
    import pytest

    with pytest.raises(ValueError):
        RemoteCallbackChannel("oob.example.com", fetch=lambda u, h: {})


def test_remote_channel_wait_hit_polls_until_hit():
    calls = []

    def fake_fetch(url, headers):
        calls.append((url, headers))
        if len(calls) >= 2:
            return _hit_payload("abc123")
        return {"hits": []}

    ch = RemoteCallbackChannel("https://oob.example.com", api_key="secret",
                               fetch=fake_fetch, sleep=lambda s: None)
    hit = ch.wait_hit("abc123", timeout=5.0)
    assert hit is not None
    assert hit.client_ip == "203.0.113.9"
    assert hit.probe_id == "abc123"
    # API key sent on every poll
    assert all(h.get("X-OOB-Key") == "secret" for _, h in calls)


def test_remote_channel_timeout_returns_none():
    ch = RemoteCallbackChannel("https://oob.example.com",
                               fetch=lambda u, h: {"hits": []},
                               sleep=lambda s: None)
    assert ch.wait_hit("nope", timeout=0.3) is None


def test_remote_channel_swallows_fetch_errors():
    def boom(url, headers):
        raise RuntimeError("down")

    ch = RemoteCallbackChannel("https://oob.example.com", fetch=boom,
                               sleep=lambda s: None)
    assert ch.wait_hit("x", timeout=0.2) is None
    assert ch.hit_count("x") == 0


# ---------- PublicCallbackListener end-to-end on loopback ----------

def test_public_listener_records_and_serves_hits_with_api_key():
    listener = PublicCallbackListener(host="127.0.0.1", port=0, api_key="secret")
    try:
        base = f"http://127.0.0.1:{listener.port}"
        # simulate a target phoning home
        urllib.request.urlopen(f"{base}/abcdef0123456789?param=url", timeout=5)

        # hits API without key -> 403
        try:
            urllib.request.urlopen(f"{base}/_oob/hits", timeout=5)
            assert False, "expected 403"
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # hits API with key -> JSON containing the recorded hit
        req = urllib.request.Request(
            f"{base}/_oob/hits?token=abcdef0123456789",
            headers={"X-OOB-Key": "secret"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        assert len(data["hits"]) == 1
        assert data["hits"][0]["probe_id"] == "abcdef0123456789"

        # RemoteCallbackChannel against the real listener
        def real_fetch(url, headers):
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode())

        ch = RemoteCallbackChannel(base, api_key="secret", fetch=real_fetch)
        hit = ch.wait_hit("abcdef0123456789", timeout=1.0)
        assert hit is not None and hit.probe_id == "abcdef0123456789"
    finally:
        listener.close()


# ---------- SSRF check in public OAST mode ----------

class StubTransport:
    def __init__(self):
        self.requests: list[str] = []
        self.resolver = FakeResolver({"lab.test": ["93.184.216.34"]})

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.requests.append(target.query or "")
        return NetworkResponse(
            status_code=200, headers=[], body=b"ok",
            final_url="https://lab.test/",
        )

    def inspect_tls(self, target):
        return None


def test_ssrf_uses_public_channel_for_remote_target(monkeypatch):
    """With oob_public_base_url set, the loopback gate is bypassed and the
    callback URL points at the operator-hosted listener."""
    captured_channels = []

    class FakeChannel:
        def __init__(self, base_url, api_key=None):
            self.base_url = base_url
            self.api_key = api_key
            captured_channels.append(self)

        def wait_hit(self, token, timeout):
            from challenger.oob import CallbackHit

            return CallbackHit(
                timestamp="2026-01-01T00:00:00+00:00",
                client_ip="203.0.113.9",
                path=f"/{token}",
                method="GET",
                probe_id=token,
            )

    monkeypatch.setattr(
        "challenger.checks.ssrf.RemoteCallbackChannel", FakeChannel
    )

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        lab=LabConfig(enabled=True, allow_loopback=False, allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            ssrf=SSRFCheckConfig(
                enabled=True,
                parameters=["url"],
                oob_public_base_url="https://oob.example.com",
                oob_api_key="k",
            )
        ),
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/", query="url=x"),
        response=None,
        config=cfg,
        transport=StubTransport(),
        resolver=FakeResolver({"lab.test": ["93.184.216.34"]}),
    )
    result = SSRFCheck().run(ctx)

    # channel created with the public base URL
    assert captured_channels and captured_channels[0].base_url == "https://oob.example.com"
    # payload carried the public callback URL
    assert "oob.example.com" in (ctx.transport.requests[0] if ctx.transport.requests else "")
    # hit -> confirmed
    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, f"expected confirmed SSRF finding, got: {[(f.status, f.reason_code) for f in result.findings]}"
