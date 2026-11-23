from challenger.checks.base import CheckContext
from challenger.checks.waf_fingerprint import WAFFingerprintCheck
from challenger.config import AppConfig, ChecksConfig, ScopeConfig, WAFFingerprintConfig
from challenger.net.transport import NetworkResponse, Target


def _make_context(headers: list[tuple[str, str]]) -> CheckContext:
    cfg = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(waf_fingerprint=WAFFingerprintConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    resp = NetworkResponse(
        status_code=200,
        headers=headers,
        body=b"OK",
        final_url="https://lab.test/",
    )
    return CheckContext(
        run_id="test-waf",
        target=Target("https", "lab.test", 443),
        response=resp,
        config=cfg,
    )


def test_waf_fingerprint_cloudflare_detected():
    headers = [
        ("CF-Ray", "89abcdef12345678-DFW"),
        ("Server", "cloudflare"),
    ]
    ctx = _make_context(headers)
    res = WAFFingerprintCheck().run(ctx)

    assert len(res.findings) == 0
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert obs.kind == "waf_cdn_fingerprint"
    assert "Cloudflare" in obs.evidence["detected_waf_cdn"]
    assert obs.evidence["tag"] == "informational"


def test_waf_fingerprint_akamai_detected():
    headers = [
        ("Server", "AkamaiGHost"),
        ("X-Akamai-Transformed", "9 123 0"),
    ]
    ctx = _make_context(headers)
    res = WAFFingerprintCheck().run(ctx)

    assert len(res.findings) == 0
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert "Akamai" in obs.evidence["detected_waf_cdn"]


def test_waf_fingerprint_none_detected():
    headers = [
        ("Server", "nginx/1.24.0"),
        ("Content-Type", "text/html"),
    ]
    ctx = _make_context(headers)
    res = WAFFingerprintCheck().run(ctx)

    assert len(res.findings) == 0
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert len(obs.evidence["detected_waf_cdn"]) == 0
