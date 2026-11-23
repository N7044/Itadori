import pytest

from challenger.checks.base import CheckContext
from challenger.checks.fingerprint_tech import FingerprintTechCheck
from challenger.config import AppConfig, AuthorizationConfig, ScopeConfig
from challenger.net.transport import NetworkResponse, Target


def make_response(headers: list[tuple[str, str]], body: bytes = b"<html>OK</html>") -> NetworkResponse:
    return NetworkResponse(
        status_code=200,
        headers=headers,
        body=body,
        final_url="https://lab.test/",
    )


def test_fingerprint_tech_detects_server_and_powered_by():
    check = FingerprintTechCheck()
    resp = make_response([
        ("Server", "nginx/1.18.0"),
        ("X-Powered-By", "PHP/8.1.0"),
    ])
    ctx = CheckContext(
        run_id="run-tech-1",
        target=Target("https", "lab.test", 443),
        response=resp,
        config=AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
        ),
    )
    res = check.run(ctx)

    # CRITICAL INVARIANT: Zero findings, observations only
    assert len(res.findings) == 0
    assert len(res.observations) == 1

    obs = res.observations[0]
    assert obs.check == "fingerprint_tech"
    assert obs.kind == "technology_fingerprint"
    assert obs.evidence["tag"] == "informational"
    assert "Nginx" in obs.evidence["detected_technologies"]
    assert "PHP" in obs.evidence["detected_technologies"]


def test_fingerprint_tech_detects_cdn_and_cookies():
    check = FingerprintTechCheck()
    resp = make_response([
        ("Server", "cloudflare"),
        ("CF-Ray", "7a1b2c3d4e5f-BOM"),
        ("Set-Cookie", "PHPSESSID=randomsessionhash; Path=/; Secure; HttpOnly"),
    ])
    ctx = CheckContext(
        run_id="run-tech-2",
        target=Target("https", "lab.test", 443),
        response=resp,
        config=AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
        ),
    )
    res = check.run(ctx)

    assert len(res.findings) == 0
    assert len(res.observations) == 1

    obs = res.observations[0]
    techs = obs.evidence["detected_technologies"]
    assert "Cloudflare" in techs
    assert "Cloudflare CDN" in techs
    assert "PHP" in techs
    # Secret cookie value must not be stored in evidence
    assert "randomsessionhash" not in str(obs.evidence)


def test_fingerprint_tech_detects_cms_body_patterns():
    check = FingerprintTechCheck()
    resp = make_response(
        headers=[("Content-Type", "text/html")],
        body=b"<html><head><link rel='stylesheet' href='/wp-content/themes/twentytwenty/style.css'></head><body>WordPress Site</body></html>",
    )
    ctx = CheckContext(
        run_id="run-tech-3",
        target=Target("https", "lab.test", 443),
        response=resp,
        config=AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
        ),
    )
    res = check.run(ctx)

    assert len(res.findings) == 0
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert "WordPress CMS" in obs.evidence["detected_technologies"]


def test_fingerprint_tech_empty_when_no_response():
    check = FingerprintTechCheck()
    ctx = CheckContext(
        run_id="run-tech-4",
        target=Target("https", "lab.test", 443),
        response=None,
        config=AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
        ),
    )
    res = check.run(ctx)
    assert len(res.findings) == 0
    assert len(res.observations) == 0
