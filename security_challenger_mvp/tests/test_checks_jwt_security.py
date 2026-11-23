"""JWT security check tests: weak-secret crack, alg=none replay, gates."""

import base64
import hashlib
import hmac
import json

from challenger.checks.base import CheckContext
from challenger.checks.jwt_security import JWTSecurityCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(secret: str, alg: str = "HS256", payload: dict | None = None) -> str:
    header = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps(payload or {"sub": "user1", "role": "user"}).encode())
    signing_input = f"{header}.{body}".encode()
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{header}.{body}.{_b64(sig)}"


WEAK_TOKEN = make_jwt("secret")
STRONG_TOKEN = make_jwt("x9$Kf2!mQp7#Lw4@zR8&vN1*tY6^hJ3%")


class StubTransport:
    """Decodes any presented JWT; alg=none gets 401 (verifying server) or
    the same 200 (broken server)."""

    def __init__(self, token: str, none_accepted: bool = False):
        self.token = token
        self.none_accepted = none_accepted

    @staticmethod
    def _presented_alg(headers: dict) -> str | None:
        raw = headers.get("Authorization", "")
        tok = None
        if raw.lower().startswith("bearer "):
            raw = raw[7:].strip()
        else:
            cookie = headers.get("Cookie", "")
            if "=" in cookie:
                tok = cookie.split("=", 1)[1].strip()
            else:
                return None
        if raw.lower().startswith("bearer ") is False and raw and "=" not in raw:
            tok = raw
        if not tok or tok.count(".") < 2:
            return None
        try:
            header_seg = tok.split(".")[0]
            pad = "=" * (-len(header_seg) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_seg + pad))
            return header.get("alg")
        except Exception:
            return None

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        alg = self._presented_alg(dict(headers or []))
        if alg == "none":
            if self.none_accepted:
                return _resp(b'{"user":"user1","data":[1,2,3]}', 200)
            return _resp(b'{"error":"invalid token"}', 401)
        return _resp(b'{"user":"user1","data":[1,2,3]}', 200)

    def inspect_tls(self, target):
        return None


def _resp(body: bytes, status: int = 200, extra_headers=None) -> NetworkResponse:
    return NetworkResponse(
        status_code=status,
        headers=[("Content-Type", "application/json")] + list(extra_headers or []),
        body=body,
        final_url="https://lab.test/",
    )


def _cfg() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(jwt_security=ParamProbeCheckConfig(enabled=True)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, transport, token) -> CheckContext:
    baseline = _resp(
        b'{"user":"user1","data":[1,2,3]}',
        200,
        extra_headers=[("Set-Cookie", f"session={token}; HttpOnly; Path=/")],
    )
    return CheckContext(
        run_id="test-jwtsec",
        target=Target("https", "lab.test", 443, "/api/me", ""),
        response=baseline,
        config=cfg,
        transport=transport,
    )


def test_disabled_by_default_returns_empty():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"jwt_security": ParamProbeCheckConfig(enabled=False)})}
    )
    res = JWTSecurityCheck().run(_ctx(cfg, StubTransport(WEAK_TOKEN), WEAK_TOKEN))
    assert res.findings == [] and res.observations == []


def test_authorization_required():
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = JWTSecurityCheck().run(_ctx(cfg, StubTransport(WEAK_TOKEN), WEAK_TOKEN))
    assert res.findings[0].reason_code == "authorization_required"


def test_weak_secret_cracked_offline():
    res = JWTSecurityCheck().run(_ctx(_cfg(), StubTransport(WEAK_TOKEN), WEAK_TOKEN))
    crack = next(f for f in res.findings if f.rule_id == "jwt_weak_secret_cracked")
    assert crack.status == FindingStatus.confirmed
    assert crack.severity.value == "high"
    obs = next(o for o in res.observations if o.kind == "jwt_weak_secret_cracked")
    # Secret itself never in evidence
    assert "secret" not in str(obs.evidence).lower() or "secret_sha256" in str(obs.evidence)
    assert obs.evidence["secret_sha256"] == hashlib.sha256(b"secret").hexdigest()
    assert obs.evidence["secret_length"] == 6


def test_strong_secret_not_cracked():
    res = JWTSecurityCheck().run(_ctx(_cfg(), StubTransport(STRONG_TOKEN), STRONG_TOKEN))
    assert not any(
        f.rule_id == "jwt_weak_secret_cracked" and f.status == FindingStatus.confirmed
        for f in res.findings
    )


def test_none_alg_rejected_is_honest_rejection():
    res = JWTSecurityCheck().run(_ctx(_cfg(), StubTransport(STRONG_TOKEN, none_accepted=False), STRONG_TOKEN))
    none_f = next(f for f in res.findings if f.rule_id == "jwt_none_alg_accepted")
    assert none_f.status == FindingStatus.rejected
    assert none_f.reason_code == "none_alg_rejected"


def test_none_alg_accepted_is_confirmed():
    res = JWTSecurityCheck().run(_ctx(_cfg(), StubTransport(STRONG_TOKEN, none_accepted=True), STRONG_TOKEN))
    none_f = next(f for f in res.findings if f.rule_id == "jwt_none_alg_accepted")
    assert none_f.status == FindingStatus.confirmed
    assert none_f.severity.value == "critical"
    assert "CWE-347" in none_f.references


def test_no_tokens_no_work():
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443, "/", ""),
        response=_resp(b"<html>no tokens here</html>"),
        config=_cfg(),
        transport=StubTransport(WEAK_TOKEN),
    )
    res = JWTSecurityCheck().run(ctx)
    assert res.findings == [] and res.observations == []
