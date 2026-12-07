"""JWT security check tests: weak-secret crack, alg=none auth verification, gates."""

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
from challenger.net.soft404 import Soft404Cache
from challenger.net.transport import NetworkResponse, Target
from tests.fixtures.credibility_servers import CatchAllSPATransport, PublicResourceTransport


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
    """Models JWT auth enforcement on an endpoint.

    - require_auth=True: anonymous requests (no JWT) get 401; valid JWT gets 200;
      alg=none gets 200 iff none_accepted=True else 401.
    - require_auth=False: ignores Authorization/Cookie completely (200 for all).
    - accept_original=False: original token itself is rejected (401).
    """

    def __init__(
        self,
        token: str,
        none_accepted: bool = False,
        *,
        require_auth: bool = True,
        accept_original: bool = True,
    ):
        self.token = token
        self.none_accepted = none_accepted
        self.require_auth = require_auth
        self.accept_original = accept_original

    @staticmethod
    def _presented_tok_and_alg(headers: dict) -> tuple[str | None, str | None]:
        raw = headers.get("Authorization", "")
        tok = None
        if raw.lower().startswith("bearer "):
            tok = raw[7:].strip()
        else:
            cookie = headers.get("Cookie", "")
            if "=" in cookie:
                tok = cookie.split("=", 1)[1].strip()
        if not tok or tok.count(".") < 2:
            return None, None
        try:
            header_seg = tok.split(".")[0]
            pad = "=" * (-len(header_seg) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_seg + pad))
            return tok, header.get("alg")
        except Exception:
            return None, None

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        if "/__challenger_soft404_" in (target.path or ""):
            return _resp(b'{"error":"not found"}', 404)
        tok, alg = self._presented_tok_and_alg(dict(headers or []))
        if not self.require_auth:
            return _resp(b'{"user":"public","data":[1,2,3]}', 200)
        if tok is None:
            return _resp(b'{"error":"missing token"}', 401)
        if alg == "none":
            if self.none_accepted:
                return _resp(b'{"user":"user1","data":[1,2,3]}', 200)
            return _resp(b'{"error":"invalid token"}', 401)
        if not self.accept_original:
            return _resp(b'{"error":"bad signature"}', 401)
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


def _ctx(cfg, transport, token, *, as_auth_header: bool = False) -> CheckContext:
    extra = (
        [("Authorization", f"Bearer {token}")]
        if as_auth_header
        else [("Set-Cookie", f"session={token}; HttpOnly; Path=/")]
    )
    baseline = _resp(b'{"user":"user1","data":[1,2,3]}', 200, extra_headers=extra)
    return CheckContext(
        run_id="test-jwtsec",
        target=Target("https", "lab.test", 443, "/api/me", ""),
        response=baseline,
        config=cfg,
        transport=transport,
        soft_404_cache=Soft404Cache(),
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


def test_none_alg_accepted_confirmed_when_anon_rejected_and_orig_accepted():
    res = JWTSecurityCheck().run(
        _ctx(_cfg(), StubTransport(STRONG_TOKEN, none_accepted=True, require_auth=True), STRONG_TOKEN)
    )
    none_f = next(f for f in res.findings if f.rule_id == "jwt_none_alg_accepted")
    assert none_f.status == FindingStatus.confirmed
    assert none_f.severity.value == "critical"
    assert "CWE-347" in none_f.references


def test_none_alg_inconclusive_when_endpoint_ignores_authorization():
    res = JWTSecurityCheck().run(
        _ctx(
            _cfg(),
            StubTransport(STRONG_TOKEN, none_accepted=True, require_auth=False),
            STRONG_TOKEN,
            as_auth_header=True,
        )
    )
    none_f = next(f for f in res.findings if f.rule_id == "jwt_none_alg_accepted")
    assert none_f.status == FindingStatus.inconclusive
    assert none_f.severity is None


def test_none_alg_inconclusive_when_original_token_not_accepted():
    res = JWTSecurityCheck().run(
        _ctx(
            _cfg(),
            StubTransport(STRONG_TOKEN, none_accepted=True, require_auth=True, accept_original=False),
            STRONG_TOKEN,
            as_auth_header=True,
        )
    )
    none_f = next(f for f in res.findings if f.rule_id == "jwt_none_alg_accepted")
    assert none_f.status == FindingStatus.inconclusive
    assert none_f.severity is None


def test_jwt_security_negative_against_catchall_and_public_resource(
    catchall_spa_transport: CatchAllSPATransport,
    public_resource_transport: PublicResourceTransport,
):
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["localhost"]),
        checks=ChecksConfig(jwt_security=ParamProbeCheckConfig(enabled=True)),
        targets=["https://localhost/"],
    )
    for tr in (catchall_spa_transport, public_resource_transport):
        t = Target("https", "localhost", 443, "/items/1", "")
        resp = tr.request("GET", t)
        res = JWTSecurityCheck().run(
            CheckContext(run_id="t-neg", target=t, response=resp, config=cfg, transport=tr, soft_404_cache=Soft404Cache())
        )
        assert not any(f.status == FindingStatus.confirmed for f in res.findings)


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
