"""CSRF check tests: token presence/absence, passive-only, GET forms ignored."""

from challenger.checks.base import CheckContext
from challenger.checks.csrf import CSRFCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

FORM_NO_TOKEN = b"""
<html><body>
<form method="post" action="/account/email">
  <input type="text" name="email">
  <input type="submit" value="Change">
</form>
</body></html>
"""

FORM_WITH_TOKEN = b"""
<html><body>
<form method="post" action="/account/email">
  <input type="hidden" name="csrfmiddlewaretoken" value="abc">
  <input type="text" name="email">
</form>
</body></html>
"""

FORM_GET_ONLY = b"""
<html><body>
<form method="get" action="/search"><input type="text" name="q"></form>
</body></html>
"""


def _resp(body: bytes, ct: str = "text/html") -> NetworkResponse:
    return NetworkResponse(
        status_code=200,
        headers=[("Content-Type", ct)],
        body=body,
        final_url="https://lab.test/",
    )


def _cfg(enabled=True) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(csrf=ParamProbeCheckConfig(enabled=enabled)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg, body: bytes, ct: str = "text/html") -> CheckContext:
    return CheckContext(
        run_id="test-csrf",
        target=Target("https", "lab.test", 443, "/account", ""),
        response=_resp(body, ct),
        config=cfg,
        transport=None,  # passive: transport must not be required
    )


def test_disabled_by_default():
    res = CSRFCheck().run(_ctx(_cfg(enabled=False), FORM_NO_TOKEN))
    assert res.findings == []


def test_confirmed_when_token_missing():
    res = CSRFCheck().run(_ctx(_cfg(), FORM_NO_TOKEN))
    f = next(f for f in res.findings if f.rule_id == "csrf_token_missing")
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "medium"
    assert f.kill_chain_phase.value == "delivery"
    assert "CWE-352" in f.references
    obs = next(o for o in res.observations if o.kind == "csrf_form_analysis")
    assert obs.evidence["anti_csrf_token_present"] is False
    assert obs.evidence["field_names"] == ["email", "submit"] or "email" in obs.evidence["field_names"]


def test_rejected_when_token_present():
    res = CSRFCheck().run(_ctx(_cfg(), FORM_WITH_TOKEN))
    f = next(f for f in res.findings if f.rule_id == "csrf_token_missing")
    assert f.status == FindingStatus.rejected
    assert f.reason_code == "csrf_token_present"


def test_get_forms_ignored():
    res = CSRFCheck().run(_ctx(_cfg(), FORM_GET_ONLY))
    assert res.findings == [] and res.observations == []


def test_non_html_content_skipped():
    res = CSRFCheck().run(_ctx(_cfg(), b'{"ok":true}', ct="application/json"))
    assert res.findings == []


def test_passive_no_transport_no_requests():
    # transport=None and no authorization requirement: purely passive
    cfg = _cfg()
    cfg = cfg.model_copy(update={"authorization": AuthorizationConfig(acknowledged=False)})
    res = CSRFCheck().run(_ctx(cfg, FORM_NO_TOKEN))
    assert res.findings[0].status == FindingStatus.confirmed  # passive check works without ack
