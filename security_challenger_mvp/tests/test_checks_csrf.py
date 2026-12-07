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


def _resp(body: bytes, ct: str = "text/html", extra_headers=None) -> NetworkResponse:
    headers = [("Content-Type", ct)] + list(extra_headers or [])
    return NetworkResponse(
        status_code=200,
        headers=headers,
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


def _ctx(cfg, body: bytes, ct: str = "text/html", extra_headers=None) -> CheckContext:
    return CheckContext(
        run_id="test-csrf",
        target=Target("https", "lab.test", 443, "/account", ""),
        response=_resp(body, ct, extra_headers=extra_headers),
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


def test_samesite_strict_cookie_mitigates_missing_form_token():
    res = CSRFCheck().run(
        _ctx(
            _cfg(),
            FORM_NO_TOKEN,
            extra_headers=[("Set-Cookie", "session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict")],
        )
    )
    f = res.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.severity is None
    assert f.reason_code == "csrf_mitigated_samesite_strict"
    assert res.observations[0].evidence["samesite_policy"] == "strict"


def test_samesite_lax_cookie_downgrades_to_inconclusive():
    res = CSRFCheck().run(
        _ctx(
            _cfg(),
            FORM_NO_TOKEN,
            extra_headers=[("Set-Cookie", "session=abc123; Path=/; HttpOnly; SameSite=Lax")],
        )
    )
    f = res.findings[0]
    assert f.status == FindingStatus.inconclusive
    assert f.severity is None
    assert f.reason_code == "csrf_mitigated_samesite_lax"
    assert res.observations[0].evidence["samesite_policy"] == "lax"


def test_samesite_none_cookie_remains_confirmed():
    res = CSRFCheck().run(
        _ctx(
            _cfg(),
            FORM_NO_TOKEN,
            extra_headers=[("Set-Cookie", "session=abc123; Path=/; Secure; SameSite=None")],
        )
    )
    f = res.findings[0]
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "medium"


def test_custom_header_protection_mitigates_missing_form_token():
    form_with_custom_hdr_js = b"""
    <html><body>
    <form method="post" action="/account/email">
      <input type="text" name="email">
    </form>
    <script>
      fetch('/account/email', {method: 'POST', headers: {'X-CSRF-Token': 't', 'X-Requested-With': 'XMLHttpRequest'}});
    </script>
    </body></html>
    """
    res = CSRFCheck().run(_ctx(_cfg(), form_with_custom_hdr_js))
    f = res.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.severity is None
    assert f.reason_code == "csrf_custom_header_protection"
    assert res.observations[0].evidence["custom_header_protection"] is True

    # Also honored via response header (e.g., X-CSRF-Token / X-XSRF-Token)
    res_hdr = CSRFCheck().run(
        _ctx(_cfg(), FORM_NO_TOKEN, extra_headers=[("X-CSRF-Token", "issued")])
    )
    assert res_hdr.findings[0].status == FindingStatus.rejected
    assert res_hdr.findings[0].reason_code == "csrf_custom_header_protection"
