from challenger.checks.base import CheckContext
from challenger.checks.dns_email_security import DNSEmailSecurityCheck
from challenger.config import AppConfig, ChecksConfig, DNSEmailSecurityConfig, ScopeConfig
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import Target


def _make_context(txt_answers: dict[str, list[str]]) -> CheckContext:
    cfg = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(dns_email_security=DNSEmailSecurityConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    resolver = FakeResolver(
        {"lab.test": ["127.0.0.1"]},
        txt_answers=txt_answers,
    )
    return CheckContext(
        run_id="test-dns-email",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        resolver=resolver,
    )


def test_dns_email_security_missing_records_confirmed():
    ctx = _make_context({})
    res = DNSEmailSecurityCheck().run(ctx)
    findings = {f.rule_id: f for f in res.findings}

    assert "dns_spf_missing" in findings
    assert findings["dns_spf_missing"].status == FindingStatus.confirmed
    assert findings["dns_spf_missing"].severity.value == "low"
    assert "Email spoofing surface" in findings["dns_spf_missing"].rationale

    assert "dns_dmarc_missing" in findings
    assert findings["dns_dmarc_missing"].status == FindingStatus.confirmed
    assert findings["dns_dmarc_missing"].severity.value == "low"
    assert "Email spoofing surface" in findings["dns_dmarc_missing"].rationale


def test_dns_email_security_present_records_rejected():
    ctx = _make_context({
        "lab.test": ["v=spf1 include:_spf.example.com ~all"],
        "_dmarc.lab.test": ["v=DMARC1; p=reject;"],
    })
    res = DNSEmailSecurityCheck().run(ctx)
    findings = {f.rule_id: f for f in res.findings}

    assert findings["dns_spf_missing"].status == FindingStatus.rejected
    assert findings["dns_spf_missing"].severity is None

    assert findings["dns_dmarc_missing"].status == FindingStatus.rejected
    assert findings["dns_dmarc_missing"].severity is None
