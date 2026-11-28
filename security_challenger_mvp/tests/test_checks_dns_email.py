from challenger.checks.base import CheckContext
from challenger.checks.dns_email_security import DNSEmailSecurityCheck, get_registrable_domain
from challenger.config import AppConfig, ChecksConfig, DNSEmailSecurityConfig, LabConfig, ScopeConfig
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


def test_dns_email_multi_label_psl_domains():
    assert get_registrable_domain("www.example.co.uk") == "example.co.uk"
    assert get_registrable_domain("portal.acme.com.my") == "acme.com.my"
    assert get_registrable_domain("sub.service.gov.br") == "service.gov.br"


def test_dns_email_shared_platform_domain_emits_inconclusive():
    for host in ("myapp.herokuapp.com", "user.github.io", "site.azurewebsites.net"):
        cfg = AppConfig(
            scope=ScopeConfig(allowed_hosts=[host]),
            checks=ChecksConfig(dns_email_security=DNSEmailSecurityConfig(enabled=True)),
            targets=[f"https://{host}/"],
        )
        resolver = FakeResolver({host: ["127.0.0.1"]}, txt_answers={})
        ctx = CheckContext(
            run_id="test-dns-shared",
            target=Target("https", host, 443),
            response=None,
            config=cfg,
            resolver=resolver,
        )
        res = DNSEmailSecurityCheck().run(ctx)
        assert res.findings, host
        assert all(f.status == FindingStatus.inconclusive for f in res.findings), host
        assert all(f.severity is None for f in res.findings), host
        assert all(f.reason_code == "shared_platform_domain" for f in res.findings), host
        assert not [f for f in res.findings if f.status == FindingStatus.confirmed], host


def test_dns_email_resolver_exception_produces_inconclusive():
    class FailingResolver(FakeResolver):
        def resolve_txt(self, hostname: str) -> list[str]:
            raise RuntimeError("DNS query timed out")

    cfg = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(dns_email_security=DNSEmailSecurityConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    ctx = CheckContext(
        run_id="test-dns-err",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        resolver=FailingResolver({"lab.test": ["127.0.0.1"]}),
    )
    res = DNSEmailSecurityCheck().run(ctx)
    findings = {f.rule_id: f for f in res.findings}
    assert findings["dns_spf_missing"].status == FindingStatus.inconclusive
    assert findings["dns_spf_missing"].severity is None
    assert findings["dns_spf_missing"].reason_code == "spf_lookup_failed"
    assert findings["dns_dmarc_missing"].status == FindingStatus.inconclusive
    assert findings["dns_dmarc_missing"].severity is None
    assert findings["dns_dmarc_missing"].reason_code == "dmarc_lookup_failed"


def test_dns_email_localhost_not_applicable_inconclusive():
    cfg = AppConfig(
        scope=ScopeConfig(allowed_hosts=["localhost"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["localhost"]),
        checks=ChecksConfig(dns_email_security=DNSEmailSecurityConfig(enabled=True)),
        targets=["https://localhost/"],
    )
    ctx = CheckContext(
        run_id="test-dns-local",
        target=Target("https", "localhost", 443),
        response=None,
        config=cfg,
        resolver=FakeResolver({"localhost": ["127.0.0.1"]}, txt_answers={}),
    )
    res = DNSEmailSecurityCheck().run(ctx)
    assert res.findings
    assert all(f.status == FindingStatus.inconclusive for f in res.findings)
    assert all(f.reason_code == "non_public_domain" for f in res.findings)
