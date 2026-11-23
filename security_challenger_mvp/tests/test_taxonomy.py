from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.taxonomy import RULE_DEFINITIONS, get_references_for_rule, get_rule_definition


def test_taxonomy_rule_coverage():
    expected_rules = {
        "content_security_policy",
        "strict_transport_security",
        "x_content_type_options",
        "frame_protection",
        "referrer_policy",
        "cookie_secure",
        "cookie_httponly",
        "cookie_samesite",
        "cookie_samesite_none_secure",
        "cors_origin_reflection",
        "cors_null_origin",
        "tls_certificate_validation",
        "open_redirect_reflection",
        "request_failed",
        "check_internal_error",
    }
    assert expected_rules.issubset(set(RULE_DEFINITIONS.keys()))

    for rid, rule in RULE_DEFINITIONS.items():
        assert rule.rule_id == rid
        assert len(rule.name) > 0
        assert len(rule.cwe) > 0
        assert len(rule.owasp) > 0
        assert rule.default_level in ("error", "warning", "note")
        assert len(rule.references) > 0


def test_finding_auto_populates_taxonomy_references():
    f = Finding(
        id="f-tax",
        run_id="run-1",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Missing CSP",
        verification_predicate="true",
        observation_ids=[],
        reason_code="missing_csp",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        stable_key="content-security-policy",
    )
    assert f.references is not None
    assert "CWE-693" in f.references
    assert "OWASP-A05:2021" in f.references


def test_get_references_for_rule_fallback():
    assert get_references_for_rule("non_existent_rule") == []
    assert len(get_references_for_rule("cookie_httponly")) >= 1
