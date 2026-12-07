"""Tests for attack-path chaining (#2)."""

from challenger.analysis.chains import build_attack_chains
from challenger.models import Confidence, Finding, FindingStatus


def _finding(check: str, rule_id: str, status=FindingStatus.confirmed,
             severity: str | None = "medium", fid: str | None = None) -> Finding:
    return Finding(
        id=fid or f"f-{check}-{rule_id}",
        run_id="r1",
        check=check,
        rule_id=rule_id,
        status=status,
        severity=severity,
        confidence=Confidence.high,
        rationale="test",
        reason_code="test",
        verification_predicate="test",
        references=[],
        target_origin="https://lab.test",
        stable_key=f"{check}_{rule_id}",
        timestamp="2026-01-01T00:00:00+00:00",
    )


def test_xss_plus_weak_session_fires_chain():
    findings = [
        _finding("dom_xss", "dom_xss_execution", severity="high"),
        _finding("session_security", "session_security_weak_id", severity="medium"),
    ]
    chains = build_attack_chains(findings)
    assert len(chains) == 1
    chain = chains[0]
    assert chain["chain_id"] == "session_hijack_via_xss"
    assert chain["severity"] == "high"
    assert {s["step"] for s in chain["steps"]} == {"xss_execution", "weak_session_ids"}
    # every step carries real finding ids from the run
    assert all(step["finding_ids"] for step in chain["steps"])


def test_chain_does_not_fire_with_unconfirmed_findings():
    findings = [
        _finding("dom_xss", "dom_xss_execution", status=FindingStatus.inconclusive,
                 severity=None),
        _finding("session_security", "session_security_weak_id"),
    ]
    assert build_attack_chains(findings) == []


def test_chain_does_not_fire_with_single_ingredient():
    findings = [_finding("dom_xss", "dom_xss_execution")]
    assert build_attack_chains(findings) == []


def test_idor_plus_info_leak_chain():
    findings = [
        _finding("idor", "idor_bola", severity="high"),
        _finding("dependency_audit", "exposed_dependency_manifest", severity="low"),
    ]
    chains = build_attack_chains(findings)
    assert [c["chain_id"] for c in chains] == ["account_takeover_via_idor"]


def test_cloud_takeover_chain_is_critical():
    findings = [
        _finding("ssrf", "ssrf_callback", severity="high"),
        _finding("cloud_config", "cloud_metadata_ssrf", severity="critical"),
    ]
    chains = build_attack_chains(findings)
    assert len(chains) == 1
    assert chains[0]["chain_id"] == "cloud_takeover_via_ssrf"
    assert chains[0]["severity"] == "critical"
    assert chains[0]["step_count"] == 2


def test_smuggling_plus_cache_chain():
    findings = [
        _finding("request_smuggling", "request_smuggling_desync", severity="high"),
        _finding("cache_deception", "cache_deception_private_cached", severity="high"),
    ]
    chains = build_attack_chains(findings)
    assert [c["chain_id"] for c in chains] == ["mass_poisoning_via_desync"]


def test_multiple_chains_can_fire_together():
    findings = [
        _finding("dom_xss", "dom_xss_execution", severity="high"),
        _finding("session_security", "session_security_weak_id", severity="medium"),
        _finding("subdomain_takeover", "subdomain_takeover", severity="high"),
    ]
    chains = build_attack_chains(findings)
    ids = {c["chain_id"] for c in chains}
    assert ids == {"session_hijack_via_xss", "trusted_domain_abuse_via_takeover"}


def test_empty_findings_no_chains():
    assert build_attack_chains([]) == []


def test_api_docs_plus_unauthenticated_sensitive_endpoint_chain_and_guards():
    """Item 3.2 Rule 1: Exposed API docs + unauthenticated sensitive endpoint chains cleanly with false-chain guards."""
    api_doc = _finding(
        "rule_engine", "openapi-json-exposure", severity="informational", fid="f-api-doc"
    ).model_copy(update={"target_url": "https://lab.test/openapi.json", "auth_context": "unauthenticated"})
    actuator = _finding(
        "rule_engine", "spring-actuator-configprops", severity="high", fid="f-act"
    ).model_copy(update={"target_url": "https://lab.test/actuator/configprops", "auth_context": "unauthenticated"})

    # Positive: both confirmed + same origin + unauthenticated sensitive endpoint
    chains = build_attack_chains([api_doc, actuator])
    assert [c["chain_id"] for c in chains] == ["api_docs_to_unauthenticated_endpoint"]
    assert chains[0]["severity"] == "high"
    assert chains[0]["step_count"] == 2
    assert set(chains[0]["steps"][0]["finding_ids"] + chains[0]["steps"][1]["finding_ids"]) == {"f-api-doc", "f-act"}

    # False-chain guard 1: lone API doc must NEVER self-chain
    assert build_attack_chains([api_doc]) == []

    # False-chain guard 2: API doc + authenticated-only endpoint must NOT chain
    auth_only = actuator.model_copy(update={"auth_context": "authenticated"})
    assert build_attack_chains([api_doc, auth_only]) == []

    # False-chain guard 3: unconfirmed half must NOT chain
    unconf_act = actuator.model_copy(update={"status": FindingStatus.inconclusive, "severity": None})
    assert build_attack_chains([api_doc, unconf_act]) == []


def test_js_secret_plus_admin_panel_chain_and_guards():
    """Item 3.2 Rule 2: JS-bundle secret + exposed admin panel chains cleanly with false-chain guards."""
    js_secret = _finding(
        "secrets_scan", "aws-access-key-id", severity="high", fid="f-js-sec"
    ).model_copy(update={"target_url": "https://lab.test/static/app.js", "auth_context": "unauthenticated"})
    admin_panel = _finding(
        "rule_engine", "admin-login-panel", severity="informational", fid="f-admin"
    ).model_copy(update={"target_url": "https://lab.test/admin/login", "auth_context": "unauthenticated"})

    chains = build_attack_chains([js_secret, admin_panel])
    assert [c["chain_id"] for c in chains] == ["js_secret_to_admin_panel"]
    assert chains[0]["severity"] == "high"
    assert chains[0]["step_count"] == 2

    # False-chain guard 1: non-JS secret (.env) does not fire the JS-bundle-secret rule
    env_secret = js_secret.model_copy(update={"target_url": "https://lab.test/.env"})
    assert build_attack_chains([env_secret, admin_panel]) == []

    # False-chain guard 2: single/unconfirmed ingredient does not chain
    assert build_attack_chains([js_secret]) == []
    assert build_attack_chains([js_secret, admin_panel.model_copy(update={"status": FindingStatus.rejected, "severity": None})]) == []


def test_directory_listing_plus_backup_exposure_chain_and_guards():
    """Item 3.2 Rule 3: Directory listing + exposed backup file chains cleanly with false-chain guards."""
    dir_list = _finding(
        "sensitive_paths", "directory_listing_exposed", severity="medium", fid="f-dir"
    ).model_copy(
        update={
            "reason_code": "directory_listing_exposed",
            "target_url": "https://lab.test/ftp",
            "stable_key": "ftp",
        }
    )
    backup = _finding(
        "sensitive_paths", "sensitive_path_exposed", severity="high", fid="f-bak"
    ).model_copy(
        update={
            "target_url": "https://lab.test/ftp/coupons_2013.md.bak",
            "stable_key": "ftp/coupons_2013.md.bak",
        }
    )

    chains = build_attack_chains([dir_list, backup])
    assert [c["chain_id"] for c in chains] == ["directory_listing_to_backup_exposure"]
    assert chains[0]["severity"] == "high"
    assert chains[0]["step_count"] == 2

    # False-chain guard 1: different origins must NOT chain together
    other_origin_backup = backup.model_copy(update={"target_origin": "https://other.test"})
    assert build_attack_chains([dir_list, other_origin_backup]) == []

    # False-chain guard 2: catch-all rejected/unconfirmed ingredients yield zero chains
    assert build_attack_chains([dir_list.model_copy(update={"status": FindingStatus.rejected, "severity": None}), backup]) == []
    assert build_attack_chains([dir_list]) == []

