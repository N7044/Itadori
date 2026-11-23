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
