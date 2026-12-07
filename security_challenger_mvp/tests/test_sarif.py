"""Verification tests for the SARIF 2.1.0 report writer."""
from datetime import datetime, timezone
import json

import pytest

from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.report import ScanReport, render_sarif, write_sarif


def _finding(
    fid: str,
    status: FindingStatus,
    severity: Severity | None,
    rule_id: str = "content_security_policy",
    fingerprint: str | None = None,
) -> Finding:
    return Finding(
        id=fid,
        run_id="run-sarif",
        check="headers",
        status=status,
        severity=severity,
        confidence=Confidence.high,
        rationale=f"Rationale for {fid}",
        verification_predicate="true",
        observation_ids=[],
        reason_code="test_reason",
        timestamp="2026-10-22T00:00:00Z",
        rule_id=rule_id,
        target_origin="https://example.com:443",
        stable_key=f"sk-{fid}",
        fingerprint=fingerprint,
    )


def _report(findings: list[Finding]) -> ScanReport:
    now_iso = datetime.now(timezone.utc).isoformat()
    return ScanReport(
        run_id="run-sarif",
        started_at=now_iso,
        finished_at=now_iso,
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://example.com:443"],
        observations=[],
        findings=findings,
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=["Testing limitation"],
        config_summary={"storage_directory": "./data"},
    )


def test_sarif_document_structure():
    sarif = render_sarif(_report([]))
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "SecurityChallenger"
    assert driver["version"] == "0.1.0"
    assert isinstance(driver["rules"], list) and len(driver["rules"]) > 0


def test_sarif_only_confirmed_findings_become_results():
    findings = [
        _finding("f-conf", FindingStatus.confirmed, Severity.high),
        _finding("f-rej", FindingStatus.rejected, None),
        _finding("f-inc", FindingStatus.inconclusive, None),
        _finding("f-err", FindingStatus.error, None),
    ]
    sarif = render_sarif(_report(findings))
    run = sarif["runs"][0]
    assert len(run["results"]) == 1
    assert run["results"][0]["properties"]["finding_id"] == "f-conf"
    props = run["properties"]
    assert props["inconclusive_count"] == 1
    assert props["error_count"] == 1
    assert props["inconclusive_findings"][0]["id"] == "f-inc"
    assert props["error_findings"][0]["id"] == "f-err"


def test_sarif_severity_level_mapping():
    findings = [
        _finding("f-crit", FindingStatus.confirmed, Severity.critical),
        _finding("f-high", FindingStatus.confirmed, Severity.high),
        _finding("f-med", FindingStatus.confirmed, Severity.medium),
        _finding("f-low", FindingStatus.confirmed, Severity.low),
    ]
    sarif = render_sarif(_report(findings))
    levels = {r["properties"]["finding_id"]: r["level"] for r in sarif["runs"][0]["results"]}
    assert levels["f-crit"] == "error"
    assert levels["f-high"] == "error"
    assert levels["f-med"] == "warning"
    assert levels["f-low"] == "note"


def test_sarif_fingerprint_and_location():
    f = _finding("f-fp", FindingStatus.confirmed, Severity.high, fingerprint="deadbeef" * 8)
    sarif = render_sarif(_report([f]))
    result = sarif["runs"][0]["results"][0]
    assert result["partialFingerprints"]["primary"] == "deadbeef" * 8
    loc = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc == "https://example.com:443"


def test_sarif_custom_rule_ids_are_declared():
    f = _finding("f-custom", FindingStatus.confirmed, Severity.medium, rule_id="my_custom_rule_xyz")
    sarif = render_sarif(_report([f]))
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert "my_custom_rule_xyz" in rule_ids


def test_write_sarif_roundtrip(tmp_path):
    report = _report([_finding("f-1", FindingStatus.confirmed, Severity.high)])
    dest = tmp_path / "scan-run-sarif.sarif"
    write_sarif(report, dest, storage_directory=tmp_path)
    loaded = json.loads(dest.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"
    assert len(loaded["runs"][0]["results"]) == 1


def test_write_sarif_rejects_path_outside_storage(tmp_path):
    report = _report([])
    outside = tmp_path.parent / "evil.sarif"
    with pytest.raises(ValueError, match="traversal"):
        write_sarif(report, outside, storage_directory=tmp_path)


def test_write_sarif_rejects_storage_dir_itself(tmp_path):
    report = _report([])
    with pytest.raises(ValueError, match="traversal"):
        write_sarif(report, tmp_path, storage_directory=tmp_path)


def test_sarif_includes_auth_context_property():
    f = _finding("f-auth", FindingStatus.confirmed, Severity.high).model_copy(
        update={"auth_context": "unauthenticated"}
    )
    sarif = render_sarif(_report([f]))
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["auth_context"] == "unauthenticated"


def test_sarif_includes_attack_chains_and_enrichment_properties():
    report = _report([_finding("f-chain", FindingStatus.confirmed, Severity.high)])
    report.kill_chain = {
        "max_phase": "exploitation_confirmation",
        "phases": {},
        "attack_chains": [
            {
                "chain_id": "mass_poisoning_via_desync",
                "name": "Mass User Poisoning",
                "severity": "high",
                "narrative": "Smuggling plus cache weakness",
                "step_count": 1,
                "steps": [{"step": "desync", "finding_ids": ["f-chain"], "rule_ids": ["content_security_policy"]}],
            }
        ],
    }
    report.enrichment = {
        "generated_at": "2026-11-30T00:00:00Z",
        "offline": True,
        "sources": {"nvd": "cache"},
        "tech_exposures": [],
        "finding_enrichments": [],
        "kev_hits": ["CVE-2021-23017"],
        "notes": [],
    }
    sarif = render_sarif(report)
    run_props = sarif["runs"][0]["properties"]
    assert run_props["attack_chains"][0]["chain_id"] == "mass_poisoning_via_desync"
    assert run_props["intelligence_enrichment"]["kev_hits"] == ["CVE-2021-23017"]
    assert run_props["intelligence_enrichment"]["advisory_only"] is True
    assert sarif["runs"][0]["results"][0]["properties"]["attack_chain_ids"] == ["mass_poisoning_via_desync"]
