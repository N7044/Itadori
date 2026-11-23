"""Tests for the central check registry and generic verify-command dispatch."""
from datetime import datetime, timezone

from typer.testing import CliRunner

from challenger.checks.base import CheckResult
from challenger.checks import registry
from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.storage import Storage
from challenger.report import ScanReport

runner = CliRunner()


def test_registry_covers_all_runner_checks():
    # Spot-check a representative sample across all kill-chain phases
    for name in (
        "headers", "cookies", "cors", "open_redirect", "tls_certificate",
        "ssrf", "xss", "sqli", "ssti", "lfi", "crlf_injection", "jwt_security",
        "nosqli", "host_header_injection", "xxe", "cmdi", "xpath_injection",
        "csrf", "idor", "session_security", "websocket_injection",
        "fingerprint_tech", "sensitive_paths", "http_methods", "waf_fingerprint",
        "js_dependency_scan", "dns_email_security", "subdomain_takeover",
        "dependency_audit", "request_smuggling", "race_condition",
        "cache_deception", "reset_poisoning", "dom_xss", "multi_account_idor",
        "cloud_config", "llm_security", "port_scan", "jwt_analysis",
        "graphql_introspection", "cache_poisoning_headers", "rule_engine",
        "secrets_scan", "prober_enrichment",
    ):
        cls = registry.load_check_class(name)
        assert cls is not None, f"registry missing loadable class for {name}"
        assert getattr(cls, "name", None) == name or name in (
            "secrets_scan", "prober_enrichment", "rule_engine",
        ), f"class name mismatch for {name}"
        assert registry.config_attr_for(name), f"no config attr for {name}"


def test_registry_unknown_check_returns_none():
    assert registry.load_check_class("not_a_real_check") is None
    assert registry.config_attr_for("not_a_real_check") is None


def test_registry_config_attrs_exist_on_checks_config():
    from challenger.config import ChecksConfig
    cfg = ChecksConfig()
    for name in registry.available_checks():
        attr = registry.config_attr_for(name)
        assert hasattr(cfg, attr), f"ChecksConfig has no attribute '{attr}' for check '{name}'"


def _make_report(findings, target_origin):
    now_iso = datetime.now(timezone.utc).isoformat()
    return ScanReport(
        run_id="run-registry-test",
        started_at=now_iso,
        finished_at=now_iso,
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=[target_origin],
        observations=[],
        findings=findings,
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=["Testing limitation"],
        config_summary={"storage_directory": "./data"},
    )


class _FakeReproCheck:
    """Fake check that always reproduces its finding — used to prove the
    verify command dispatches generically through the registry."""

    name = "fake_registry_check"
    required = False

    def run(self, ctx):
        return CheckResult(
            findings=[
                Finding(
                    id=f"{ctx.run_id}-fake-1",
                    run_id=ctx.run_id,
                    check="fake_registry_check",
                    rule_id="fake_rule",
                    status=FindingStatus.confirmed,
                    severity=Severity.high,
                    confidence=Confidence.high,
                    rationale="Fake check reproduced the condition.",
                    verification_predicate="true",
                    observation_ids=[],
                    reason_code="fake_reason",
                    timestamp=ctx.current_iso_timestamp,
                    target_origin=ctx.target.origin,
                    stable_key="fake_stable",
                )
            ]
        )


def test_verify_dispatches_any_registered_check(tmp_path, monkeypatch):
    monkeypatch.setitem(
        registry._REGISTRY,
        "fake_registry_check",
        ("tests.test_check_registry", "_FakeReproCheck", "headers"),
    )
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=storage_dir)

    origin = "https://example.com:443"
    f = Finding(
        id="f-registry-dispatch",
        run_id="run-1",
        check="fake_registry_check",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Fake finding stored in DB",
        verification_predicate="true",
        observation_ids=[],
        reason_code="fake_reason",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="fake_rule",
        target_origin=origin,
        stable_key="fake_stable",
    )
    storage.save_report(_make_report([f], origin))

    # The fake check needs no network; the initial GET failing is fine
    # (verify warns and proceeds for non-headers/cookies checks).
    res = runner.invoke(app, ["verify", "f-registry-dispatch", "-d", str(db_path)])
    assert res.exit_code == 1, res.output
    assert "CONFIRMED" in res.output
    assert "Unknown check" not in res.output


def test_verify_unknown_check_name_exits_1(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=storage_dir)

    origin = "https://example.com:443"
    f = Finding(
        id="f-unknown-check",
        run_id="run-1",
        check="definitely_not_a_check",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Finding from an unknown check",
        verification_predicate="true",
        observation_ids=[],
        reason_code="x",
        timestamp="2026-10-20T00:00:00Z",
        rule_id="x",
        target_origin=origin,
        stable_key="x",
    )
    storage.save_report(_make_report([f], origin))

    res = runner.invoke(app, ["verify", "f-unknown-check", "-d", str(db_path)])
    assert res.exit_code == 1
    assert "Unknown check" in res.output
