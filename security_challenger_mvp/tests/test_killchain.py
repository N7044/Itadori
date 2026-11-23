from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from typer.testing import CliRunner

from challenger.cli import app
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    KillChainConfig,
    ScopeConfig,
    SQLiCheckConfig,
    ToggleCheckConfig,
    load_config,
)
from challenger.killchain import KillChainPhase, phase_for_check
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse, PinnedTransport
from challenger.report import ScanReport, render_html, render_markdown, render_sarif, render_txt
from challenger.runner import run_scan

runner = CliRunner()


def _base_config(*, checks: ChecksConfig | None = None, targets: list[str] | None = None) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=checks or ChecksConfig(),
        targets=targets or ["https://lab.test/"],
    )


def _quiet_checks(**overrides) -> ChecksConfig:
    """ChecksConfig with only explicitly overridden checks enabled."""
    values = {
        "headers": HeaderCheckConfig(enabled=False),
        "cookies": ToggleCheckConfig(enabled=False),
        "cors": ToggleCheckConfig(enabled=False),
        "tls_certificate": ToggleCheckConfig(enabled=False),
        "waf_fingerprint": ToggleCheckConfig(enabled=False),
    }
    values.update(overrides)
    return ChecksConfig(**values)


def _successful_transport() -> MagicMock:
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.request.return_value = NetworkResponse(
        status_code=200,
        headers=[("Server", "nginx")],
        body=b"OK",
        final_url="https://lab.test/",
    )
    return transport_mock


def test_models_autopopulate_kill_chain_phase():
    obs = Observation(
        id="obs-kc-1",
        run_id="run-kc",
        check="fingerprint_tech",
        kind="technology_fingerprint",
        timestamp="2026-10-28T06:00:00Z",
        evidence={"detected_technologies": ["Nginx"]},
    )
    assert obs.kill_chain_phase == KillChainPhase.reconnaissance

    finding = Finding(
        id="find-kc-1",
        run_id="run-kc",
        check="sqli",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="SQL error signature confirmed",
        verification_predicate="sql_error_signature_present == True",
        observation_ids=[],
        timestamp="2026-10-28T06:00:00Z",
        rule_id="sqli_error_based",
        target_origin="https://lab.test",
        stable_key="sqli_id",
    )
    assert finding.kill_chain_phase == KillChainPhase.exploitation_confirmation

    # Unknown/plugin checks default to delivery so they are never silently treated as passive recon.
    assert phase_for_check("custom_plugin_check") == KillChainPhase.delivery


def test_run_scan_executes_checks_in_kill_chain_phase_order():
    config = _base_config(
        checks=_quiet_checks(
            headers=HeaderCheckConfig(enabled=True),
            fingerprint_tech=ToggleCheckConfig(enabled=True),
        )
    )
    transport_mock = _successful_transport()

    report = run_scan(config, transport=transport_mock, run_id="run-kc-order")

    assert report.kill_chain["execution_order"] == ["fingerprint_tech", "headers"]
    assert report.kill_chain["phases"]["reconnaissance"]["checks_run"] == ["fingerprint_tech"]
    assert report.kill_chain["phases"]["delivery"]["checks_run"] == ["headers"]
    assert report.kill_chain["phases"]["exploitation_confirmation"]["checks_run"] == []
    assert report.kill_chain["out_of_scope_phases"] == [
        "installation",
        "command_and_control",
        "actions_on_objectives",
    ]


def test_kill_chain_max_phase_skips_later_phase_checks():
    config = _base_config(
        checks=_quiet_checks(
            headers=HeaderCheckConfig(enabled=True),
            sqli=SQLiCheckConfig(enabled=True),
        ),
        targets=["https://lab.test/?id=1"],
    )
    config = config.model_copy(
        update={"kill_chain": KillChainConfig(max_phase=KillChainPhase.delivery)}
    )
    transport_mock = _successful_transport()

    report = run_scan(config, transport=transport_mock, run_id="run-kc-gate")

    # Only the initial GET is allowed through; the SQLi exploitation-confirmation probe is gated off.
    assert transport_mock.request.call_count == 1
    assert all(f.check != "sqli" for f in report.findings)
    assert report.kill_chain["phases"]["exploitation_confirmation"]["checks_run"] == []
    assert "sqli" in report.kill_chain["phases"]["exploitation_confirmation"]["checks_skipped"]


def test_config_file_and_cli_validate_kill_chain_max_phase(tmp_path: Path):
    cfg_data = {
        "authorization": {"acknowledged": True},
        "scope": {"allowed_hosts": ["lab.test"]},
        "kill_chain": {"max_phase": "delivery"},
        "targets": ["https://lab.test/"],
    }
    cfg_path = tmp_path / "killchain.yaml"
    cfg_path.write_text(yaml.dump(cfg_data), encoding="utf-8")

    loaded = load_config(cfg_path)
    assert loaded.kill_chain.max_phase == KillChainPhase.delivery

    bad = runner.invoke(app, ["scan", str(cfg_path), "--kill-chain-max-phase", "installation"])
    assert bad.exit_code == 2
    assert "Unsupported kill chain phase" in bad.output


def test_reports_surface_kill_chain_phase(tmp_path: Path):
    report = ScanReport(
        run_id="run-kc-report",
        started_at="2026-10-28T06:00:00Z",
        finished_at="2026-10-28T06:00:01Z",
        targets_scanned=["https://lab.test/"],
        observations=[
            Observation(
                id="obs-kc-report",
                run_id="run-kc-report",
                check="fingerprint_tech",
                kind="technology_fingerprint",
                timestamp="2026-10-28T06:00:00Z",
                evidence={"detected_technologies": ["Nginx"]},
            )
        ],
        findings=[
            Finding(
                id="find-kc-report",
                run_id="run-kc-report",
                check="sqli",
                status=FindingStatus.confirmed,
                severity=Severity.high,
                confidence=Confidence.high,
                rationale="SQL error signature confirmed",
                verification_predicate="sql_error_signature_present == True",
                observation_ids=[],
                timestamp="2026-10-28T06:00:00Z",
                rule_id="sqli_error_based",
                target_origin="https://lab.test",
                stable_key="sqli_id",
            )
        ],
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=[],
        config_summary={"storage_directory": str(tmp_path)},
    )

    as_json = report.model_dump(mode="json")
    assert as_json["findings"][0]["kill_chain_phase"] == "exploitation_confirmation"
    assert as_json["observations"][0]["kill_chain_phase"] == "reconnaissance"

    md = render_markdown(report)
    assert "Kill Chain" in md
    assert "exploitation_confirmation" in md
    assert "reconnaissance" in md

    txt = render_txt(report)
    assert "KILL CHAIN" in txt
    assert "Phase:" in txt
    assert "exploitation_confirmation" in txt

    html = render_html(report)
    assert "Kill Chain" in html
    assert "exploitation_confirmation" in html

    sarif = render_sarif(report)
    assert sarif["runs"][0]["results"][0]["properties"]["kill_chain_phase"] == "exploitation_confirmation"
