"""C1 tests: check coverage categorization and setup hints across runner, formats, and UI."""

from __future__ import annotations

import json
from pathlib import Path

from unittest.mock import MagicMock

from challenger.audit import AuditLog
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    CloudConfigConfig,
    HeaderCheckConfig,
    IASTCorrelationConfig,
    KillChainConfig,
    MultiAccountIDORConfig,
    PortScanConfig,
    RaceConditionConfig,
    ScopeConfig,
    SSRFCheckConfig,
    ToggleCheckConfig,
    XSSCheckConfig,
)
from challenger.killchain import KillChainPhase
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport
from challenger.report import (
    ScanReport,
    render_html,
    render_markdown,
    render_sarif,
    render_txt,
    write_json,
    write_pdf,
)
from challenger.runner import run_scan
from challenger.storage import Storage


class _StubHTTPClient:
    def __init__(self):
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, url: str, headers=None, body=None, timeout=10.0, **kw):
        self.calls.append((method, url))
        if "callback" in url:
            return 200, [], b"ok"
        return 200, [("Content-Type", "text/html")], b"<html><body>clean</body></html>"


def _make_config(tmp_path: Path, *, remote_ssrf: bool = True) -> AppConfig:
    host = "app.example" if remote_ssrf else "localhost"
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=[host],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        kill_chain=KillChainConfig(max_phase=KillChainPhase.exploitation_confirmation),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            xss=XSSCheckConfig(enabled=True, parameters=["q"]),
            ssrf=SSRFCheckConfig(enabled=True, parameters=["url"], oob_public_base_url=None),
            race_condition=RaceConditionConfig(enabled=True, path=None),
            multi_account_idor=MultiAccountIDORConfig(enabled=True, path=None),
            iast_correlation=IASTCorrelationConfig(enabled=True),
            cloud_config=CloudConfigConfig(enabled=True, enumerate_buckets=False, probe_metadata=False),
            port_scan=PortScanConfig(enabled=True, ports=[443]),
        ),
        storage={"directory": str(tmp_path), "database": str(tmp_path / "scans.sqlite3")},
        targets=[f"https://{host}/?q=hello"],
    )


def test_check_coverage_classifies_all_five_states_and_setup_hints(monkeypatch, tmp_path: Path):
    from challenger.check_coverage import build_check_coverage
    from challenger.config import SQLiCheckConfig

    monkeypatch.delenv("CHALLENGER_IAST_KEY", raising=False)
    cfg = _make_config(tmp_path)
    cfg = cfg.model_copy(update={"checks": cfg.checks.model_copy(update={"sqli": SQLiCheckConfig(enabled=True)})})
    findings = [
        Finding(
            id="f-hdr",
            run_id="r1",
            check="headers",
            status=FindingStatus.confirmed,
            severity=Severity.low,
            confidence=Confidence.high,
            rationale="Missing CSP",
            verification_predicate="csp == present",
            reason_code="missing_header",
            timestamp="2026-12-01T00:00:00Z",
            rule_id="missing_csp",
            target_origin="https://app.example:443",
        ),
        Finding(
            id="f-xss",
            run_id="r1",
            check="xss",
            status=FindingStatus.rejected,
            severity=None,
            confidence=Confidence.high,
            rationale="Not reflected",
            verification_predicate="reflected == True",
            reason_code="no_reflection",
            timestamp="2026-12-01T00:00:00Z",
            rule_id="xss_reflected",
            target_origin="https://app.example:443",
        ),
        Finding(
            id="f-ssrf",
            run_id="r1",
            check="ssrf",
            status=FindingStatus.inconclusive,
            severity=None,
            confidence=Confidence.high,
            rationale="Callback unreachable",
            verification_predicate="target_ip_is_loopback == True",
            reason_code="callback_unreachable_from_target",
            timestamp="2026-12-01T00:00:00Z",
            rule_id="ssrf_callback",
            target_origin="https://app.example:443",
        ),
        Finding(
            id="f-race",
            run_id="r1",
            check="race_condition",
            status=FindingStatus.inconclusive,
            severity=None,
            confidence=Confidence.high,
            rationale="No path",
            verification_predicate="endpoint_configured == False",
            reason_code="no_endpoint_configured",
            timestamp="2026-12-01T00:00:00Z",
            rule_id="race_condition_toctou",
            target_origin="https://app.example:443",
        ),
        Finding(
            id="f-bola",
            run_id="r1",
            check="multi_account_idor",
            status=FindingStatus.inconclusive,
            severity=None,
            confidence=Confidence.high,
            rationale="No accounts",
            verification_predicate="accounts_configured == False",
            reason_code="accounts_not_configured",
            timestamp="2026-12-01T00:00:00Z",
            rule_id="bola_cross_account",
            target_origin="https://app.example:443",
        ),
        Finding(
            id="f-ports",
            run_id="r1",
            check="port_scan",
            status=FindingStatus.rejected,
            severity=None,
            confidence=Confidence.high,
            rationale="No non-web ports open",
            verification_predicate="open_ports == 0",
            reason_code="no_open_ports",
            timestamp="2026-12-01T00:00:00Z",
            rule_id="port_exposure",
            target_origin="https://app.example:443",
        ),
    ]

    cov = build_check_coverage(
        cfg,
        executed_checks=[
            "headers",
            "xss",
            "ssrf",
            "race_condition",
            "multi_account_idor",
            "iast_correlation",
            "cloud_config",
            "port_scan",
        ],
        skipped_checks=["sqli"],
        findings=findings,
        observations=[],
        targets_scanned=["https://app.example/?q=hello"],
    )

    by_name = {c["check"]: c for c in cov["checks"]}
    assert by_name["headers"]["status"] == "ran_with_findings"
    assert by_name["xss"]["status"] == "ran_clean"
    assert by_name["cookies"]["status"] == "disabled"
    assert by_name["sqli"]["status"] == "skipped"

    for setup_chk, expected_word in [
        ("ssrf", "oob_public_base_url"),
        ("race_condition", "path"),
        ("multi_account_idor", "account"),
        ("iast_correlation", "iast"),
        ("cloud_config", "enumerate_buckets"),
        ("port_scan", "ports"),
    ]:
        assert by_name[setup_chk]["status"] == "needs_setup", f"{setup_chk} was {by_name[setup_chk]}"
        hint = (by_name[setup_chk].get("setup_hint") or "").lower()
        assert expected_word in hint, f"missing '{expected_word}' in setup_hint for {setup_chk}: {hint}"

    counts = cov["counts"]
    assert counts["ran_with_findings"] >= 1
    assert counts["ran_clean"] >= 1
    assert counts["needs_setup"] == 6
    assert counts["disabled"] >= 1
    assert counts["skipped"] >= 1


def test_runner_and_all_report_formats_include_check_coverage(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("CHALLENGER_IAST_KEY", raising=False)
    cfg = _make_config(tmp_path)
    resolver = FakeResolver({"app.example": ["93.184.216.34"]})
    transport = MagicMock(spec=PinnedTransport)
    transport.resolver = resolver
    transport.audit_log = AuditLog()
    transport.ssl_context_factory = None
    transport.resolve_pinned_ip.return_value = "93.184.216.34"
    transport.request.return_value = NetworkResponse(
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=b"<html><body>clean</body></html>",
        final_url="https://app.example/?q=hello",
    )

    report = run_scan(cfg, transport=transport, run_id="run-c1-cov")
    cov = report.config_summary.get("check_coverage")
    assert cov is not None
    by_name = {c["check"]: c for c in cov["checks"]}
    assert by_name["headers"]["status"] == "ran_with_findings"
    assert by_name["cloud_config"]["status"] == "needs_setup"
    assert by_name["cookies"]["status"] == "disabled"

    # Storage round-trip preserves config_summary.check_coverage for /api/run/<id>
    st = Storage(tmp_path / "scans.sqlite3")
    st.save_report(report)
    loaded = st.get_run("run-c1-cov")
    assert loaded is not None
    assert loaded["config_summary"]["check_coverage"]["counts"] == cov["counts"]

    # JSON
    json_path = write_json(report, tmp_path / "rep.json", storage_directory=tmp_path)
    jdata = json.loads(json_path.read_text(encoding="utf-8"))
    assert jdata["config_summary"]["check_coverage"]["counts"] == cov["counts"]

    # HTML
    html_text = render_html(report)
    assert "Check Coverage" in html_text
    assert "Ran with findings" in html_text
    assert "Needs setup" in html_text
    assert "enumerate_buckets" in html_text

    # SARIF
    sarif = render_sarif(report)
    props = sarif["runs"][0]["properties"]
    assert props["check_coverage"]["counts"] == cov["counts"]

    # Markdown
    md_text = render_markdown(report)
    assert "## Check Coverage" in md_text
    assert "Needs Setup" in md_text
    assert "enumerate_buckets" in md_text

    # TXT
    txt_text = render_txt(report)
    assert "CHECK COVERAGE:" in txt_text
    assert "Needs Setup" in txt_text
    assert "enumerate_buckets" in txt_text

    # PDF
    pdf_path = write_pdf(report, tmp_path / "rep.pdf", storage_directory=tmp_path)
    assert pdf_path.exists() and pdf_path.stat().st_size > 1000


def test_ui_files_wire_check_coverage_rendering():
    repo_root = Path(__file__).resolve().parents[2]
    api_js = (repo_root / "frontend" / "src" / "api.js").read_text(encoding="utf-8")
    report_jsx = (repo_root / "frontend" / "src" / "pages" / "Report.jsx").read_text(encoding="utf-8")
    dashboard_py = (repo_root / "security_challenger_mvp" / "src" / "challenger" / "dashboard.py").read_text(
        encoding="utf-8"
    )

    assert "checkCoverage" in api_js
    assert "checkCoverage" in report_jsx
    assert "Needs setup" in report_jsx
    assert "check_coverage" in dashboard_py
