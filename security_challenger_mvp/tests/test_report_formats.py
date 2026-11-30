from pathlib import Path
import pytest
from typer.testing import CliRunner
import yaml

from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import PolicyBlock, ScanReport, render_markdown, render_txt, write_markdown, write_txt

runner = CliRunner()


def make_sample_report(storage_dir: Path) -> ScanReport:
    return ScanReport(
        run_id="run-format-test",
        started_at="2026-10-24T12:00:00Z",
        finished_at="2026-10-24T12:00:02Z",
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://lab.test:443/"],
        limitations=["HTTPS only", "Own-fixture tests only"],
        unsupported_checks=[],
        audit_events=[],
        config_summary={
            "storage_directory": str(storage_dir),
            "severity_threshold": "low",
        },
        findings=[
            Finding(
                id="f-xss-1",
                run_id="run-format-test",
                check="xss",
                status=FindingStatus.confirmed,
                severity=Severity.medium,
                confidence=Confidence.high,
                rationale="Inert probe marker reflected unescaped in HTML body context",
                verification_predicate="probe_marker_reflected == True",
                observation_ids=[],
                reason_code="xss_marker_reflected",
                timestamp="2026-10-24T12:00:01Z",
                rule_id="xss_reflected",
                target_origin="https://lab.test:443",
                stable_key="xss_q",
                references=["CWE-79", "OWASP-A03:2021"],
            )
        ],
        observations=[
            Observation(
                id="obs-tech-1",
                run_id="run-format-test",
                check="fingerprint_tech",
                kind="technology_fingerprint",
                evidence={
                    "tag": "informational",
                    "detected_technologies": ["Nginx", "PHP"],
                    "categories": {"web_servers": ["Nginx (nginx/1.18.0)"]},
                },
                timestamp="2026-10-24T12:00:01Z",
            )
        ],
        policy_blocks=[
            PolicyBlock(
                target="https://evil.invalid/",
                reason="out_of_scope",
                message="Blocked by scope policy",
            )
        ],
    )


def test_write_markdown(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    report = make_sample_report(storage_dir)

    dest = storage_dir / "report.md"
    written = write_markdown(report, dest, storage_directory=storage_dir)
    assert written == dest
    content = written.read_text(encoding="utf-8")

    assert "# Security Challenger Assessment Report" in content
    assert "run-format-test" in content
    assert "xss_reflected" in content
    assert "Inert probe marker reflected unescaped" in content
    assert "Discovered Technologies (Informational)" in content
    assert "Nginx" in content
    assert "Mandatory Audit Limitations" in content

    # Traversal test
    traversal_path = tmp_path / "outside.md"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_markdown(report, traversal_path, storage_directory=storage_dir)


def test_write_txt(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    report = make_sample_report(storage_dir)

    dest = storage_dir / "report.txt"
    written = write_txt(report, dest, storage_directory=storage_dir)
    assert written == dest
    content = written.read_text(encoding="utf-8")

    assert "SECURITY CHALLENGER ASSESSMENT REPORT" in content
    assert "Run ID:          run-format-test" in content
    assert "[CONFIRMED] [MEDIUM] xss / xss_reflected" in content
    assert "DISCOVERED TECHNOLOGIES (INFORMATIONAL):" in content
    assert "Nginx" in content
    assert "MANDATORY LIMITATIONS:" in content

    # Traversal test
    traversal_path = tmp_path / "outside.txt"
    with pytest.raises(ValueError, match="Directory traversal rejected"):
        write_txt(report, traversal_path, storage_directory=storage_dir)


def test_cli_formats_markdown_and_txt(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    cfg_data = {
        "authorization": {"acknowledged": True},
        "scope": {
            "allowed_hosts": ["lab.test"],
            "allowed_schemes": ["https"],
            "allowed_ports_by_scheme": {"https": [8443]},
        },
        "lab": {
            "enabled": True,
            "allow_loopback": True,
            "allowed_hosts": ["lab.test"],
            "allowed_ports_by_scheme": {"https": [8443]},
        },
        "limits": {"timeout_seconds": 1.0},
        "checks": {
            "headers": {"enabled": False},
            "cookies": {"enabled": False},
            "cors": {"enabled": False},
            "tls_certificate": {"enabled": False},
            "open_redirect": {"enabled": False},
        },
        "storage": {
            "directory": str(storage_dir),
            "database": str(storage_dir / "scans.sqlite3"),
        },
        "reporting": {
            "severity_threshold": "low",
            "formats": ["json"],
        },
        "targets": ["https://lab.test:8443/"],
    }
    p = tmp_path / "cfg.yaml"
    p.write_text(yaml.dump(cfg_data), encoding="utf-8")

    from challenger.net.resolver import SystemResolver

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(SystemResolver, "resolve", lambda self, host, port: ["127.0.0.1"])
        res = runner.invoke(app, ["scan", str(p), "--format", "markdown,txt"])

    md_files = list(storage_dir.glob("scan-*.md"))
    txt_files = list(storage_dir.glob("scan-*.txt"))
    assert len(md_files) == 1
    assert len(txt_files) == 1
    assert "# Security Challenger Assessment Report" in md_files[0].read_text(encoding="utf-8")
    assert "SECURITY CHALLENGER ASSESSMENT REPORT" in txt_files[0].read_text(encoding="utf-8")


def test_auth_context_rendered_across_formats_and_storage(tmp_path):
    from pypdf import PdfReader
    from challenger.report import render_html, write_pdf
    from challenger.storage import Storage

    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir)
    report.findings[0] = report.findings[0].model_copy(update={"auth_context": "cross_account"})

    html = render_html(report)
    md = render_markdown(report)
    txt = render_txt(report)
    assert "cross_account" in html
    assert "cross_account" in md
    assert "cross_account" in txt

    pdf_path = write_pdf(report, storage_dir / "out.pdf", storage_directory=storage_dir)
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages)
    assert "cross_account" in pdf_text

    db = Storage(storage_dir / "scans.sqlite3", storage_directory=storage_dir)
    db.save_report(report)
    stored_findings = db.get_findings(report.run_id)
    assert stored_findings[0]["auth_context"] == "cross_account"


def test_attack_chains_and_enrichment_rendered_across_formats_and_storage(tmp_path):
    from pypdf import PdfReader
    from challenger.report import _report_kill_chain, render_html, write_pdf
    from challenger.storage import Storage

    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir)
    report.kill_chain = {
        "max_phase": "exploitation_confirmation",
        "phases": {},
        "attack_chains": [
            {
                "chain_id": "session_hijack_via_xss",
                "name": "Session Hijacking via XSS + Weak Session IDs",
                "severity": "high",
                "narrative": "XSS plus predictable session IDs enables full account impersonation.",
                "step_count": 2,
                "steps": [
                    {"step": "xss_execution", "finding_ids": ["f-xss-1"], "rule_ids": ["xss_reflected"]},
                    {"step": "weak_session_ids", "finding_ids": ["f-sess-1"], "rule_ids": ["session_security_weak_id"]},
                ],
            }
        ],
    }
    report.enrichment = {
        "generated_at": "2026-11-30T00:00:00Z",
        "offline": True,
        "sources": {"nvd": "cache", "kev": "cache"},
        "tech_exposures": [
            {
                "tech_name": "Nginx",
                "version": "1.18.0",
                "cpe": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
                "match_method": "cpe",
                "cves": [
                    {
                        "cve_id": "CVE-2021-23017",
                        "cvss_score": 7.7,
                        "cvss_severity": "HIGH",
                        "in_kev": True,
                        "epss_score": 0.85,
                    }
                ],
            }
        ],
        "finding_enrichments": [
            {
                "finding_fingerprint": "fp-xss",
                "rule_id": "xss_reflected",
                "cwe_ids": ["CWE-79"],
                "related_cves": [],
                "max_cvss": 7.7,
                "max_epss": 0.85,
                "in_kev": True,
                "priority": "P1",
                "sla_hours": 24,
                "compliance": {"OWASP-A03:2021": ["ASVS-V5"]},
            }
        ],
        "kev_hits": ["CVE-2021-23017"],
        "notes": [],
    }

    kc = _report_kill_chain(report)
    assert len(kc["attack_chains"]) == 1
    assert kc["attack_chains"][0]["chain_id"] == "session_hijack_via_xss"

    for rendered in (render_html(report), render_markdown(report), render_txt(report)):
        assert "Session Hijacking via XSS + Weak Session IDs" in rendered
        assert "CVE-2021-23017" in rendered
        assert "not verified findings" in rendered.lower()

    pdf_path = write_pdf(report, storage_dir / "chains_intel.pdf", storage_directory=storage_dir)
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages)
    assert "Session Hijacking via XSS" in pdf_text
    assert "CVE-2021-23017" in pdf_text
    assert "not verified findings" in pdf_text.lower()

    db = Storage(storage_dir / "scans.sqlite3", storage_directory=storage_dir)
    db.save_report(report)
    loaded = db.get_run(report.run_id)
    assert loaded["kill_chain"]["attack_chains"][0]["chain_id"] == "session_hijack_via_xss"
    assert loaded["enrichment"]["kev_hits"] == ["CVE-2021-23017"]

