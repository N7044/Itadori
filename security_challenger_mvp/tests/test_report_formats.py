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


def test_exploitable_by_anyone_and_known_vuln_candidates_sections_never_mixed(tmp_path):
    """Item 3.1: Derived exploitable_by_anyone flag and separated top report sections across HTML, PDF, MD, SARIF."""
    from pypdf import PdfReader
    from challenger.fingerprint import fingerprint as compute_fp
    from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
    from challenger.report import (
        is_exploitable_by_anyone,
        render_html,
        render_sarif,
        write_pdf,
    )

    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir)

    f_unauth_high = Finding(
        id="f-unauth-high",
        run_id=report.run_id,
        check="sqli",
        rule_id="sqli_error_based",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="PUBLIC_UNAUTH_SQLI error confirmed on /rest/products",
        verification_predicate="db_error == True",
        reason_code="sqli_error",
        observation_ids=[],
        target_origin="https://lab.test:443",
        target_url="https://lab.test/rest/products",
        stable_key="q",
        auth_context="unauthenticated",
        timestamp="2026-10-24T12:00:01Z",
    )
    f_auth_crit = Finding(
        id="f-auth-crit",
        run_id=report.run_id,
        check="multi_account_idor",
        rule_id="multi_account_idor",
        status=FindingStatus.confirmed,
        severity=Severity.critical,
        confidence=Confidence.high,
        rationale="AUTH_ONLY_IDOR cross-account access",
        verification_predicate="cross_account == True",
        reason_code="cross_account_object_access",
        observation_ids=[],
        target_origin="https://lab.test:443",
        target_url="https://lab.test/api/orders/1",
        stable_key="/api/orders/1",
        auth_context="cross_account",
        timestamp="2026-10-24T12:00:01Z",
    )
    f_timing_unverified = Finding(
        id="f-timing-raw",
        run_id=report.run_id,
        check="cmdi",
        rule_id="cmdi_time_based",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.medium,
        rationale="TIMING_ONLY_UNVERIFIED delay on /ping",
        verification_predicate="delay == True",
        reason_code="cmdi_time_differential",
        observation_ids=[],
        target_origin="https://lab.test:443",
        target_url="https://lab.test/ping",
        stable_key="host",
        auth_context="unauthenticated",
        timestamp="2026-10-24T12:00:01Z",
    )
    f_timing_reverified = Finding(
        id="f-timing-ok",
        run_id=report.run_id,
        check="request_smuggling",
        rule_id="request_smuggling_desync",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="TIMING_SERIAL_REVERIFIED CONFIRMED by serial timing re-verification: differential reproduced.",
        verification_predicate="desync == True",
        reason_code="desync_timing_differential",
        observation_ids=[],
        target_origin="https://lab.test:443",
        target_url="https://lab.test/",
        stable_key="desync",
        auth_context="unauthenticated",
        timestamp="2026-10-24T12:00:01Z",
    )
    f_medium = Finding(
        id="f-unauth-med",
        run_id=report.run_id,
        check="headers",
        rule_id="content_security_policy",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="UNAUTH_MEDIUM_CSP missing",
        verification_predicate="csp == False",
        reason_code="missing_csp",
        observation_ids=[],
        target_origin="https://lab.test:443",
        target_url="https://lab.test/",
        stable_key="csp",
        auth_context="unauthenticated",
        timestamp="2026-10-24T12:00:01Z",
    )
    f_cand_cve = Finding(
        id="f-cand-cve",
        run_id=report.run_id,
        check="fingerprint_tech",
        rule_id="known_vulnerable_version_candidate",
        status=FindingStatus.candidate,
        severity=None,
        confidence=Confidence.medium,
        rationale="CANDIDATE_NGINX_CVE CVE-2021-23017 inferred; could be backported or spoofed.",
        verification_predicate="cpe_version_exact == True",
        reason_code="known_vulnerable_version_candidate",
        observation_ids=[],
        target_origin="https://lab.test:443",
        target_url="https://lab.test/",
        stable_key="cpe:nginx:1.18.0",
        auth_context="unauthenticated",
        timestamp="2026-10-24T12:00:01Z",
    )

    # Derived flag check & fingerprint independence
    fp_before = compute_fp(f_unauth_high)
    assert is_exploitable_by_anyone(f_unauth_high) is True
    assert is_exploitable_by_anyone(f_auth_crit) is False
    assert is_exploitable_by_anyone(f_timing_unverified) is False
    assert is_exploitable_by_anyone(f_timing_reverified) is True
    assert is_exploitable_by_anyone(f_medium) is False
    assert is_exploitable_by_anyone(f_cand_cve) is False
    assert compute_fp(f_unauth_high) == fp_before
    assert not hasattr(f_unauth_high, "exploitable_by_anyone") or "exploitable_by_anyone" not in f_unauth_high.model_fields

    report.findings = [f_unauth_high, f_auth_crit, f_timing_unverified, f_timing_reverified, f_medium, f_cand_cve]

    # Top sections check in HTML and Markdown
    html_out = render_html(report)
    md_out = render_markdown(report)
    txt_out = render_txt(report)
    for out, detail_marker in (
        (html_out, "<h2>Findings by Status</h2>"),
        (md_out, "## Findings Detail"),
        (txt_out, "DETAILED FINDINGS:"),
    ):
        idx_exp = out.find("Exploitable by Anyone")
        idx_cand = out.find("Known-vulnerable components (unverified)")
        idx_det = out.find(detail_marker)
        assert idx_exp != -1 and idx_cand != -1 and idx_det != -1
        assert idx_exp < idx_cand < idx_det

        exp_slice = out[idx_exp:idx_cand]
        cand_slice = out[idx_cand:idx_det]
        assert "PUBLIC_UNAUTH_SQLI" in exp_slice
        assert "TIMING_SERIAL_REVERIFIED" in exp_slice
        assert "AUTH_ONLY_IDOR" not in exp_slice
        assert "TIMING_ONLY_UNVERIFIED" not in exp_slice
        assert "UNAUTH_MEDIUM_CSP" not in exp_slice
        assert "CANDIDATE_NGINX_CVE" not in exp_slice
        assert "CANDIDATE_NGINX_CVE" in cand_slice
        assert "PUBLIC_UNAUTH_SQLI" not in cand_slice

    # PDF check
    pdf_path = write_pdf(report, storage_dir / "exploitable.pdf", storage_directory=storage_dir)
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages)
    assert "Exploitable by Anyone" in pdf_text
    assert "Known-vulnerable components (unverified)" in pdf_text
    idx_exp_p = pdf_text.find("Exploitable by Anyone")
    idx_cand_p = pdf_text.find("Known-vulnerable components (unverified)")
    assert "PUBLIC_UNAUTH_SQLI" in pdf_text[idx_exp_p:idx_cand_p]
    assert "CANDIDATE_NGINX_CVE" not in pdf_text[idx_exp_p:idx_cand_p]

    # SARIF derived property check
    sarif = render_sarif(report)
    sarif_by_id = {r["properties"]["finding_id"]: r["properties"]["exploitable_by_anyone"] for r in sarif["runs"][0]["results"]}
    assert sarif_by_id["f-unauth-high"] is True
    assert sarif_by_id["f-auth-crit"] is False
    assert sarif_by_id["f-timing-raw"] is False
    assert sarif_by_id["f-timing-ok"] is True
    assert sarif_by_id["f-unauth-med"] is False


def test_new_chain_rules_render_in_all_report_formats(tmp_path):
    """Item 3.2: New chain rules derived via build_attack_chains render in HTML, PDF, MD, TXT, and SARIF."""
    from pypdf import PdfReader
    from challenger.models import Confidence, Finding, FindingStatus, Severity
    from challenger.report import render_html, render_sarif, write_pdf

    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    report = make_sample_report(storage_dir)
    report.kill_chain = {}  # trigger _report_kill_chain -> build_attack_chains fallback
    report.findings = [
        Finding(
            id="f-dir-1",
            run_id=report.run_id,
            check="sensitive_paths",
            rule_id="directory_listing_exposed",
            status=FindingStatus.confirmed,
            severity=Severity.medium,
            confidence=Confidence.high,
            rationale="Directory listing at ftp",
            reason_code="directory_listing_exposed",
            verification_predicate="dir == True",
            observation_ids=[],
            target_origin="https://lab.test:443",
            target_url="https://lab.test/ftp",
            stable_key="ftp",
            auth_context="unauthenticated",
            timestamp="2026-10-24T12:00:01Z",
        ),
        Finding(
            id="f-bak-1",
            run_id=report.run_id,
            check="sensitive_paths",
            rule_id="sensitive_path_exposed",
            status=FindingStatus.confirmed,
            severity=Severity.high,
            confidence=Confidence.high,
            rationale="Backup exposed",
            reason_code="path_exposed",
            verification_predicate="bak == True",
            observation_ids=[],
            target_origin="https://lab.test:443",
            target_url="https://lab.test/ftp/coupons_2013.md.bak",
            stable_key="ftp/coupons_2013.md.bak",
            auth_context="unauthenticated",
            timestamp="2026-10-24T12:00:01Z",
        ),
    ]

    for rendered in (render_html(report), render_markdown(report), render_txt(report)):
        assert "Directory Listing + Exposed Backup File" in rendered

    pdf_path = write_pdf(report, storage_dir / "new_chain.pdf", storage_directory=storage_dir)
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(str(pdf_path)).pages)
    assert "Directory Listing + Exposed Backup File" in pdf_text

    sarif = render_sarif(report)
    assert [c["chain_id"] for c in sarif["runs"][0]["properties"]["attack_chains"]] == [
        "directory_listing_to_backup_exposure"
    ]



