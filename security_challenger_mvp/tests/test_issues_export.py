"""Tests for issue-tracker export (mock-tested; no live API calls)."""
from datetime import datetime, timezone
import json

from typer.testing import CliRunner

from challenger.analysis import issues_export
from challenger.cli import app
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.report import ScanReport
from challenger.storage import Storage

runner = CliRunner()


def _finding(fid: str, status: FindingStatus = FindingStatus.confirmed) -> Finding:
    return Finding(
        id=fid,
        run_id="run-export",
        check="xss",
        status=status,
        severity=Severity.high if status == FindingStatus.confirmed else None,
        confidence=Confidence.high,
        rationale=f"Reflected XSS proven at /search for {fid}",
        verification_predicate="payload_executed == True",
        observation_ids=["obs-1"],
        reason_code="reflected_xss",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="xss_reflected",
        target_origin="https://example.com:443",
        stable_key=f"sk-{fid}",
        references=["CWE-79"],
    )


def _report(findings) -> ScanReport:
    now_iso = datetime.now(timezone.utc).isoformat()
    return ScanReport(
        run_id="run-export",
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


def test_issue_title_contains_severity_check_rationale():
    title = issues_export.build_issue_title(_finding("f1").model_dump())
    assert title.startswith("[HIGH] xss:")
    assert "Reflected XSS" in title


def test_issue_body_has_evidence_trail():
    f = _finding("f2").model_dump()
    f["fingerprint"] = "abc123"
    body = issues_export.build_issue_body(f)
    assert "Verification predicate" in body
    assert "payload_executed == True" in body
    assert "abc123" in body
    assert "CWE-79" in body
    assert "challenger verify abc123" in body


def test_export_issues_posts_per_finding():
    calls = []

    def fake_post(url, headers, body):
        calls.append((url, headers, json.loads(body)))
        return 201, json.dumps({"html_url": "https://tracker.local/issues/1"})

    findings = [_finding("f-a").model_dump(), _finding("f-b").model_dump()]
    results = issues_export.export_issues(
        findings, "octo/repo", "tok123", labels=["security"], post=fake_post
    )
    assert len(calls) == 2
    assert calls[0][0] == "https://api.github.com/repos/octo/repo/issues"
    assert calls[0][1]["Authorization"] == "Bearer tok123"
    assert calls[0][2]["labels"] == ["security"]
    assert all(r["ok"] for r in results)
    assert results[0]["issue_url"] == "https://tracker.local/issues/1"


def test_export_issues_failure_does_not_abort_batch():
    def flaky_post(url, headers, body):
        if b"f-ok" in body:
            return 201, "{}"
        return 500, "boom"

    findings = [_finding("f-ok").model_dump(), _finding("f-bad").model_dump()]
    results = issues_export.export_issues(findings, "octo/repo", "t", post=flaky_post)
    assert results[0]["ok"] is True
    assert results[1]["ok"] is False
    assert "HTTP 500" in results[1]["detail"]


def test_export_issues_network_exception_recorded():
    def boom(url, headers, body):
        raise ConnectionError("no route")

    results = issues_export.export_issues(
        [_finding("f-x").model_dump()], "octo/repo", "t", post=boom
    )
    assert results[0]["ok"] is False
    assert "ConnectionError" in results[0]["detail"]


def _seed_db(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=storage_dir)
    storage.save_report(_report([_finding("f-1"), _finding("f-2"),
                                 _finding("f-3", FindingStatus.rejected)]))
    return db_path


def test_cli_export_issues_dry_run(tmp_path):
    db_path = _seed_db(tmp_path)
    res = runner.invoke(
        app, ["export-issues", "run-export", "--repo", "octo/repo",
              "--dry-run", "-d", str(db_path)]
    )
    assert res.exit_code == 0
    assert "DRY RUN: 2 issue(s)" in res.output  # rejected finding excluded
    assert "TITLE:" in res.output


def test_cli_export_issues_missing_token_exits_1(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    db_path = _seed_db(tmp_path)
    res = runner.invoke(
        app, ["export-issues", "run-export", "--repo", "octo/repo", "-d", str(db_path)]
    )
    assert res.exit_code == 1
    assert "GITHUB_TOKEN" in res.output


def test_cli_export_issues_happy_path(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "tok-test")
    db_path = _seed_db(tmp_path)

    calls = []

    def fake_post(url, headers, body):
        calls.append(body)
        return 201, json.dumps({"html_url": "https://tracker.local/issues/9"})

    monkeypatch.setattr(issues_export, "_default_post", fake_post)
    res = runner.invoke(
        app, ["export-issues", "run-export", "--repo", "octo/repo",
              "--label", "security", "-d", str(db_path)]
    )
    assert res.exit_code == 0, res.output
    assert "Exported 2/2 issue(s)" in res.output
    assert len(calls) == 2


def test_cli_export_issues_no_confirmed_findings(tmp_path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=storage_dir)
    storage.save_report(_report([_finding("f-r", FindingStatus.rejected)]))
    res = runner.invoke(
        app, ["export-issues", "run-export", "--repo", "octo/repo", "-d", str(db_path)]
    )
    assert res.exit_code == 0
    assert "Nothing to export" in res.output
