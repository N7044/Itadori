"""Tests for regression webhook alerting (#15)."""

import json

from typer.testing import CliRunner

from challenger.analysis import notify
from challenger.cli import app
from tests.test_baseline_diff import make_test_report
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.storage import Storage

runner = CliRunner()


def _finding(fid: str, run_id: str, stable_key: str | None = None) -> Finding:
    return Finding(
        id=fid,
        run_id=run_id,
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale=f"Finding {fid}",
        verification_predicate="true",
        observation_ids=[],
        reason_code="test",
        timestamp="2026-10-22T00:00:00Z",
        rule_id="content_security_policy",
        target_origin="https://example.com:443",
        stable_key=stable_key or f"sk-{fid}",
    )


def _diff(new=1, resolved=0, unchanged=0):
    return {
        "new": [
            {"check": "headers", "severity": "high", "rationale": "New issue",
             "fingerprint": "fp1"}
        ] * new,
        "resolved": [
            {"check": "cookies", "severity": "medium", "rationale": "Fixed",
             "fingerprint": "fp2"}
        ] * resolved,
        "unchanged": [
            {"check": "cors", "severity": "low", "rationale": "Same",
             "fingerprint": "fp3"}
        ] * unchanged,
    }


def test_should_alert_policy():
    assert notify.should_alert(_diff(new=1))
    assert not notify.should_alert(_diff(new=0, resolved=2))
    assert notify.should_alert(_diff(new=0, resolved=2), on_resolved=True)


def test_payload_formats():
    diff = _diff(new=1)
    slack = notify.build_webhook_payload(diff, "a", "b", "slack")
    assert set(slack) == {"text"}
    assert "1 new" in slack["text"]

    discord = notify.build_webhook_payload(diff, "a", "b", "discord")
    assert set(discord) == {"content"}

    generic = notify.build_webhook_payload(diff, "a", "b", "generic")
    assert generic["event"] == "scan_regression"
    assert generic["summary"] == {"new": 1, "resolved": 0, "unchanged": 0}
    assert generic["new_findings"][0]["fingerprint"] == "fp1"


def test_detect_format():
    assert notify.detect_format("https://hooks.slack.com/services/x") == "slack"
    assert notify.detect_format("https://discord.com/api/webhooks/x") == "discord"
    assert notify.detect_format("https://example.com/hook") == "generic"


def test_post_webhook_success_and_failure():
    ok, detail = notify.post_webhook(
        "https://example.com/hook", {"x": 1},
        post=lambda u, h, b: (200, "ok"),
    )
    assert ok and "200" in detail

    ok, detail = notify.post_webhook(
        "https://example.com/hook", {"x": 1},
        post=lambda u, h, b: (500, "boom"),
    )
    assert not ok and "500" in detail

    def explode(u, h, b):
        raise RuntimeError("dns fail")

    ok, detail = notify.post_webhook("https://example.com/hook", {"x": 1}, post=explode)
    assert not ok and "RuntimeError" in detail


def test_cli_diff_webhook_called_on_new_findings(tmp_path, monkeypatch):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")
    storage.save_report(make_test_report("run-wa", [_finding("f1a", "run-wa", stable_key="sk-f1")]))
    storage.save_report(make_test_report("run-wb", [_finding("f1b", "run-wb", stable_key="sk-f1"),
                                                    _finding("f2", "run-wb")]))

    calls = []

    def fake_post(url, headers, body):
        calls.append(json.loads(body.decode()))
        return (200, "ok")

    monkeypatch.setattr("challenger.analysis.notify._default_post", fake_post)

    res = runner.invoke(
        app,
        ["diff", "run-wa", "run-wb", "-d", str(db_path),
         "--webhook", "https://example.com/hook"],
    )
    assert res.exit_code == 0
    assert len(calls) == 1
    assert calls[0]["summary"]["new"] == 1
    assert "Alert: webhook delivered" in res.output


def test_cli_diff_webhook_skipped_without_new(tmp_path, monkeypatch):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")
    storage.save_report(make_test_report("run-xa", [_finding("f1", "run-xa")]))
    storage.save_report(make_test_report("run-xb", []))

    def fake_post(url, headers, body):
        raise AssertionError("must not be called")

    monkeypatch.setattr("challenger.analysis.notify._default_post", fake_post)

    res = runner.invoke(
        app,
        ["diff", "run-xa", "run-xb", "-d", str(db_path),
         "--webhook", "https://example.com/hook"],
    )
    assert res.exit_code == 0
    assert "webhook not called" in res.output
