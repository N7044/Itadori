"""Dashboard tests: JSON API, static assets, auth gate, read-only, security headers."""

import json
import urllib.error
import urllib.request

import pytest

from challenger.dashboard import make_server
from challenger.report import MANDATORY_LIMITATIONS, ScanReport
from challenger.storage import Storage
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity


def _seed_report() -> ScanReport:
    obs = Observation(
        id="obs-1",
        run_id="run-1",
        check="headers",
        kind="header_eval",
        evidence={"header": "Content-Security-Policy", "present": False},
        timestamp="2026-10-31T00:00:00Z",
    )
    finding = Finding(
        id="find-1",
        run_id="run-1",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="CSP header <script>alert(1)</script> missing",  # adversarial content
        verification_predicate="header_present == False",
        observation_ids=["obs-1"],
        reason_code="header_absent",
        timestamp="2026-10-31T00:00:01Z",
        rule_id="content_security_policy",
        target_origin="https://lab.test:443",
        stable_key="csp",
    )
    rejected = Finding(
        id="find-2",
        run_id="run-1",
        check="cookies",
        status=FindingStatus.rejected,
        severity=None,
        confidence=Confidence.high,
        rationale="All cookie flags set",
        verification_predicate="flags_present == True",
        observation_ids=[],
        reason_code="cookies_ok",
        timestamp="2026-10-31T00:00:02Z",
        rule_id="cookie_secure",
        target_origin="https://lab.test:443",
        stable_key="cookies",
    )
    return ScanReport(
        run_id="run-1",
        started_at="2026-10-31T00:00:00Z",
        finished_at="2026-10-31T00:01:00Z",
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://lab.test:443/"],
        limitations=list(MANDATORY_LIMITATIONS),
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        config_summary={"storage_directory": "data"},
        findings=[finding, rejected],
        observations=[obs],
    )


@pytest.fixture()
def server(tmp_path):
    db = tmp_path / "data" / "scans.sqlite3"
    db.parent.mkdir(parents=True)
    storage = Storage(db, storage_directory=tmp_path / "data")
    storage.save_report(_seed_report())
    srv = make_server("127.0.0.1", 0, db, None, False, None)
    import threading

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(url if not headers else urllib.request.Request(url, headers=headers), timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_index_serves_spa(server):
    status, hdrs, body = _get(server + "/")
    assert status == 200
    assert "text/html" in hdrs["Content-Type"]
    assert b'app.js' in body
    # No inline scripts: CSP script-src 'self' must hold
    assert b"<script src=" in body


def test_static_assets(server):
    for path, ctype in (("/static/app.js", "javascript"), ("/static/style.css", "text/css")):
        status, hdrs, body = _get(server + path)
        assert status == 200
        assert ctype in hdrs["Content-Type"]


def test_security_headers(server):
    _, hdrs, _ = _get(server + "/")
    assert "default-src 'none'" in hdrs["Content-Security-Policy"]
    # connect-src is mandatory: without it fetch() to the JSON API is blocked
    assert "connect-src 'self'" in hdrs["Content-Security-Policy"]
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["X-Frame-Options"] == "DENY"


def test_api_runs(server):
    status, _, body = _get(server + "/api/runs")
    assert status == 200
    data = json.loads(body)
    assert data["runs"][0]["run_id"] == "run-1"
    assert data["runs"][0]["counts_by_status"]["confirmed"] == 1


def test_api_run_detail_excludes_findings(server):
    status, _, body = _get(server + "/api/run/run-1")
    assert status == 200
    data = json.loads(body)
    assert "findings" not in data and "observations" not in data
    assert data["targets_scanned"] == ["https://lab.test:443/"]


def test_api_run_findings_and_filter(server):
    status, _, body = _get(server + "/api/run/run-1/findings")
    assert status == 200
    data = json.loads(body)
    assert data["count"] == 2

    _, _, body = _get(server + "/api/run/run-1/findings?status=confirmed")
    data = json.loads(body)
    assert data["count"] == 1
    assert data["findings"][0]["id"] == "find-1"


def test_api_finding_with_evidence(server):
    status, _, body = _get(server + "/api/finding/find-1")
    assert status == 200
    data = json.loads(body)
    assert data["rule_id"] == "content_security_policy"
    assert data["observations"][0]["id"] == "obs-1"
    assert data["observations"][0]["evidence"]["header"] == "Content-Security-Policy"


def test_404s(server):
    assert _get(server + "/api/run/nope")[0] == 404
    assert _get(server + "/api/finding/nope")[0] == 404
    assert _get(server + "/nope")[0] == 404


def test_post_without_client_header_is_403(server):
    req = urllib.request.Request(server + "/api/baseline/accept-run", data=b"{}", method="POST")
    try:
        urllib.request.urlopen(req, timeout=5)
        assert False, "expected 403"
    except urllib.error.HTTPError as e:
        assert e.code == 403


def _post(url, payload, headers=None):
    hdrs = {"Content-Type": "application/json", "X-Challenger-Client": "challenger-dashboard"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_baseline_accept_run_and_remove(server):
    status, data = _post(server + "/api/baseline/accept-run", {"run_id": "run-1"})
    assert status == 200 and data["accepted"] == 1

    _, _, body = _get(server + "/api/baseline")
    entries = json.loads(body)["entries"]
    assert len(entries) == 1
    assert entries[0]["rule_id"] == "content_security_policy"

    status, data = _post(server + "/api/baseline/remove", {"fingerprint": entries[0]["fingerprint"]})
    assert status == 200 and data["removed"] is True
    _, _, body = _get(server + "/api/baseline")
    assert json.loads(body)["entries"] == []


def test_baseline_accept_single_finding(server):
    status, data = _post(server + "/api/baseline/accept", {"finding_id": "find-1"})
    assert status == 200 and data["accepted"] == 1
    # only the confirmed finding was accepted; rejected one is not in baseline
    _, _, body = _get(server + "/api/baseline")
    assert len(json.loads(body)["entries"]) == 1

    status, _ = _post(server + "/api/baseline/accept", {"finding_id": "nonexistent"})
    assert status == 404


def test_baseline_accept_run_404_unknown(server):
    status, _ = _post(server + "/api/baseline/accept-run", {"run_id": "nope"})
    assert status == 404


def test_scan_config_validation(server, tmp_path):
    # Dashboard cwd for the fixture server has no configs -> 404
    status, data = _post(server + "/api/scan", {"config": "config.nope.yaml"})
    assert status == 404
    # path traversal / argument injection attempts rejected at validation
    status, _ = _post(server + "/api/scan", {"config": "../etc/passwd"})
    assert status == 400
    status, _ = _post(server + "/api/scan", {"config": "x.yaml --evil"})
    assert status == 400


def test_scan_job_unknown_404(server):
    assert _get(server + "/api/scan/nonexistent-job")[0] == 404


def test_configs_listing(server):
    # fixture server cwd = test process cwd (project root) which has configs
    status, _, body = _get(server + "/api/configs")
    assert status == 200
    configs = json.loads(body)["configs"]
    assert isinstance(configs, list)
    assert all(c.endswith((".yaml", ".yml")) for c in configs)


def test_remote_bind_refused_without_allow_remote(tmp_path):
    with pytest.raises(ValueError, match="allow-remote"):
        make_server("0.0.0.0", 0, tmp_path / "d" / "s.sqlite3", None, False, None)


def test_allow_remote_requires_token(tmp_path):
    with pytest.raises(ValueError, match="--token"):
        make_server("0.0.0.0", 0, tmp_path / "d" / "s.sqlite3", None, True, None)


def test_token_auth_gate(tmp_path):
    db = tmp_path / "data" / "scans.sqlite3"
    db.parent.mkdir(parents=True)
    Storage(db, storage_directory=tmp_path / "data").save_report(_seed_report())
    srv = make_server("127.0.0.1", 0, db, None, True, "test-token-123")
    import threading

    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert _get(base + "/api/runs")[0] == 401
        assert _get(base + "/api/runs", headers={"X-Challenger-Token": "wrong"})[0] == 401
        assert _get(base + "/api/runs", headers={"X-Challenger-Token": "test-token-123"})[0] == 200
        assert _get(base + "/api/runs?token=test-token-123")[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()


def test_dashboard_does_not_claim_rejected_probes_proven_safe(server):
    """Rejected probes mean the probe did not trigger, never proof of safety."""
    status, _, body = _get(server + "/")
    assert status == 200
    html = body.decode("utf-8", errors="replace").lower()
    assert "probes proven safe" not in html
    assert "disproven" not in html

