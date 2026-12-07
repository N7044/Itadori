"""Tests for User/Admin JWT authentication, RBAC guards, and Admin telemetry."""

import http.cookiejar
import json
import threading
import urllib.error
import urllib.request

from challenger.auth_store import AuthStore
from challenger.dashboard import make_server
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import MANDATORY_LIMITATIONS, ScanReport
from challenger.storage import Storage


def _seed_dast_report() -> ScanReport:
    obs = Observation(
        id="obs-a1",
        run_id="run-auth1",
        check="headers",
        kind="header_eval",
        evidence={"header": "Content-Security-Policy", "present": False},
        timestamp="2026-11-26T00:00:00Z",
    )
    finding = Finding(
        id="find-a1",
        run_id="run-auth1",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale="Missing CSP",
        verification_predicate="header_present == False",
        observation_ids=["obs-a1"],
        reason_code="header_absent",
        timestamp="2026-11-26T00:00:01Z",
        rule_id="csp_missing",
        target_origin="https://example.org:443",
        stable_key="csp",
    )
    return ScanReport(
        run_id="run-auth1",
        started_at="2026-11-26T00:00:00Z",
        finished_at="2026-11-26T00:01:00Z",
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://example.org:443/"],
        limitations=list(MANDATORY_LIMITATIONS),
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        config_summary={"storage_directory": "data"},
        findings=[finding],
        observations=[obs],
    )


def _req(opener, url, *, method="GET", payload=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
        hdrs.setdefault("X-Challenger-Client", "challenger-dashboard")
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(r, timeout=5) as resp:
            return resp.status, dict(resp.headers), json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body = exc.read()
        return exc.code, dict(exc.headers), json.loads(body) if body else {}


def test_auth_store_jwt_and_revocation(tmp_path):
    store = AuthStore(tmp_path / "auth.sqlite3")
    created = store.ensure_bootstrap_accounts(
        hosted=False,
        admin_password="admin-pass-1",
        user_password="user-pass-1",
    )
    assert len(created) == 2

    assert store.authenticate("admin", "wrong") is None
    adm = store.authenticate("admin", "admin-pass-1")
    assert adm is not None and adm["role"] == "admin"

    jwt_tok, _, _ = store.issue_jwt(adm)
    principal = store.verify_jwt(jwt_tok)
    assert principal is not None and principal.username == "admin" and principal.role == "admin"

    # Tampered signature fails
    parts = jwt_tok.split(".")
    bad = parts[0] + "." + parts[1] + ".tampered"
    assert store.verify_jwt(bad) is None

    # Revoking JWT prevents reuse
    store.revoke_jwt(jwt_tok)
    assert store.verify_jwt(jwt_tok) is None


def test_user_and_admin_rbac_and_run_type_overview(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    db = data_dir / "scans.sqlite3"
    Storage(db, storage_directory=data_dir).save_report(_seed_dast_report())

    # Seed side-weapon reports + a historical job log + an upload
    (data_dir / "desktop-scan-1111aaaa2222.json").write_text(
        json.dumps({
            "report_id": "desktop-scan-1111aaaa2222",
            "target": "app.exe",
            "findings": [{"severity": "low", "rule": "desktop.pe.no-cfg"}],
        }),
        encoding="utf-8",
    )
    (data_dir / "repo-scan-3333bbbb4444.json").write_text(
        json.dumps({
            "report_id": "repo-scan-3333bbbb4444",
            "target": "https://github.com/org/repo",
            "findings": [
                {"severity": "high", "rule": "py.eval"},
                {"severity": "medium", "rule": "secret.key"},
            ],
        }),
        encoding="utf-8",
    )
    jobs_dir = data_dir / "jobs"
    jobs_dir.mkdir()
    (jobs_dir / "ui-desktop-scan-deadbeef1234.log").write_text(
        "[ui-job deadbeef1234] started 2026-11-26T00:00:00Z\n[ui-job deadbeef1234] finished (exit 0)\n",
        encoding="utf-8",
    )
    up_slot = data_dir / "uploads" / "slot123456789012"
    up_slot.mkdir(parents=True)
    (up_slot / "sample.bin").write_bytes(b"123456")

    srv = make_server(
        "127.0.0.1",
        0,
        db,
        None,
        False,
        None,
        cwd=tmp_path,
        require_auth=True,
        admin_password="secret-admin",
        user_password="secret-user",
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    anon = urllib.request.build_opener()
    user_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    admin_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    try:
        # Unauthenticated checks
        st, _, me = _req(anon, base + "/api/me")
        assert st == 200 and me["auth_required"] is True and me["authenticated"] is False
        assert _req(anon, base + "/api/runs")[0] == 401
        assert _req(anon, base + "/api/admin/overview")[0] == 401

        # Login as User -> cookie works, admin routes return 403
        st, _, ures = _req(
            user_opener,
            base + "/api/login",
            method="POST",
            payload={"username": "user", "password": "secret-user"},
        )
        assert st == 200 and ures["user"]["role"] == "user" and ures["token"].count(".") == 2
        assert _req(user_opener, base + "/api/runs")[0] == 200
        assert _req(user_opener, base + "/api/admin/overview")[0] == 403
        assert _req(user_opener, base + "/api/admin/users")[0] == 403
        assert _req(
            user_opener,
            base + "/api/admin/users",
            method="POST",
            payload={"username": "x", "password": "abcd", "role": "admin"},
        )[0] == 403

        # Login as Admin -> overview aggregates run types, totals, logs, storage
        st, _, ares = _req(
            admin_opener,
            base + "/api/login",
            method="POST",
            payload={"username": "admin", "password": "secret-admin"},
        )
        assert st == 200 and ares["user"]["role"] == "admin"

        st, _, ov = _req(admin_opener, base + "/api/admin/overview")
        assert st == 200
        assert ov["counts_by_type"]["dast"] == 1
        assert ov["counts_by_type"]["desktop-scan"] == 1
        assert ov["counts_by_type"]["repo-scan"] == 1
        assert ov["totals"]["runs"] == 3
        assert ov["totals"]["findings"] == 4
        assert ov["totals"]["confirmed"] == 1
        assert ov["totals"]["candidate"] == 3
        assert ov["totals"]["high_critical"] == 2
        assert any(j["job_id"] == "deadbeef1234" for j in ov["jobs"])

        # Admin creates user, mints API JWT, uses it via Bearer, then revokes it
        st, _, _ = _req(
            admin_opener,
            base + "/api/admin/users",
            method="POST",
            payload={"username": "sec_ops", "password": "pw1234", "role": "user"},
        )
        assert st == 201

        st, _, minted = _req(
            admin_opener,
            base + "/api/admin/tokens",
            method="POST",
            payload={"username": "sec_ops", "label": "ci-pipe", "expires_days": 7},
        )
        assert st == 201
        api_jwt = minted["token"]
        assert _req(anon, base + "/api/runs", headers={"Authorization": f"Bearer {api_jwt}"})[0] == 200
        assert _req(anon, base + "/api/admin/overview", headers={"Authorization": f"Bearer {api_jwt}"})[0] == 403

        st, _, _ = _req(
            admin_opener,
            base + "/api/admin/tokens/revoke",
            method="POST",
            payload={"token_id": minted["id"]},
        )
        assert st == 200
        assert _req(anon, base + "/api/runs", headers={"Authorization": f"Bearer {api_jwt}"})[0] == 401

        # Admin job log + upload cleanup + logout revocation
        st, _, jlog = _req(admin_opener, base + "/api/admin/job-log/deadbeef1234")
        assert st == 200 and "deadbeef1234" in jlog["log"]

        st, _, cln = _req(admin_opener, base + "/api/admin/cleanup", method="POST", payload={"target": "uploads"})
        assert st == 200 and cln["removed"] == 1

        st, _, _ = _req(admin_opener, base + "/api/logout", method="POST", payload={})
        assert st == 200
        assert _req(admin_opener, base + "/api/admin/overview")[0] == 401
    finally:
        srv.shutdown()
        srv.server_close()
