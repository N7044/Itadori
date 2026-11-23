"""End-to-end tests for the SaaS shell: auth, RBAC, workspaces, API keys,
plan limits, audit log — over a live HTTP server on an ephemeral port."""

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from challenger.dashboard import ScanJobManager
from challenger.saas.server import _MUTATION_CLIENT_HEADER, make_saas_server
from challenger.storage import Storage


@pytest.fixture()
def server(tmp_path: Path):
    storage = Storage(tmp_path / "scans.sqlite3")
    scan_jobs = ScanJobManager(cwd=tmp_path, log_dir=tmp_path)
    srv = make_saas_server(
        "127.0.0.1", 0, str(tmp_path / "saas.sqlite3"), storage, scan_jobs
    )
    import threading

    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", srv
    srv.shutdown()
    srv.server_close()


def _req(server, method, path, body=None, token=None, mutation=True):
    url = server[0] if isinstance(server, tuple) else server
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if mutation and method in ("POST", "DELETE", "PUT"):
        headers["X-Challenger-Client"] = _MUTATION_CLIENT_HEADER
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _bootstrap_admin(server) -> str:
    status, data = _req(server, "POST", "/api/auth/register",
                        {"email": "admin@lab.test", "password": "admin-password-1"})
    assert status == 201
    status, data = _req(server, "POST", "/api/auth/login",
                        {"email": "admin@lab.test", "password": "admin-password-1"}, mutation=False)
    assert status == 200
    return data["token"]


def test_first_user_is_admin_second_is_not(server):
    _bootstrap_admin(server)
    _req(server, "POST", "/api/auth/register",
         {"email": "viewer@lab.test", "password": "viewer-password-1"})
    status, data = _req(server, "POST", "/api/auth/login",
                        {"email": "viewer@lab.test", "password": "viewer-password-1"}, mutation=False)
    viewer_token = data["token"]
    _, me = _req(server, "GET", "/api/auth/me", token=viewer_token, mutation=False)
    assert me["is_admin"] is False


def test_login_rejects_bad_password(server):
    _bootstrap_admin(server)
    status, _ = _req(server, "POST", "/api/auth/login",
                     {"email": "admin@lab.test", "password": "wrong-password-1"}, mutation=False)
    assert status == 401


def test_unauthenticated_requests_rejected(server):
    status, _ = _req(server, "GET", "/api/workspaces", mutation=False)
    assert status == 401
    status, _ = _req(server, "GET", "/api/auth/me", mutation=False)
    assert status == 401


def test_workspace_rbac_enforced(server):
    admin = _bootstrap_admin(server)
    _, ws_data = _req(server, "POST", "/api/workspaces", {"name": "acme"}, token=admin)
    ws_id = ws_data["workspace"]["id"]

    _req(server, "POST", "/api/auth/register",
         {"email": "viewer@lab.test", "password": "viewer-password-1"})
    _, login = _req(server, "POST", "/api/auth/login",
                    {"email": "viewer@lab.test", "password": "viewer-password-1"}, mutation=False)
    viewer = login["token"]

    # viewer is not a member yet -> cannot even read
    status, _ = _req(server, "GET", f"/api/workspace/{ws_id}", token=viewer, mutation=False)
    assert status == 403

    # admin adds viewer as viewer
    status, _ = _req(server, "POST", f"/api/workspace/{ws_id}/members",
                     {"email": "viewer@lab.test", "role": "viewer"}, token=admin)
    assert status == 200

    # viewer can now read but NOT launch scans
    status, _ = _req(server, "GET", f"/api/workspace/{ws_id}", token=viewer, mutation=False)
    assert status == 200
    status, _ = _req(server, "POST", f"/api/workspace/{ws_id}/scans",
                     {"config": "config.yaml"}, token=viewer)
    assert status == 403

    # promote to analyst -> scan launch permitted (will 400 on missing config
    # only after passing the RBAC gate)
    _req(server, "POST", f"/api/workspace/{ws_id}/members",
         {"email": "viewer@lab.test", "role": "analyst"}, token=admin)
    status, _ = _req(server, "POST", f"/api/workspace/{ws_id}/scans",
                     {"config": "nonexistent.yaml"}, token=viewer)
    assert status == 400  # passed RBAC, failed config lookup


def test_api_keys_full_lifecycle(server):
    admin = _bootstrap_admin(server)
    status, data = _req(server, "POST", "/api/keys", {"label": "ci"}, token=admin)
    assert status == 201
    key = data["key"]
    assert key.startswith("ck_")

    # key authenticates
    status, me = _req(server, "GET", "/api/auth/me", token=key, mutation=False)
    assert status == 200
    assert me["via"] == "api_key"

    # list shows no plaintext
    _, keys = _req(server, "GET", "/api/keys", token=admin, mutation=False)
    assert keys["keys"][0]["label"] == "ci"
    assert "ck_" not in json.dumps(keys)

    # revoke -> key dies
    key_id = keys["keys"][0]["id"]
    status, _ = _req(server, "DELETE", f"/api/keys/{key_id}", token=admin)
    assert status == 200
    status, _ = _req(server, "GET", "/api/auth/me", token=key, mutation=False)
    assert status == 401


def test_plan_scan_limit_enforced(server):
    url, srv = server
    admin = _bootstrap_admin(server)
    _, ws_data = _req(server, "POST", "/api/workspaces", {"name": "free-ws"}, token=admin)
    ws_id = ws_data["workspace"]["id"]
    assert ws_data["workspace"]["plan"] == "free"

    # simulate 5 launches in the rolling window (free plan cap)
    for _ in range(5):
        srv.identity_store.audit("test", "scan_launch", {"ws": ws_id})
    assert srv.identity_store.plan_allows_scan(ws_id) is False

    # enterprise has no cap
    _, ws2 = _req(server, "POST", "/api/workspaces",
                  {"name": "ent", "plan": "enterprise"}, token=admin)
    for _ in range(5):
        srv.identity_store.audit("test", "scan_launch", {"ws": ws2["workspace"]["id"]})
    assert srv.identity_store.plan_allows_scan(ws2["workspace"]["id"]) is True


def test_plan_upgrade_requires_admin(server):
    admin = _bootstrap_admin(server)
    _req(server, "POST", "/api/auth/register",
         {"email": "user@lab.test", "password": "user-password-1"})
    _, login = _req(server, "POST", "/api/auth/login",
                    {"email": "user@lab.test", "password": "user-password-1"}, mutation=False)
    user = login["token"]
    status, _ = _req(server, "POST", "/api/workspaces",
                     {"name": "sneaky", "plan": "enterprise"}, token=user)
    assert status == 403
    status, _ = _req(server, "POST", "/api/workspaces",
                     {"name": "legit", "plan": "team"}, token=admin)
    assert status == 201


def test_mutation_guard_blocks_headerless_posts(server):
    url, _srv = server
    admin = _bootstrap_admin(server)
    req = urllib.request.Request(
        url + "/api/workspaces",
        data=json.dumps({"name": "noheader"}).encode(),
        headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    assert status == 403


def test_audit_log_records_actions(server):
    admin = _bootstrap_admin(server)
    _req(server, "POST", "/api/workspaces", {"name": "audited"}, token=admin)
    status, data = _req(server, "GET", "/api/audit", token=admin, mutation=False)
    assert status == 200
    actions = [e["action"] for e in data["events"]]
    assert "register" in actions
    assert "login" in actions
    assert "workspace_create" in actions


def test_workspace_run_isolation(server):
    url, srv = server
    admin = _bootstrap_admin(server)
    _, ws1 = _req(server, "POST", "/api/workspaces", {"name": "ws1"}, token=admin)
    _, ws2 = _req(server, "POST", "/api/workspaces", {"name": "ws2"}, token=admin)
    id1, id2 = ws1["workspace"]["id"], ws2["workspace"]["id"]

    # map a run into ws1 only
    srv.identity_store.map_run("run-abc123def456", id1)

    _, runs1 = _req(server, "GET", f"/api/workspace/{id1}/runs", token=admin, mutation=False)
    _, runs2 = _req(server, "GET", f"/api/workspace/{id2}/runs", token=admin, mutation=False)
    assert runs1["runs"] == []  # run id mapped but not present in scan storage
    assert runs2["runs"] == []

    # a run id that belongs to ws1 must not be readable through ws2
    status, _ = _req(server, "GET", f"/api/workspace/{id2}/run/run-abc123def456",
                     token=admin, mutation=False)
    assert status == 404
