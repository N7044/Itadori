"""Multi-tenant SaaS API server.

Composes the existing pieces natively: scan storage (runs/findings), the
dashboard's ScanJobManager (scan launches), and the identity store (users,
workspaces, RBAC, API keys, plan limits, audit log).

Auth: `Authorization: Bearer <session-token-or-api-key>`.
Roles: workspace admin > analyst > viewer; global admins bypass workspace gates.
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from challenger.dashboard import ScanJobManager, _SECURITY_HEADERS
from challenger.saas.auth import AuthError, AuthService, PermissionDenied, Principal
from challenger.saas.store import IdentityStore
from challenger.storage import Storage

_RUN_ID_RE = re.compile(r"Run ID:\s*(run-[0-9a-f]+)")
_MUTATION_CLIENT_HEADER = "challenger-saas/1.0"


class _SaasHandler(BaseHTTPRequestHandler):
    store: IdentityStore
    auth: AuthService
    storage: Storage
    scan_jobs: ScanJobManager

    server_version = "ChallengerSaas/1.0"

    # ---- plumbing ----------------------------------------------------------
    def log_message(self, fmt, *args):
        return

    def _send(self, body: str | bytes, content_type: str, status: int = 200) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in _SECURITY_HEADERS:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj: Any, status: int = 200) -> None:
        self._send(json.dumps(obj, default=str), "application/json; charset=utf-8", status)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 64 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def _principal(self) -> Principal | None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        return self.auth.resolve(header[len("Bearer "):].strip())

    def _mutation_guard(self) -> bool:
        # Custom header defeats cross-origin simple-request forgery.
        return self.headers.get("X-Challenger-Client", "") == _MUTATION_CLIENT_HEADER

    # ---- route handlers -----------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        principal = self._principal()
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"

        try:
            if path == "/api/health":
                self._json({"ok": True})
                return
            if principal is None:
                self._json({"error": "unauthorized"}, 401)
                return

            if path == "/api/auth/me":
                self._json(
                    {
                        "user_id": principal.user_id,
                        "email": principal.email,
                        "is_admin": principal.is_admin,
                        "via": principal.via,
                    }
                )
                return

            if path == "/api/workspaces":
                if principal.is_admin:
                    # global admins see memberships + can open any workspace
                    self._json({"workspaces": self.store.workspaces_for_user(principal.user_id)})
                else:
                    self._json({"workspaces": self.store.workspaces_for_user(principal.user_id)})
                return

            if path == "/api/keys":
                self._json({"keys": self.store.list_api_keys(principal.user_id)})
                return

            if path == "/api/audit":
                if not principal.is_admin:
                    self._json({"error": "admin required"}, 403)
                    return
                self._json({"events": self.store.audit_tail()})
                return

            m = re.fullmatch(r"/api/workspace/([\w-]+)(?:/(runs|scans|members))?", path)
            if m:
                ws_id, sub = m.group(1), m.group(2) or "detail"
                self._require(principal, ws_id, "viewer")
                if sub == "detail":
                    ws = self.store.get_workspace(ws_id)
                    if ws is None:
                        self._json({"error": "workspace not found"}, 404)
                        return
                    ws["members"] = self.store.list_members(ws_id)
                    ws["scans_last_24h"] = self.store.scans_last_24h(ws_id)
                    self._json(ws)
                    return
                if sub == "members":
                    self._json({"members": self.store.list_members(ws_id)})
                    return
                if sub == "runs":
                    run_ids = set(self.store.runs_for_workspace(ws_id))
                    runs = [r for r in self.storage.list_runs() if r.get("run_id") in run_ids]
                    self._json({"runs": runs})
                    return
                if sub == "scans":
                    jobs = [
                        j for j in self.scan_jobs.list()
                        if self.store.workspace_for_job(j["job_id"]) == ws_id
                    ]
                    self._json({"jobs": jobs})
                    return

            m = re.fullmatch(r"/api/workspace/([\w-]+)/run/([\w-]+)", path)
            if m:
                ws_id, run_id = m.group(1), m.group(2)
                self._require(principal, ws_id, "viewer")
                if run_id not in set(self.store.runs_for_workspace(ws_id)):
                    self._json({"error": "run not in workspace"}, 404)
                    return
                run = self.storage.get_run(run_id)
                if run is None:
                    self._json({"error": "run not found"}, 404)
                    return
                self._json(run)
                return

            self._json({"error": "not found"}, 404)
        except PermissionDenied as exc:
            self._json({"error": str(exc)}, 403)
        except Exception as exc:
            self._json({"error": type(exc).__name__}, 500)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        body = self._body()

        try:
            # public endpoints
            if path == "/api/auth/register":
                email = str(body.get("email", "")).strip()
                password = str(body.get("password", ""))
                if not email or len(password) < 10:
                    self._json({"error": "email and password (min 10 chars) required"}, 400)
                    return
                try:
                    user = self.auth.bootstrap_or_register(email, password)
                except AuthError as exc:
                    self._json({"error": str(exc)}, 409)
                    return
                self._json({"user": user}, 201)
                return

            if path == "/api/auth/login":
                try:
                    token = self.auth.login(
                        str(body.get("email", "")), str(body.get("password", ""))
                    )
                except AuthError:
                    self._json({"error": "invalid credentials"}, 401)
                    return
                self._json({"token": token})
                return

            principal = self._principal()
            if principal is None:
                self._json({"error": "unauthorized"}, 401)
                return
            if not self._mutation_guard():
                self._json({"error": "missing X-Challenger-Client header"}, 403)
                return

            if path == "/api/auth/logout":
                self.auth.logout(self.headers.get("Authorization", "")[7:].strip())
                self._json({"ok": True})
                return

            if path == "/api/workspaces":
                plan = str(body.get("plan", "free"))
                name = str(body.get("name", "")).strip()
                if not name:
                    self._json({"error": "name required"}, 400)
                    return
                # plan upgrades are admin-only (billing gate)
                if plan != "free" and not principal.is_admin:
                    self._json({"error": "plan upgrades require a global admin"}, 403)
                    return
                try:
                    ws = self.store.create_workspace(name, principal.user_id, plan)
                except ValueError as exc:
                    self._json({"error": str(exc)}, 400)
                    return
                self.store.audit(principal.user_id, "workspace_create", ws)
                self._json({"workspace": ws}, 201)
                return

            if path == "/api/keys":
                label = str(body.get("label", "")).strip() or "default"
                plaintext = self.store.create_api_key(principal.user_id, label)
                self.store.audit(principal.user_id, "api_key_create", {"label": label})
                self._json({"key": plaintext, "label": label}, 201)
                return

            m = re.fullmatch(r"/api/workspace/([\w-]+)/members", path)
            if m:
                ws_id = m.group(1)
                self._require(principal, ws_id, "admin")
                email = str(body.get("email", "")).strip()
                role = str(body.get("role", "viewer"))
                user = self.store.get_user_by_email(email)
                if user is None:
                    self._json({"error": "user not found"}, 404)
                    return
                try:
                    self.store.add_member(ws_id, user["id"], role)
                except ValueError as exc:
                    self._json({"error": str(exc)}, 400)
                    return
                self.store.audit(principal.user_id, "member_add", {"ws": ws_id, "user": user["id"], "role": role})
                self._json({"ok": True})
                return

            m = re.fullmatch(r"/api/workspace/([\w-]+)/scans", path)
            if m:
                ws_id = m.group(1)
                self._require(principal, ws_id, "analyst")
                if not self.store.plan_allows_scan(ws_id):
                    ws = self.store.get_workspace(ws_id)
                    self._json(
                        {"error": f"plan '{ws['plan']}' scan limit reached for the last 24h"},
                        429,
                    )
                    return
                config_name = str(body.get("config", ""))
                try:
                    job = self.scan_jobs.start(config_name)
                except (ValueError, FileNotFoundError) as exc:
                    self._json({"error": str(exc)}, 400)
                    return
                self.store.map_job(job["job_id"], ws_id)
                self.store.audit(
                    principal.user_id, "scan_launch", {"ws": ws_id, "job": job["job_id"], "config": config_name}
                )
                # If the job already finished, map its run immediately.
                self._map_finished_job_run(job, ws_id)
                self._json({"job": job}, 201)
                return

            self._json({"error": "not found"}, 404)
        except PermissionDenied as exc:
            self._json({"error": str(exc)}, 403)
        except Exception as exc:
            self._json({"error": type(exc).__name__}, 500)

    def do_DELETE(self) -> None:  # noqa: N802
        principal = self._principal()
        if principal is None:
            self._json({"error": "unauthorized"}, 401)
            return
        if not self._mutation_guard():
            self._json({"error": "missing X-Challenger-Client header"}, 403)
            return
        parsed = urlsplit(self.path)
        m = re.fullmatch(r"/api/keys/([\w-]+)", parsed.path.rstrip("/"))
        if m:
            if self.store.revoke_api_key(m.group(1), principal.user_id):
                self.store.audit(principal.user_id, "api_key_revoke", {"key": m.group(1)})
                self._json({"ok": True})
            else:
                self._json({"error": "key not found"}, 404)
            return
        self._json({"error": "not found"}, 404)

    # ---- helpers -----------------------------------------------------------
    def _require(self, principal: Principal, ws_id: str, minimum: str) -> None:
        self.auth.require(principal, ws_id, minimum)

    def _map_finished_job_run(self, job: dict, ws_id: str) -> None:
        if job.get("status") != "finished":
            return
        match = _RUN_ID_RE.search(job.get("log_tail", ""))
        if match:
            self.store.map_run(match.group(1), ws_id)


def make_saas_server(
    host: str,
    port: int,
    identity_db: str,
    storage: Storage,
    scan_jobs: ScanJobManager,
) -> ThreadingHTTPServer:
    store = IdentityStore(identity_db)
    handler = type(
        "_BoundSaasHandler",
        (_SaasHandler,),
        {
            "store": store,
            "auth": AuthService(store),
            "storage": storage,
            "scan_jobs": scan_jobs,
        },
    )
    server = ThreadingHTTPServer((host, port), handler)
    server.identity_store = store  # type: ignore[attr-defined]
    return server
