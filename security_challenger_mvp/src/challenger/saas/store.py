"""SQLite-backed identity store: users, sessions, API keys, workspaces,
memberships, run scoping, and the security audit log.

Credential discipline: passwords are PBKDF2-HMAC-SHA256 (200k rounds, per-user
salt); session tokens and API keys are stored as SHA-256 hashes only — the
plaintext is returned once at issuance and never persisted.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

_PBKDF2_ROUNDS = 200_000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    label TEXT NOT NULL,
    key_hash TEXT UNIQUE NOT NULL,
    created_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS memberships (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    user_id TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
    PRIMARY KEY (workspace_id, user_id)
);
CREATE TABLE IF NOT EXISTS run_workspace (
    run_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id)
);
CREATE TABLE IF NOT EXISTS job_workspace (
    job_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""

# plan -> max scans launched per rolling 24h (-1 = unlimited)
PLAN_SCAN_LIMITS: dict[str, int] = {"free": 5, "team": 50, "enterprise": -1}

ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}


def hash_password(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ROUNDS
    )
    return digest.hex()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class IdentityStore:
    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # ---- users -----------------------------------------------------------
    def create_user(self, email: str, password: str, is_admin: bool = False) -> dict:
        user_id = f"user-{uuid.uuid4().hex[:12]}"
        salt = secrets.token_hex(16)
        self._conn.execute(
            "INSERT INTO users (id, email, password_hash, salt, is_admin, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (user_id, email.lower().strip(), hash_password(password, salt), salt,
             int(is_admin), time.time()),
        )
        self._conn.commit()
        return {"id": user_id, "email": email.lower().strip(), "is_admin": is_admin}

    def get_user_by_email(self, email: str) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM users WHERE email = ?", (email.lower().strip(),)
        ).fetchone()
        return dict(row) if row else None

    def get_user(self, user_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT id, email, is_admin, created_at FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None

    def list_users(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, email, is_admin, created_at FROM users ORDER BY created_at"
        ).fetchall()
        return [dict(r) for r in rows]

    def user_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def verify_password(self, email: str, password: str) -> dict | None:
        user = self.get_user_by_email(email)
        if user is None:
            # constant-shape: hash anyway so timing doesn't reveal existence
            hash_password(password, secrets.token_hex(16))
            return None
        candidate = hash_password(password, user["salt"])
        if secrets.compare_digest(candidate, user["password_hash"]):
            return user
        return None

    # ---- sessions ---------------------------------------------------------
    def create_session(self, user_id: str, ttl_hours: float = 12.0) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        self._conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at)"
            " VALUES (?,?,?,?)",
            (_token_hash(token), user_id, now, now + ttl_hours * 3600),
        )
        self._conn.commit()
        return token

    def resolve_session(self, token: str) -> dict | None:
        row = self._conn.execute(
            "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?",
            (_token_hash(token),),
        ).fetchone()
        if row is None or row["expires_at"] < time.time():
            return None
        return self.get_user(row["user_id"])

    def drop_session(self, token: str) -> None:
        self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
        self._conn.commit()

    # ---- API keys ----------------------------------------------------------
    def create_api_key(self, user_id: str, label: str) -> str:
        plaintext = "ck_" + secrets.token_urlsafe(30)
        self._conn.execute(
            "INSERT INTO api_keys (id, user_id, label, key_hash, created_at)"
            " VALUES (?,?,?,?,?)",
            (f"key-{uuid.uuid4().hex[:12]}", user_id, label, _token_hash(plaintext), time.time()),
        )
        self._conn.commit()
        return plaintext

    def resolve_api_key(self, token: str) -> dict | None:
        row = self._conn.execute(
            "SELECT user_id FROM api_keys WHERE key_hash = ? AND revoked = 0",
            (_token_hash(token),),
        ).fetchone()
        return self.get_user(row["user_id"]) if row else None

    def list_api_keys(self, user_id: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, label, created_at, revoked FROM api_keys WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def revoke_api_key(self, key_id: str, user_id: str) -> bool:
        cur = self._conn.execute(
            "UPDATE api_keys SET revoked = 1 WHERE id = ? AND user_id = ?",
            (key_id, user_id),
        )
        self._conn.commit()
        return cur.rowcount > 0

    # ---- workspaces ---------------------------------------------------------
    def create_workspace(self, name: str, owner_id: str, plan: str = "free") -> dict:
        if plan not in PLAN_SCAN_LIMITS:
            raise ValueError(f"unknown plan {plan!r}")
        ws_id = f"ws-{uuid.uuid4().hex[:12]}"
        self._conn.execute(
            "INSERT INTO workspaces (id, name, plan, created_at) VALUES (?,?,?,?)",
            (ws_id, name, plan, time.time()),
        )
        self._conn.execute(
            "INSERT INTO memberships (workspace_id, user_id, role) VALUES (?,?,?)",
            (ws_id, owner_id, "admin"),
        )
        self._conn.commit()
        return {"id": ws_id, "name": name, "plan": plan}

    def get_workspace(self, ws_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT id, name, plan, created_at FROM workspaces WHERE id = ?", (ws_id,)
        ).fetchone()
        return dict(row) if row else None

    def workspaces_for_user(self, user_id: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT w.id, w.name, w.plan, m.role FROM workspaces w"
            " JOIN memberships m ON m.workspace_id = w.id WHERE m.user_id = ?",
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def member_role(self, ws_id: str, user_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT role FROM memberships WHERE workspace_id = ? AND user_id = ?",
            (ws_id, user_id),
        ).fetchone()
        return row["role"] if row else None

    def add_member(self, ws_id: str, user_id: str, role: str) -> None:
        if role not in ROLE_RANK:
            raise ValueError(f"unknown role {role!r}")
        self._conn.execute(
            "INSERT OR REPLACE INTO memberships (workspace_id, user_id, role)"
            " VALUES (?,?,?)",
            (ws_id, user_id, role),
        )
        self._conn.commit()

    def list_members(self, ws_id: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT m.user_id, u.email, m.role FROM memberships m"
            " JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ?",
            (ws_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ---- run scoping ---------------------------------------------------------
    def map_run(self, run_id: str, ws_id: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO run_workspace (run_id, workspace_id) VALUES (?,?)",
            (run_id, ws_id),
        )
        self._conn.commit()

    def map_job(self, job_id: str, ws_id: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO job_workspace (job_id, workspace_id) VALUES (?,?)",
            (job_id, ws_id),
        )
        self._conn.commit()

    def workspace_for_job(self, job_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT workspace_id FROM job_workspace WHERE job_id = ?", (job_id,)
        ).fetchone()
        return row["workspace_id"] if row else None

    def runs_for_workspace(self, ws_id: str) -> list[str]:
        rows = self._conn.execute(
            "SELECT run_id FROM run_workspace WHERE workspace_id = ?", (ws_id,)
        ).fetchall()
        return [r["run_id"] for r in rows]

    # ---- plan enforcement ------------------------------------------------------
    def scans_last_24h(self, ws_id: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'scan_launch'"
            " AND detail LIKE ? AND at > ?",
            (f'%"{ws_id}"%', time.time() - 86400),
        ).fetchone()
        return row[0]

    def plan_allows_scan(self, ws_id: str) -> bool:
        ws = self.get_workspace(ws_id)
        if ws is None:
            return False
        limit = PLAN_SCAN_LIMITS[ws["plan"]]
        return limit == -1 or self.scans_last_24h(ws_id) < limit

    # ---- audit -------------------------------------------------------------------
    def audit(self, actor: str, action: str, detail: Any = "") -> None:
        self._conn.execute(
            "INSERT INTO audit_log (at, actor, action, detail) VALUES (?,?,?,?)",
            (time.time(), actor, action, json.dumps(detail, default=str) if not isinstance(detail, str) else detail),
        )
        self._conn.commit()

    def audit_tail(self, limit: int = 100) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
