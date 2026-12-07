"""User/Admin authentication store and HMAC-SHA256 JWT service for the dashboard.

Uses Python standard library only (SQLite + PBKDF2-HMAC-SHA256 + HS256 JWT):
  - Users table with roles ('user' | 'admin'), disabled flag, and salted PBKDF2 hashes.
  - Revocable HMAC-SHA256 JWTs carrying sub, username, role, kind ('session'|'api'),
    jti, iat, and exp claims.
  - Persistent JWT signing secret (env CHALLENGER_JWT_SECRET or auto-generated in DB).
  - API token registry + JTI revocation list + security audit log.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

_VALID_ROLES = {"user", "admin"}
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,48}$")
_PBKDF2_ITERS = 200_000
_SESSION_TTL_SECONDS = 12 * 3600  # 12 hours
_DEFAULT_API_TOKEN_DAYS = 30


class AuthError(Exception):
    """Raised for authentication or validation failures."""


@dataclass(frozen=True)
class Principal:
    user_id: str
    username: str
    role: str  # "user" | "admin"
    via: str   # "jwt" | "api_token" | "static_token" | "no_auth"
    jti: str | None = None


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if not password or len(password) < 4:
        raise AuthError("password must be at least 4 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERS)
    return f"pbkdf2_sha256${_PBKDF2_ITERS}${_b64u_encode(salt)}${_b64u_encode(dk)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time PBKDF2-HMAC-SHA256 password verification."""
    try:
        scheme, iters_s, salt_s, digest_s = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = _b64u_decode(salt_s)
        expected = _b64u_decode(digest_s)
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(actual, expected)


class AuthStore:
    """SQLite-backed User/Admin store with HS256 JWT issuance and verification."""

    def __init__(self, db_path: Path | str, *, jwt_secret: str | None = None) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        env_secret = jwt_secret or os.environ.get("CHALLENGER_JWT_SECRET") or ""
        self._secret = self._resolve_secret(env_secret)

    @contextlib.contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS auth_meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
                    password_hash TEXT NOT NULL,
                    disabled INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                CREATE TABLE IF NOT EXISTS api_tokens (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    jti TEXT NOT NULL UNIQUE,
                    label TEXT NOT NULL,
                    prefix TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at INTEGER,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS revoked_jtis (
                    jti TEXT PRIMARY KEY,
                    revoked_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                """
            )

    def _resolve_secret(self, override: str) -> bytes:
        if override:
            return override.encode("utf-8")
        with self._connect() as conn:
            row = conn.execute("SELECT v FROM auth_meta WHERE k = 'jwt_secret';").fetchone()
            if row is not None:
                return bytes.fromhex(row["v"])
            raw = secrets.token_bytes(32)
            conn.execute(
                "INSERT INTO auth_meta (k, v) VALUES ('jwt_secret', ?);",
                (raw.hex(),),
            )
            return raw

    def audit(self, actor: str, role: str, action: str, detail: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO auth_audit (at, actor, role, action, detail) VALUES (?, ?, ?, ?, ?);",
                (_now_iso(), actor[:64], role[:16], action[:64], detail[:300]),
            )

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, at, actor, role, action, detail FROM auth_audit ORDER BY id DESC LIMIT ?;",
                (max(1, min(limit, 200)),),
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- Bootstrap & user management -------------------------------------
    def ensure_bootstrap_accounts(
        self,
        *,
        hosted: bool = False,
        admin_username: str | None = None,
        admin_password: str | None = None,
        user_username: str | None = None,
        user_password: str | None = None,
    ) -> list[tuple[str, str, str]]:
        """Ensure at least one admin (and default user when appropriate) exist.

        Returns list of (username, role, plaintext_password) for newly created
        accounts so CLI startup can log bootstrap credentials once.
        """
        created: list[tuple[str, str, str]] = []
        adm_name = (admin_username or os.environ.get("CHALLENGER_ADMIN_USER") or "admin").strip().lower()
        adm_pw = admin_password or os.environ.get("CHALLENGER_ADMIN_PASSWORD")
        usr_name = (user_username or os.environ.get("CHALLENGER_USER_NAME") or "user").strip().lower()
        usr_pw = user_password or os.environ.get("CHALLENGER_USER_PASSWORD")

        with self._connect() as conn:
            admin_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND disabled = 0;"
            ).fetchone()["c"]
            user_cnt = conn.execute("SELECT COUNT(*) AS c FROM users;").fetchone()["c"]

        if admin_cnt == 0:
            pw = adm_pw or (secrets.token_urlsafe(12) if hosted else "admin123")
            self.create_user(adm_name, pw, role="admin", actor="system")
            created.append((adm_name, "admin", pw))

        if user_cnt == 0 or usr_pw:
            existing = self.get_user_by_username(usr_name)
            if existing is None:
                pw = usr_pw or (secrets.token_urlsafe(12) if hosted else "user123")
                self.create_user(usr_name, pw, role="user", actor="system")
                created.append((usr_name, "user", pw))

        return created

    def _validate_username(self, username: str) -> str:
        clean = (username or "").strip().lower()
        if not _USERNAME_RE.match(clean):
            raise AuthError("username must be 2-48 chars (letters, digits, ., _, -)")
        return clean

    def _validate_role(self, role: str) -> str:
        clean = (role or "").strip().lower()
        if clean not in _VALID_ROLES:
            raise AuthError("role must be 'user' or 'admin'")
        return clean

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        clean = (username or "").strip().lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, role, disabled, created_at, last_login_at FROM users WHERE username = ?;",
                (clean,),
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, role, disabled, created_at, last_login_at FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def create_user(
        self,
        username: str,
        password: str,
        *,
        role: str = "user",
        actor: str = "admin",
    ) -> dict[str, Any]:
        uname = self._validate_username(username)
        urole = self._validate_role(role)
        pw_hash = hash_password(password)
        uid = f"usr-{uuid.uuid4().hex[:12]}"
        now = _now_iso()
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO users (id, username, role, password_hash, disabled, created_at) VALUES (?, ?, ?, ?, 0, ?);",
                    (uid, uname, urole, pw_hash, now),
                )
        except sqlite3.IntegrityError as exc:
            raise AuthError(f"username '{uname}' already exists") from exc
        self.audit(actor, "admin", "user_create", f"created {uname} ({urole})")
        return {"id": uid, "username": uname, "role": urole, "disabled": False, "created_at": now}

    def update_user(
        self,
        username: str,
        *,
        role: str | None = None,
        disabled: bool | None = None,
        password: str | None = None,
        actor: str = "admin",
    ) -> dict[str, Any]:
        uname = (username or "").strip().lower()
        existing = self.get_user_by_username(uname)
        if existing is None:
            raise AuthError(f"user '{uname}' not found")

        new_role = self._validate_role(role) if role is not None else existing["role"]
        new_disabled = int(bool(disabled)) if disabled is not None else int(existing["disabled"])

        if existing["role"] == "admin" and (new_role != "admin" or new_disabled == 1):
            with self._connect() as conn:
                other_admins = conn.execute(
                    "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND disabled = 0 AND username != ?;",
                    (uname,),
                ).fetchone()["c"]
            if other_admins == 0:
                raise AuthError("cannot demote or disable the last active admin")

        if uname == actor.lower() and new_disabled == 1:
            raise AuthError("cannot disable your own active admin account")

        pw_hash = hash_password(password) if password else None
        with self._connect() as conn:
            if pw_hash is not None:
                conn.execute(
                    "UPDATE users SET role = ?, disabled = ?, password_hash = ? WHERE username = ?;",
                    (new_role, new_disabled, pw_hash, uname),
                )
            else:
                conn.execute(
                    "UPDATE users SET role = ?, disabled = ? WHERE username = ?;",
                    (new_role, new_disabled, uname),
                )
        changes = []
        if role is not None:
            changes.append(f"role={new_role}")
        if disabled is not None:
            changes.append(f"disabled={bool(new_disabled)}")
        if password:
            changes.append("password_reset")
        self.audit(actor, "admin", "user_update", f"{uname}: {', '.join(changes) or 'no-op'}")
        return self.get_user_by_username(uname) or existing

    def delete_user(self, username: str, *, actor: str = "admin") -> bool:
        uname = (username or "").strip().lower()
        existing = self.get_user_by_username(uname)
        if existing is None:
            raise AuthError(f"user '{uname}' not found")
        if uname == actor.lower():
            raise AuthError("cannot delete your own currently logged-in account")
        if existing["role"] == "admin":
            with self._connect() as conn:
                other_admins = conn.execute(
                    "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND disabled = 0 AND username != ?;",
                    (uname,),
                ).fetchone()["c"]
            if other_admins == 0:
                raise AuthError("cannot delete the last active admin")
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM users WHERE username = ?;", (uname,))
            deleted = cur.rowcount > 0
        if deleted:
            self.audit(actor, "admin", "user_delete", f"deleted {uname}")
        return deleted

    def list_users(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT u.id, u.username, u.role, u.disabled, u.created_at, u.last_login_at,
                       (SELECT COUNT(*) FROM api_tokens t WHERE t.user_id = u.id AND t.revoked = 0) AS active_tokens
                FROM users u
                ORDER BY CASE u.role WHEN 'admin' THEN 0 ELSE 1 END, u.username ASC;
                """
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["disabled"] = bool(d["disabled"])
                out.append(d)
            return out

    # ---- Login & HS256 JWT handling --------------------------------------
    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        clean = (username or "").strip().lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, role, password_hash, disabled FROM users WHERE username = ?;",
                (clean,),
            ).fetchone()
            if row is None or row["disabled"]:
                self.audit(clean or "unknown", "anonymous", "login_failed", "invalid user or disabled")
                return None
            if not verify_password(password, row["password_hash"]):
                self.audit(clean, row["role"], "login_failed", "bad password")
                return None
            now = _now_iso()
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?;", (now, row["id"]))
        self.audit(row["username"], row["role"], "login", "jwt session issued")
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
        }

    def issue_jwt(
        self,
        user: dict[str, Any],
        *,
        kind: str = "session",
        ttl_seconds: int = _SESSION_TTL_SECONDS,
        jti: str | None = None,
    ) -> tuple[str, int, str]:
        """Issue an HMAC-SHA256 JWT. Returns (token, exp_epoch, jti)."""
        now = int(time.time())
        exp = now + max(60, int(ttl_seconds))
        token_jti = jti or uuid.uuid4().hex
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": user["id"],
            "username": user["username"],
            "role": user["role"],
            "kind": kind,
            "jti": token_jti,
            "iat": now,
            "exp": exp,
        }
        hdr_b64 = _b64u_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        pay_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
        sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        return f"{hdr_b64}.{pay_b64}.{_b64u_encode(sig)}", exp, token_jti

    def verify_jwt(self, token: str) -> Principal | None:
        """Verify an HS256 JWT signature, expiry, revocation status, and active user."""
        if not token or token.count(".") != 2:
            return None
        hdr_b64, pay_b64, sig_b64 = token.split(".", 2)
        try:
            header = json.loads(_b64u_decode(hdr_b64))
            payload = json.loads(_b64u_decode(pay_b64))
            sig = _b64u_decode(sig_b64)
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            return None
        if not isinstance(payload, dict):
            return None

        signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
        expected_sig = hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected_sig):
            return None

        now = int(time.time())
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or exp <= now:
            return None

        sub = str(payload.get("sub") or "")
        jti = str(payload.get("jti") or "")
        kind = str(payload.get("kind") or "session")
        if not sub or not jti:
            return None

        with self._connect() as conn:
            rev = conn.execute("SELECT 1 FROM revoked_jtis WHERE jti = ?;", (jti,)).fetchone()
            if rev is not None:
                return None
            user = conn.execute(
                "SELECT id, username, role, disabled FROM users WHERE id = ?;",
                (sub,),
            ).fetchone()
            if user is None or user["disabled"]:
                return None
            if kind == "api":
                tok = conn.execute(
                    "SELECT revoked, expires_at FROM api_tokens WHERE jti = ?;",
                    (jti,),
                ).fetchone()
                if tok is None or tok["revoked"]:
                    return None

        return Principal(
            user_id=user["id"],
            username=user["username"],
            role=user["role"],
            via="api_token" if kind == "api" else "jwt",
            jti=jti,
        )

    def revoke_jwt(self, token: str, *, actor: str = "system") -> None:
        """Add a valid JWT's jti to the revocation table (used on logout)."""
        principal = self.verify_jwt(token)
        if principal is None or not principal.jti:
            return
        try:
            pay_b64 = token.split(".", 2)[1]
            payload = json.loads(_b64u_decode(pay_b64))
            exp = int(payload.get("exp") or (time.time() + _SESSION_TTL_SECONDS))
        except Exception:
            exp = int(time.time()) + _SESSION_TTL_SECONDS
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("DELETE FROM revoked_jtis WHERE expires_at < ?;", (now,))
            conn.execute(
                "INSERT OR IGNORE INTO revoked_jtis (jti, revoked_at, expires_at) VALUES (?, ?, ?);",
                (principal.jti, now, exp),
            )
        self.audit(principal.username, principal.role, "logout", "session jwt revoked")

    # ---- Long-lived API tokens (admin-managed JWTs) ----------------------
    def issue_api_token(
        self,
        username: str,
        *,
        label: str = "cli-token",
        expires_days: int = _DEFAULT_API_TOKEN_DAYS,
        actor: str = "admin",
    ) -> dict[str, Any]:
        user = self.get_user_by_username(username)
        if user is None or user["disabled"]:
            raise AuthError(f"active user '{username}' not found")
        ttl = max(1, min(int(expires_days), 365)) * 86400
        jwt_str, exp, jti = self.issue_jwt(user, kind="api", ttl_seconds=ttl)
        tok_id = f"tok-{uuid.uuid4().hex[:10]}"
        now = _now_iso()
        clean_label = (label or "api-token").strip()[:64] or "api-token"
        prefix = jwt_str[:16] + "..."
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO api_tokens (id, user_id, jti, label, prefix, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, 0);",
                (tok_id, user["id"], jti, clean_label, prefix, now, exp),
            )
        self.audit(actor, "admin", "token_issue", f"issued '{clean_label}' for {user['username']} ({user['role']})")
        return {
            "id": tok_id,
            "username": user["username"],
            "role": user["role"],
            "label": clean_label,
            "prefix": prefix,
            "token": jwt_str,
            "created_at": now,
            "expires_at": exp,
        }

    def list_api_tokens(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT t.id, u.username, u.role, t.label, t.prefix, t.created_at, t.expires_at, t.revoked
                FROM api_tokens t
                JOIN users u ON u.id = t.user_id
                ORDER BY t.created_at DESC;
                """
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["revoked"] = bool(d["revoked"])
                out.append(d)
            return out

    def revoke_api_token(self, token_id: str, *, actor: str = "admin") -> bool:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, jti, expires_at, label FROM api_tokens WHERE id = ?;",
                (token_id,),
            ).fetchone()
            if row is None:
                return False
            conn.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ?;", (token_id,))
            conn.execute(
                "INSERT OR IGNORE INTO revoked_jtis (jti, revoked_at, expires_at) VALUES (?, ?, ?);",
                (row["jti"], now, int(row["expires_at"] or (now + 86400))),
            )
        self.audit(actor, "admin", "token_revoke", f"revoked {token_id} ({row['label']})")
        return True
