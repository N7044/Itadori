"""Authentication and RBAC service over the identity store.

RBAC model:
  - global admin (users.is_admin): everything, everywhere
  - workspace roles: admin (manage members/keys/settings) > analyst (launch
    scans) > viewer (read runs/findings)
"""

from __future__ import annotations

from dataclasses import dataclass

from challenger.saas.store import ROLE_RANK, IdentityStore


@dataclass
class Principal:
    user_id: str
    email: str
    is_admin: bool
    via: str  # "session" | "api_key"


class AuthError(Exception):
    pass


class PermissionDenied(AuthError):
    pass


class AuthService:
    def __init__(self, store: IdentityStore) -> None:
        self.store = store

    # ---- bootstrap & login -----------------------------------------------
    def bootstrap_or_register(self, email: str, password: str) -> dict:
        """First user becomes global admin; later registrations are plain
        users (they get access when a workspace admin adds them)."""
        is_first = self.store.user_count() == 0
        if self.store.get_user_by_email(email) is not None:
            raise AuthError("email already registered")
        user = self.store.create_user(email, password, is_admin=is_first)
        self.store.audit(user["id"], "register", {"email": email, "admin": is_first})
        return user

    def login(self, email: str, password: str) -> str:
        user = self.store.verify_password(email, password)
        if user is None:
            self.store.audit("anonymous", "login_failed", {"email": email})
            raise AuthError("invalid credentials")
        token = self.store.create_session(user["id"])
        self.store.audit(user["id"], "login", {})
        return token

    def logout(self, token: str) -> None:
        self.store.drop_session(token)

    # ---- token resolution ---------------------------------------------------
    def resolve(self, token: str) -> Principal | None:
        user = self.store.resolve_session(token)
        if user is not None:
            return Principal(user["id"], user["email"], bool(user["is_admin"]), "session")
        user = self.store.resolve_api_key(token)
        if user is not None:
            return Principal(user["id"], user["email"], bool(user["is_admin"]), "api_key")
        return None

    # ---- RBAC ------------------------------------------------------------------
    def role_in(self, principal: Principal, workspace_id: str) -> str | None:
        if principal.is_admin:
            return "admin"
        return self.store.member_role(workspace_id, principal.user_id)

    def require(self, principal: Principal, workspace_id: str, minimum: str) -> str:
        role = self.role_in(principal, workspace_id)
        if role is None or ROLE_RANK[role] < ROLE_RANK[minimum]:
            raise PermissionDenied(
                f"workspace role '{minimum}' required (have: {role or 'none'})"
            )
        return role
