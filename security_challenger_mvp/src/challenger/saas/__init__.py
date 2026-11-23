"""Multi-tenant SaaS shell: users, workspaces, RBAC, API keys, plan limits.

Native implementation layered over the existing dashboard storage and scan
job manager. Identity data lives in its own SQLite database; scan data stays
in the main storage and is scoped to workspaces through a mapping table.
"""

from challenger.saas.auth import AuthService, Principal
from challenger.saas.store import IdentityStore

__all__ = ["AuthService", "IdentityStore", "Principal"]
