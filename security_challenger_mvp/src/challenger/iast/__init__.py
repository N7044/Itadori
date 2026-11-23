"""IAST gray-box agent package.

Deploy the middleware inside a target application to give the scanner
code-level confirmation of tainted data flow (see middleware module).
"""

from challenger.iast.middleware import (
    AGENT_VERSION,
    CANARY_RE,
    DEFAULT_SINKS,
    ChallengerIASTMiddleware,
)

__all__ = [
    "AGENT_VERSION",
    "CANARY_RE",
    "DEFAULT_SINKS",
    "ChallengerIASTMiddleware",
]
