"""Secret redaction for evidence records.

A raw secret must never appear in observations, findings, reports, or the
database. Evidence carries only: a short edge-truncated preview, the SHA-256
fingerprint of the value (so the same secret can be correlated across scans
without storing it), its length, and its entropy.
"""

import hashlib

_PREVIEW_EDGE = 4
_MIN_REDACT_LENGTH = 8


def redact_secret(value: str) -> dict:
    """Return the only allowed evidence representation of a secret value."""

    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    if len(value) <= _MIN_REDACT_LENGTH:
        preview = "[REDACTED]"
    else:
        preview = f"{value[:_PREVIEW_EDGE]}...{value[-_PREVIEW_EDGE:]}"
    return {
        "preview": preview,
        "sha256": digest,
        "length": len(value),
    }


def redact_line(line: str, secret: str) -> str:
    """Return a log line with every occurrence of the secret replaced."""

    sanitized = line.replace(secret, "[REDACTED]")
    return sanitized.strip()[:200]


def redact_line_multi(line: str, secrets: set[str]) -> str:
    """Mask every known secret on the line, longest first to avoid partials."""

    sanitized = line
    for secret in sorted(secrets, key=len, reverse=True):
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized.strip()[:200]


def redact_text_preserve_length(text: str, secrets: set[str]) -> str:
    """Replace all secret literals in arbitrary-length text (rationales, URLs, JSON strings)."""
    sanitized = text
    for secret in sorted(secrets, key=len, reverse=True):
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def redact_structure(obj: object, secrets: set[str]) -> object:
    """Recursively scrub all known secret literals from nested dicts/lists/strings."""
    if not secrets:
        return obj
    if isinstance(obj, str):
        return redact_text_preserve_length(obj, secrets)
    if isinstance(obj, list):
        return [redact_structure(item, secrets) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_structure(v, secrets) for k, v in obj.items()}
    return obj
