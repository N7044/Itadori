"""Finding fingerprint calculation for Security Challenger."""

import hashlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from challenger.models import Finding


def compute_fingerprint(
    check: str,
    rule_id: str | None = None,
    target_origin: str | None = None,
    reason_code: str | None = None,
    stable_key: str | None = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over invariant finding attributes.

    Components:
    - check: Name of the check (e.g. 'headers', 'cookies')
    - rule_id: Identifier of the specific rule (e.g. 'content_security_policy')
    - normalized_target_origin: Lowercase scheme, host, and port (e.g. 'https://lab.test:443')
    - reason_code: Standardized reason code (e.g. 'open_redirect_confirmed')
    - stable_key: Rule-specific key (e.g. header name, cookie NAME, parameter name).
                  NEVER cookie values, bodies, tokens, or evidence.

    Invariants:
    - Independent of run_id, timestamps, and transient network values.
    - Same issue across multiple runs yields identical fingerprint.
    - Different cookie names yield different fingerprints.
    """
    norm_check = (check or "").strip().lower()
    norm_rule = (rule_id or "").strip().lower()
    norm_origin = (target_origin or "").strip().lower()
    norm_reason = (reason_code or "").strip().lower()
    norm_key = (stable_key or "").strip().lower()

    payload = f"{norm_check}|{norm_rule}|{norm_origin}|{norm_reason}|{norm_key}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def fingerprint(finding: "Finding") -> str:
    """Return the fingerprint for a Finding object, computing it if not already cached."""
    if finding.fingerprint:
        return finding.fingerprint

    return compute_fingerprint(
        check=finding.check,
        rule_id=finding.rule_id,
        target_origin=finding.target_origin,
        reason_code=finding.reason_code,
        stable_key=finding.stable_key,
    )
