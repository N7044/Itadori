from enum import Enum
from typing import Any, Literal
from pydantic import Field, model_validator

from challenger.config import StrictModel
from challenger.killchain import KillChainPhase, phase_for_check


class FindingStatus(str, Enum):
    candidate = "candidate"
    confirmed = "confirmed"
    rejected = "rejected"
    inconclusive = "inconclusive"
    error = "error"


class Severity(str, Enum):
    informational = "informational"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Confidence(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"


AuthContext = Literal["unauthenticated", "authenticated", "cross_account"]


class Observation(StrictModel):
    """Raw observation recorded during an assessment check.

    SECURITY INVARIANT:
    Observations must never store a 'status' field; triage status is exclusive to Findings.
    """

    id: str
    run_id: str
    check: str
    kind: str
    timestamp: str
    evidence: dict[str, Any]
    body_truncated: bool = False
    kill_chain_phase: KillChainPhase | None = None
    # Full URL that produced this observation (path + query), not just the
    # origin. Stamped centrally by the runner; triage needs it to answer
    # "which URL was this on" without re-deriving it from evidence.
    target_url: str | None = None

    @model_validator(mode="after")
    def validate_kill_chain_phase(self) -> "Observation":
        if self.kill_chain_phase is None:
            self.kill_chain_phase = phase_for_check(self.check)
        return self


class Finding(StrictModel):
    """Security finding produced by an assessment check."""

    id: str
    run_id: str
    check: str
    status: FindingStatus
    severity: Severity | None = None
    confidence: Confidence
    rationale: str
    verification_predicate: str
    observation_ids: list[str] = Field(default_factory=list)
    reason_code: str | None = None
    timestamp: str
    rule_id: str | None = None
    target_origin: str | None = None
    # Full URL (scheme://host[:port]/path?query) of the probed target. Kept
    # out of the fingerprint (identity stays origin-scoped) but always
    # recorded so triage and re-verification can locate the exact endpoint.
    target_url: str | None = None
    stable_key: str | None = None
    fingerprint: str | None = None
    group_id: str | None = None
    references: list[str] = Field(default_factory=list)
    kill_chain_phase: KillChainPhase | None = None
    auth_context: AuthContext | None = None

    @model_validator(mode="after")
    def validate_severity(self) -> "Finding":
        if self.status != FindingStatus.confirmed and self.severity is not None:
            raise ValueError("severity must be None when status is not confirmed")
        if self.status == FindingStatus.confirmed and self.severity is None:
            raise ValueError("severity must not be None when status is confirmed")

        # Auto-compute fingerprint if not explicitly supplied
        if self.fingerprint is None:
            from challenger.fingerprint import compute_fingerprint

            self.fingerprint = compute_fingerprint(
                check=self.check,
                rule_id=self.rule_id,
                target_origin=self.target_origin,
                reason_code=self.reason_code,
                stable_key=self.stable_key,
            )

        if self.group_id is None:
            from challenger.shared.findings import compute_group_id

            self.group_id = compute_group_id(
                {
                    "kind": self.check,
                    "rule": self.rule_id or self.reason_code or self.check,
                    "target_origin": self.target_origin or "",
                    "target_url": self.target_url or "",
                    "excerpt": self.stable_key or "",
                }
            )

        # Auto-populate references from taxonomy if not set
        if not self.references and self.rule_id:
            from challenger.taxonomy import get_references_for_rule

            self.references = get_references_for_rule(self.rule_id)

        if self.kill_chain_phase is None:
            self.kill_chain_phase = phase_for_check(self.check)

        return self

    def transition(
        self,
        new_status: FindingStatus,
        *,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        auth_context: AuthContext | None = None,
        rationale: str | None = None,
        reason_code: str | None = None,
        timestamp: str | None = None,
    ) -> "Finding":
        """Transition finding status with transition validation."""
        forbidden_from = {FindingStatus.rejected, FindingStatus.inconclusive, FindingStatus.error}
        if self.status in forbidden_from and new_status == FindingStatus.confirmed:
            raise ValueError(
                f"Illegal transition: cannot transition from '{self.status.value}' to 'confirmed'"
            )

        new_severity = severity
        if new_status == FindingStatus.confirmed and new_severity is None:
            new_severity = self.severity

        new_reason = reason_code if reason_code is not None else self.reason_code

        from challenger.fingerprint import compute_fingerprint

        new_fp = compute_fingerprint(
            check=self.check,
            rule_id=self.rule_id,
            target_origin=self.target_origin,
            reason_code=new_reason,
            stable_key=self.stable_key,
        )

        return Finding(
            id=self.id,
            run_id=self.run_id,
            check=self.check,
            status=new_status,
            severity=new_severity,
            confidence=confidence if confidence is not None else self.confidence,
            rationale=rationale if rationale is not None else self.rationale,
            verification_predicate=self.verification_predicate,
            observation_ids=list(self.observation_ids),
            reason_code=new_reason,
            timestamp=timestamp if timestamp is not None else self.timestamp,
            rule_id=self.rule_id,
            target_origin=self.target_origin,
            target_url=self.target_url,
            stable_key=self.stable_key,
            fingerprint=new_fp,
            references=list(self.references),
            kill_chain_phase=self.kill_chain_phase,
            auth_context=auth_context if auth_context is not None else self.auth_context,
        )
