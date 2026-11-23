from datetime import datetime, timezone
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import TLSInspection


class TLSCertCheck(Check):
    """TLS Certificate Scanner.

    Uses PinnedTransport.inspect_tls() to evaluate server certificate validity,
    trust chains, hostname matches, and validity dates without claiming unverified causes.
    """

    name: str = "tls_certificate"
    required: bool = True

    def run(self, ctx: CheckContext) -> CheckResult:
        if ctx.transport is None:
            return CheckResult(
                findings=[
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="transport_unavailable",
                        message="Transport not provided in check context",
                    )
                ]
            )

        inspection: TLSInspection | None = None
        inspection_error: Exception | None = None

        try:
            inspection = ctx.transport.inspect_tls(ctx.target)
        except Exception as exc:
            inspection_error = exc

        observations: list[Observation] = []
        findings: list[Finding] = []

        if inspection_error is not None:
            msg = str(inspection_error).lower()
            # If verification failed and stage-2 evidence could not be collected
            if (
                "certificate_evidence_unavailable" in msg
                or "unverified handshake" in msg
                or "stage 2" in msg
                or "stage-2" in msg
                or "peer certificate" in msg
            ):
                obs = Observation(
                    id=f"{ctx.run_id}-obs-tls-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="tls_certificate_evidence_unavailable",
                    evidence={
                        "target_hostname": ctx.target.hostname,
                        "port": ctx.target.port,
                        "cause": "certificate_evidence_unavailable",
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                cand = Finding(
                    id=f"{ctx.run_id}-find-tls-cert-{ctx.target.hostname}-{ctx.target.port}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.candidate,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="Candidate TLS certificate evaluation",
                    verification_predicate="tls_certificate_verified == True",
                    observation_ids=[obs.id],
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="tls_certificate_validation",
                    target_origin=ctx.target.origin,
                    stable_key="leaf_certificate",
                )
                resolved = cand.transition(
                    FindingStatus.inconclusive,
                    severity=None,
                    reason_code="certificate_evidence_unavailable",
                    rationale="TLS verification failed and stage-2 certificate evidence could not be retrieved",
                )
                findings.append(resolved)
                return CheckResult(observations=observations, findings=findings)
            else:
                findings.append(
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="inspection_failed",
                        message="TLS inspection failed due to connection or network error",
                    )
                )
                return CheckResult(observations=observations, findings=findings)

        # Inspection succeeded
        assert inspection is not None
        obs = Observation(
            id=f"{ctx.run_id}-obs-tls-{uuid.uuid4().hex[:8]}",
            run_id=ctx.run_id,
            check=self.name,
            kind="tls_inspection",
            evidence={
                "cause": inspection.cause,
                "trust_source": inspection.trust_source,
                "not_before": inspection.not_before,
                "not_after": inspection.not_after,
                "certificate_fingerprint": inspection.certificate_fingerprint,
                "verification_error_code": inspection.verification_error_code,
            },
            timestamp=ctx.current_iso_timestamp,
        )
        observations.append(obs)

        # Check for stage-2 evidence missing when verification failed
        if (
            inspection.cause == "certificate_evidence_unavailable"
            or (
                inspection.cause in ("expired", "not_yet_valid", "hostname_mismatch", "self_signed", "unknown_issuer", "untrusted_chain_cause_unknown")
                and (inspection.certificate_fingerprint is None or inspection.not_before is None)
            )
        ):
            cand = Finding(
                id=f"{ctx.run_id}-find-tls-cert-{ctx.target.hostname}-{ctx.target.port}",
                run_id=ctx.run_id,
                check=self.name,
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.high,
                rationale="Candidate TLS certificate evaluation",
                verification_predicate="tls_certificate_verified == True",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
                rule_id="tls_certificate_validation",
                target_origin=ctx.target.origin,
                stable_key="leaf_certificate",
            )
            resolved = cand.transition(
                FindingStatus.inconclusive,
                severity=None,
                reason_code="certificate_evidence_unavailable",
                rationale=f"TLS certificate verification failed ({inspection.cause}), but stage-2 certificate evidence was unavailable (trust source: {inspection.trust_source})",
            )
            findings.append(resolved)
            return CheckResult(observations=observations, findings=findings)

        if inspection.cause == "inspection_failed":
            findings.append(
                make_error_finding(
                    ctx,
                    check_name=self.name,
                    reason_code="inspection_failed",
                    message="TLS certificate inspection failed",
                    observation_ids=[obs.id],
                )
            )
            return CheckResult(observations=observations, findings=findings)

        # Determine confidence and status
        confidence = (
            Confidence.medium
            if inspection.cause == "untrusted_chain_cause_unknown"
            else Confidence.high
        )

        cand = Finding(
            id=f"{ctx.run_id}-find-tls-cert-{ctx.target.hostname}-{ctx.target.port}",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=confidence,
            rationale="Candidate TLS certificate evaluation",
            verification_predicate="tls_certificate_verified == True",
            observation_ids=[obs.id],
            timestamp=ctx.current_iso_timestamp,
            rule_id="tls_certificate_validation",
            target_origin=ctx.target.origin,
            stable_key="leaf_certificate",
        )

        if inspection.cause == "ok":
            resolved = cand.transition(
                FindingStatus.rejected,
                severity=None,
                rationale=f"TLS certificate is valid and trusted by {inspection.trust_source} trust store. Valid from {inspection.not_before} to {inspection.not_after}.",
            )
        elif inspection.cause == "expired":
            resolved = cand.transition(
                FindingStatus.confirmed,
                severity=Severity.medium,
                reason_code="certificate_expired",
                rationale=f"TLS certificate expired on {inspection.not_after} (trust source: {inspection.trust_source})",
            )
        elif inspection.cause == "not_yet_valid":
            resolved = cand.transition(
                FindingStatus.confirmed,
                severity=Severity.medium,
                reason_code="certificate_not_yet_valid",
                rationale=f"TLS certificate is not valid before {inspection.not_before} (trust source: {inspection.trust_source})",
            )
        elif inspection.cause == "hostname_mismatch":
            resolved = cand.transition(
                FindingStatus.confirmed,
                severity=Severity.high,
                reason_code="hostname_mismatch",
                rationale=f"TLS certificate does not match target hostname '{ctx.target.hostname}' (trust source: {inspection.trust_source})",
            )
        elif inspection.cause == "self_signed":
            resolved = cand.transition(
                FindingStatus.confirmed,
                severity=Severity.medium,
                reason_code="self_signed_certificate",
                rationale=f"TLS certificate is self-signed (trust source: {inspection.trust_source})",
            )
        elif inspection.cause == "unknown_issuer":
            resolved = cand.transition(
                FindingStatus.confirmed,
                severity=Severity.medium,
                reason_code="unknown_issuer",
                rationale=f"TLS certificate issuer is unknown or untrusted by {inspection.trust_source} trust store",
            )
        elif inspection.cause == "untrusted_chain_cause_unknown":
            resolved = cand.transition(
                FindingStatus.confirmed,
                severity=Severity.medium,
                reason_code="untrusted_chain_cause_unknown",
                rationale=f"TLS certificate verification failed with untrusted chain (trust source: {inspection.trust_source})",
            )
        else:
            resolved = cand.transition(
                FindingStatus.error,
                severity=None,
                reason_code="unknown_inspection_cause",
                rationale=f"Unexpected TLS inspection cause '{inspection.cause}'",
            )

        findings.append(resolved)
        return CheckResult(observations=observations, findings=findings)
