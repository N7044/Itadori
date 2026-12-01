from datetime import datetime, timezone
import re
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import TLSInspection

_DEPRECATED_TLS_PROTOCOLS = frozenset(
    {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tls 1.0", "tlsv1.1", "tls 1.1"}
)
_WEAK_CIPHER_TOKENS = frozenset({"NULL", "EXPORT", "EXP", "RC4", "RC2", "DES", "3DES", "DES40", "MD5", "ADH", "AECDH", "ANON", "IDEA", "SEED"})


def _is_deprecated_protocol(protocol: str | None) -> bool:
    if not protocol:
        return False
    return protocol.strip().lower() in _DEPRECATED_TLS_PROTOCOLS


def _weak_cipher_reason(cipher_name: str | None, cipher_bits: int | None) -> str | None:
    if cipher_name:
        tokens = set(re.split(r"[-_]", cipher_name.strip().upper()))
        if tokens & {"NULL", "ADH", "AECDH", "ANON"}:
            return "anonymous_or_null_cipher"
        if tokens & {"EXPORT", "EXP"}:
            return "export_cipher"
        if "RC4" in tokens or "RC2" in tokens:
            return "rc4_or_rc2_cipher"
        if tokens & {"DES", "3DES", "DES40"} or "CBC3" in tokens:
            return "des_or_3des_cipher"
        if "MD5" in tokens:
            return "md5_mac_cipher"
        if tokens & _WEAK_CIPHER_TOKENS:
            return "obsolete_cipher"
    if cipher_bits is not None and 0 <= cipher_bits < 128:
        return "insufficient_key_length"
    return None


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
        evidence = {
            "cause": inspection.cause,
            "trust_source": inspection.trust_source,
            "not_before": inspection.not_before,
            "not_after": inspection.not_after,
            "certificate_fingerprint": inspection.certificate_fingerprint,
            "verification_error_code": inspection.verification_error_code,
        }
        proto = getattr(inspection, "protocol_version", None)
        c_name = getattr(inspection, "cipher_name", None)
        c_bits = getattr(inspection, "cipher_bits", None)
        legacy_protos = tuple(getattr(inspection, "legacy_protocols_supported", ()) or ())
        if proto is not None:
            evidence["protocol_version"] = proto
        if c_name is not None:
            evidence["cipher_name"] = c_name
        if c_bits is not None:
            evidence["cipher_bits"] = c_bits
        if legacy_protos:
            evidence["legacy_protocols_supported"] = list(legacy_protos)

        obs = Observation(
            id=f"{ctx.run_id}-obs-tls-{uuid.uuid4().hex[:8]}",
            run_id=ctx.run_id,
            check=self.name,
            kind="tls_inspection",
            evidence=evidence,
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

        deprecated_protos = [p for p in ([proto] if _is_deprecated_protocol(proto) else [])]
        for lp in legacy_protos:
            if _is_deprecated_protocol(lp) and lp not in deprecated_protos:
                deprecated_protos.append(lp)
        if deprecated_protos:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-tls-proto-{ctx.target.hostname}-{ctx.target.port}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity.medium,
                    confidence=Confidence.high,
                    rationale=(
                        f"TLS endpoint supports deprecated protocol version(s): "
                        f"{', '.join(deprecated_protos)}; TLS 1.2 or higher is required (CWE-326)"
                    ),
                    verification_predicate="deprecated_tls_protocol_negotiated == True",
                    observation_ids=[obs.id],
                    reason_code="deprecated_tls_protocol",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="tls_weak_protocol",
                    target_origin=ctx.target.origin,
                    stable_key="tls_protocol",
                )
            )

        weak_cipher = _weak_cipher_reason(c_name, c_bits)
        if weak_cipher is not None:
            bits_desc = f" ({c_bits}-bit)" if c_bits is not None else ""
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-tls-cipher-{ctx.target.hostname}-{ctx.target.port}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity.medium,
                    confidence=Confidence.high,
                    rationale=(
                        f"TLS handshake negotiated weak cipher suite "
                        f"'{c_name or 'unknown'}'{bits_desc} ({weak_cipher}) (CWE-327)"
                    ),
                    verification_predicate="weak_tls_cipher_negotiated == True",
                    observation_ids=[obs.id],
                    reason_code="weak_tls_cipher",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="tls_weak_cipher",
                    target_origin=ctx.target.origin,
                    stable_key="tls_cipher",
                )
            )

        return CheckResult(observations=observations, findings=findings)
