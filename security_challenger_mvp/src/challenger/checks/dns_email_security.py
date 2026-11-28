"""DNS Email Security check (SPF & DMARC presence).

Queries DNS TXT records via the injectable Resolver for the registrable domain.
Evaluates email spoofing surface without impacting web application operations.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.discovery.subenum import (
    is_local_or_ip_host,
    is_shared_platform_domain,
    registrable_domain,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation


def get_registrable_domain(hostname: str) -> str:
    """Extract registrable domain using the offline bundled Public Suffix List."""
    return registrable_domain(hostname)


class DNSEmailSecurityCheck:
    """Check for presence and configuration of SPF and DMARC DNS records."""

    name = "dns_email_security"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "dns_email_security", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        resolver = ctx.dns_resolver
        if not resolver:
            return CheckResult()

        target_host = (ctx.target.hostname or "").strip().lower().rstrip(".")
        domain = get_registrable_domain(target_host)

        if is_local_or_ip_host(target_host) or is_shared_platform_domain(target_host):
            shared = is_shared_platform_domain(target_host)
            reason = "shared_platform_domain" if shared else "non_public_domain"
            detail = (
                f"Host '{target_host}' is on a shared platform suffix (PSL private domain); "
                "application owner cannot configure zone-level SPF/DMARC records."
                if shared
                else f"Host '{target_host}' is a local hostname or IP address; public SPF/DMARC DNS checks are not applicable."
            )
            obs_id = f"{ctx.run_id}-obs-dns-email-{uuid.uuid4().hex[:8]}"
            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    timestamp=ctx.current_iso_timestamp,
                    kind="dns_email_records",
                    evidence={
                        "registrable_domain": domain,
                        "skipped_reason": reason,
                        "spf_records": [],
                        "dmarc_records": [],
                    },
                    body_truncated=False,
                )
            )
            for rule_id, stable_prefix in (("dns_spf_missing", "spf"), ("dns_dmarc_missing", "dmarc")):
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-{stable_prefix}-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id=rule_id,
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=detail,
                        reason_code=reason,
                        verification_predicate="public_registrable_domain == True",
                        references=["CWE-290", "OWASP-A07:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"{stable_prefix}_{domain}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            return CheckResult(observations=observations, findings=findings)

        # 1. Query base domain TXT for SPF
        spf_error: str | None = None
        try:
            base_txts = resolver.resolve_txt(domain)
        except Exception as exc:
            base_txts = []
            spf_error = str(exc) or exc.__class__.__name__

        spf_records = [t for t in base_txts if t.strip().lower().startswith("v=spf1")]

        # 2. Query _dmarc.<domain> TXT for DMARC
        dmarc_host = f"_dmarc.{domain}"
        dmarc_error: str | None = None
        try:
            dmarc_txts = resolver.resolve_txt(dmarc_host)
        except Exception as exc:
            dmarc_txts = []
            dmarc_error = str(exc) or exc.__class__.__name__

        dmarc_records = [t for t in dmarc_txts if "v=dmarc1" in t.strip().lower()]

        obs_id = f"{ctx.run_id}-obs-dns-email-{uuid.uuid4().hex[:8]}"
        obs = Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="dns_email_records",
            evidence={
                "registrable_domain": domain,
                "spf_records": spf_records,
                "dmarc_records": dmarc_records,
                "spf_error": spf_error,
                "dmarc_error": dmarc_error,
                "dkim_note": "DKIM verification requires a domain-specific selector name and cannot be queried blindly.",
            },
            body_truncated=False,
        )
        observations.append(obs)

        # SPF Finding
        if spf_error is not None:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-spf-err-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="dns_spf_missing",
                    status=FindingStatus.inconclusive,
                    severity=None,
                    confidence=Confidence.low,
                    rationale=f"DNS TXT lookup for '{domain}' failed ({spf_error}); SPF presence cannot be determined.",
                    reason_code="spf_lookup_failed",
                    verification_predicate="dns_txt_lookup_succeeded == True",
                    references=["CWE-290", "OWASP-A07:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"spf_{domain}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        elif not spf_records:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-spf-missing-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="dns_spf_missing",
                    status=FindingStatus.confirmed,
                    severity="low",
                    confidence=Confidence.high,
                    rationale=(
                        f"Domain '{domain}' lacks an SPF record (v=spf1). "
                        "Framing: Email spoofing surface; does not indicate the web application itself is compromised."
                    ),
                    reason_code="spf_record_missing",
                    verification_predicate="len(spf_records) == 0",
                    references=["CWE-290", "OWASP-A07:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"spf_{domain}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        else:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-spf-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="dns_spf_missing",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=f"Domain '{domain}' has an SPF record configured.",
                    reason_code="spf_record_present",
                    verification_predicate="len(spf_records) > 0",
                    references=["CWE-290", "OWASP-A07:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"spf_{domain}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        # DMARC Finding
        if dmarc_error is not None:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-dmarc-err-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="dns_dmarc_missing",
                    status=FindingStatus.inconclusive,
                    severity=None,
                    confidence=Confidence.low,
                    rationale=f"DNS TXT lookup for '{dmarc_host}' failed ({dmarc_error}); DMARC presence cannot be determined.",
                    reason_code="dmarc_lookup_failed",
                    verification_predicate="dns_txt_lookup_succeeded == True",
                    references=["CWE-290", "OWASP-A07:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"dmarc_{domain}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        elif not dmarc_records:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-dmarc-missing-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="dns_dmarc_missing",
                    status=FindingStatus.confirmed,
                    severity="low",
                    confidence=Confidence.high,
                    rationale=(
                        f"Domain '{domain}' lacks a DMARC policy record at {dmarc_host}. "
                        "Framing: Email spoofing surface; does not indicate the web application itself is compromised."
                    ),
                    reason_code="dmarc_record_missing",
                    verification_predicate="len(dmarc_records) == 0",
                    references=["CWE-290", "OWASP-A07:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"dmarc_{domain}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        else:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-dmarc-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="dns_dmarc_missing",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=f"Domain '{domain}' has a DMARC policy record configured.",
                    reason_code="dmarc_record_present",
                    verification_predicate="len(dmarc_records) > 0",
                    references=["CWE-290", "OWASP-A07:2021"],
                    target_origin=ctx.target.origin,
                    stable_key=f"dmarc_{domain}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        return CheckResult(observations=observations, findings=findings)
