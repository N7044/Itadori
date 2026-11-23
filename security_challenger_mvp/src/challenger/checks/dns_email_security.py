"""DNS Email Security check (SPF & DMARC presence).

Queries DNS TXT records via the injectable Resolver for the registrable domain.
Evaluates email spoofing surface without impacting web application operations.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation


def get_registrable_domain(hostname: str) -> str:
    """Extract registrable domain from hostname (e.g. api.example.com -> example.com)."""
    parts = hostname.lower().strip().split(".")
    if len(parts) <= 2:
        return hostname.lower().strip()

    # Handle common two-part TLDs (e.g. co.uk, com.au)
    two_part_tlds = {"co.uk", "org.uk", "gov.uk", "com.au", "net.au", "co.nz", "co.jp"}
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in two_part_tlds:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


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

        domain = get_registrable_domain(ctx.target.hostname)

        # 1. Query base domain TXT for SPF
        try:
            base_txts = resolver.resolve_txt(domain)
        except Exception:
            base_txts = []

        spf_records = [t for t in base_txts if t.strip().lower().startswith("v=spf1")]

        # 2. Query _dmarc.<domain> TXT for DMARC
        dmarc_host = f"_dmarc.{domain}"
        try:
            dmarc_txts = resolver.resolve_txt(dmarc_host)
        except Exception:
            dmarc_txts = []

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
                "dkim_note": "DKIM verification requires a domain-specific selector name and cannot be queried blindly.",
            },
            body_truncated=False,
        )
        observations.append(obs)

        # SPF Finding
        if not spf_records:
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
        if not dmarc_records:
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
