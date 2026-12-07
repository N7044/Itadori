from typing import Any
import re

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

MIN_HSTS_MAX_AGE = 15_552_000  # 180 days


def _weak_csp_reasons(raw_csp: str) -> list[str]:
    """Identify weak CSP directives/sources (wildcard, unsafe-inline, unsafe-eval, data:/http:)."""
    reasons: list[str] = []
    watched = {"default-src", "script-src", "script-src-elem"}
    for part in (raw_csp or "").split(";"):
        tokens = [t.strip().lower() for t in part.strip().split() if t.strip()]
        if not tokens:
            continue
        directive = tokens[0]
        if directive not in watched:
            continue
        sources = tokens[1:]
        has_strict = "'strict-dynamic'" in sources
        for tok in sources:
            if tok == "*":
                reasons.append(f"{directive}:*")
            elif tok == "'unsafe-inline'" and not has_strict:
                reasons.append(f"{directive}:'unsafe-inline'")
            elif tok == "'unsafe-eval'":
                reasons.append(f"{directive}:'unsafe-eval'")
            elif tok in ("data:", "http:"):
                reasons.append(f"{directive}:{tok}")
    return list(dict.fromkeys(reasons))


class HeadersCheck:
    """Evaluates security headers against baseline defense recommendations."""

    name: str = "headers"
    required: bool = True

    def run(self, ctx: CheckContext) -> CheckResult:
        result = CheckResult()
        accepted_absent = {h.lower() for h in ctx.config.checks.headers.accepted_absent}

        # Check for 3xx or 5xx status codes
        non_200_note = None
        if 300 <= ctx.response.status_code < 400:
            non_200_note = "non_200_response (redirect returned as-is)"
        elif ctx.response.status_code >= 500:
            non_200_note = "non_200_response (server error)"

        # Helper to sanitize header values for evidence (<= 200 chars)
        def sanitize_val(val: str) -> str:
            clean = val.replace("\r", " ").replace("\n", " ").strip()
            return clean[:200]

        def absent_finding(cand: Finding, display: str, accepted_key: str, severity: Severity) -> Finding:
            """Outcome for 'header absent' — confirmed only on a final (2xx) response.

            On a redirect or 5xx the absent header says nothing about the real
            page behind it (the transport deliberately does not follow redirects
            for check evaluation), so confirming a misconfiguration from it is a
            false positive. Stay inconclusive instead; evidence keeps the
            status_note so the reason is auditable.
            """
            if accepted_key in accepted_absent:
                return cand.transition(
                    FindingStatus.rejected,
                    rationale=f"Configuration finding: {display} header is absent but listed as accepted absent",
                    reason_code="configured_exception",
                )
            if non_200_note:
                return cand.transition(
                    FindingStatus.inconclusive,
                    rationale=(
                        f"Configuration finding: {display} header is absent on a {non_200_note}; "
                        "the final destination response was not evaluated, so absence is not confirmed"
                    ),
                    reason_code="non_200_response",
                )
            return cand.transition(
                FindingStatus.confirmed,
                severity=severity,
                rationale=f"Configuration finding: {display} header is absent",
            )

        # -------------------------------------------------------------
        # Rule 1: Content-Security-Policy (CSP)
        # -------------------------------------------------------------
        csp_headers = ctx.response.get_all("Content-Security-Policy")
        csp_count = len(csp_headers)
        csp_sanitized = [sanitize_val(v) for v in csp_headers]
        weak_csp = (
            _weak_csp_reasons(csp_headers[0])
            if csp_count > 0 and len(set(v.strip().lower() for v in csp_headers)) == 1
            else []
        )

        obs_csp_evidence: dict[str, Any] = {
            "header": "Content-Security-Policy",
            "count": csp_count,
            "values": csp_sanitized,
        }
        if weak_csp:
            obs_csp_evidence["weak_directives"] = weak_csp
        if non_200_note:
            obs_csp_evidence["status_note"] = non_200_note

        obs_csp = Observation(
            id=f"{ctx.run_id}-obs-csp",
            run_id=ctx.run_id,
            check=self.name,
            kind="content_security_policy",
            timestamp=ctx.current_iso_timestamp,
            evidence=obs_csp_evidence,
            body_truncated=ctx.response.body_truncated,
        )
        result.observations.append(obs_csp)

        cand_csp = Finding(
            id=f"{ctx.run_id}-find-csp",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Configuration finding: Content-Security-Policy evaluation",
            verification_predicate="header_present == True",
            observation_ids=[obs_csp.id],
            timestamp=ctx.current_iso_timestamp,
            rule_id="content_security_policy",
            target_origin=ctx.target.origin,
            stable_key="content-security-policy",
        )

        if csp_count == 0:
            result.findings.append(
                absent_finding(cand_csp, "Content-Security-Policy", "content-security-policy", Severity.low)
            )
        elif len(set(v.strip().lower() for v in csp_headers)) > 1:
            result.findings.append(
                cand_csp.transition(
                    FindingStatus.inconclusive,
                    rationale="Configuration finding: Conflicting duplicate Content-Security-Policy headers observed",
                    reason_code="conflicting_duplicates",
                )
            )
        else:
            if weak_csp and "content-security-policy" not in accepted_absent and not non_200_note:
                result.findings.append(
                    cand_csp.transition(
                        FindingStatus.confirmed,
                        severity=Severity.low,
                        rationale=(
                            "Configuration finding: Content-Security-Policy header is present but "
                            f"contains weak directive value(s): {', '.join(weak_csp)}"
                        ),
                        reason_code="weak_csp",
                    )
                )
            else:
                result.findings.append(
                    cand_csp.transition(
                        FindingStatus.rejected,
                        rationale="Configuration finding: Content-Security-Policy header is present",
                    )
                )

        # -------------------------------------------------------------
        # Rule 2: Strict-Transport-Security (HSTS)
        # -------------------------------------------------------------
        hsts_headers = ctx.response.get_all("Strict-Transport-Security")
        hsts_count = len(hsts_headers)
        hsts_sanitized = [sanitize_val(v) for v in hsts_headers]

        obs_hsts_evidence: dict[str, Any] = {
            "header": "Strict-Transport-Security",
            "count": hsts_count,
            "values": hsts_sanitized,
        }
        if non_200_note:
            obs_hsts_evidence["status_note"] = non_200_note

        obs_hsts = Observation(
            id=f"{ctx.run_id}-obs-hsts",
            run_id=ctx.run_id,
            check=self.name,
            kind="strict_transport_security",
            timestamp=ctx.current_iso_timestamp,
            evidence=obs_hsts_evidence,
            body_truncated=ctx.response.body_truncated,
        )
        result.observations.append(obs_hsts)

        cand_hsts = Finding(
            id=f"{ctx.run_id}-find-hsts",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Configuration finding: Strict-Transport-Security evaluation",
            verification_predicate="header_present == True and max_age >= 15552000",
            observation_ids=[obs_hsts.id],
            timestamp=ctx.current_iso_timestamp,
            rule_id="strict_transport_security",
            target_origin=ctx.target.origin,
            stable_key="strict-transport-security",
        )

        if hsts_count == 0:
            result.findings.append(
                absent_finding(cand_hsts, "Strict-Transport-Security", "strict-transport-security", Severity.low)
            )
        elif len(set(v.strip().lower() for v in hsts_headers)) > 1:
            result.findings.append(
                cand_hsts.transition(
                    FindingStatus.inconclusive,
                    rationale="Configuration finding: Conflicting duplicate Strict-Transport-Security headers observed",
                    reason_code="conflicting_duplicates",
                )
            )
        else:
            raw_hsts = hsts_headers[0]
            m = re.search(r"\bmax-age\s*=\s*(\d+)", raw_hsts, re.IGNORECASE)
            max_age = int(m.group(1)) if m else -1
            if max_age < MIN_HSTS_MAX_AGE:
                result.findings.append(
                    cand_hsts.transition(
                        FindingStatus.confirmed,
                        severity=Severity.low,
                        rationale="Configuration finding: Strict-Transport-Security max-age is shorter than recommended 180 days (15552000s)",
                        reason_code="hsts_short_max_age",
                    )
                )
            else:
                result.findings.append(
                    cand_hsts.transition(
                        FindingStatus.rejected,
                        rationale="Configuration finding: Strict-Transport-Security header is present with compliant max-age",
                    )
                )

        # -------------------------------------------------------------
        # Rule 3: X-Content-Type-Options (XCTO)
        # -------------------------------------------------------------
        xcto_headers = ctx.response.get_all("X-Content-Type-Options")
        xcto_count = len(xcto_headers)
        xcto_sanitized = [sanitize_val(v) for v in xcto_headers]

        obs_xcto_evidence: dict[str, Any] = {
            "header": "X-Content-Type-Options",
            "count": xcto_count,
            "values": xcto_sanitized,
        }
        if non_200_note:
            obs_xcto_evidence["status_note"] = non_200_note

        obs_xcto = Observation(
            id=f"{ctx.run_id}-obs-xcto",
            run_id=ctx.run_id,
            check=self.name,
            kind="x_content_type_options",
            timestamp=ctx.current_iso_timestamp,
            evidence=obs_xcto_evidence,
            body_truncated=ctx.response.body_truncated,
        )
        result.observations.append(obs_xcto)

        cand_xcto = Finding(
            id=f"{ctx.run_id}-find-xcto",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Configuration finding: X-Content-Type-Options evaluation",
            verification_predicate="header_value.lower() == 'nosniff'",
            observation_ids=[obs_xcto.id],
            timestamp=ctx.current_iso_timestamp,
            rule_id="x_content_type_options",
            target_origin=ctx.target.origin,
            stable_key="x-content-type-options",
        )

        if xcto_count == 0:
            result.findings.append(
                absent_finding(cand_xcto, "X-Content-Type-Options", "x-content-type-options", Severity.low)
            )
        elif len(set(v.strip().lower() for v in xcto_headers)) > 1:
            result.findings.append(
                cand_xcto.transition(
                    FindingStatus.inconclusive,
                    rationale="Configuration finding: Conflicting duplicate X-Content-Type-Options headers observed",
                    reason_code="conflicting_duplicates",
                )
            )
        elif xcto_headers[0].strip().lower() == "nosniff":
            result.findings.append(
                cand_xcto.transition(
                    FindingStatus.rejected,
                    rationale="Configuration finding: X-Content-Type-Options header is set to nosniff",
                )
            )
        else:
            result.findings.append(
                cand_xcto.transition(
                    FindingStatus.confirmed,
                    severity=Severity.low,
                    rationale=f"Configuration finding: X-Content-Type-Options header is not 'nosniff' (got '{sanitize_val(xcto_headers[0])}')",
                )
            )

        # -------------------------------------------------------------
        # Rule 4: Frame Protection (CSP frame-ancestors OR XFO DENY/SAMEORIGIN)
        # -------------------------------------------------------------
        xfo_headers = ctx.response.get_all("X-Frame-Options")
        xfo_count = len(xfo_headers)
        xfo_sanitized = [sanitize_val(v) for v in xfo_headers]

        has_frame_ancestors = any("frame-ancestors" in v.lower() for v in csp_headers)
        has_xfo_deny_or_sameorigin = any(
            v.strip().upper() in ("DENY", "SAMEORIGIN") for v in xfo_headers
        )

        obs_frame_evidence: dict[str, Any] = {
            "has_csp_frame_ancestors": has_frame_ancestors,
            "x_frame_options_count": xfo_count,
            "x_frame_options_values": xfo_sanitized,
        }
        if non_200_note:
            obs_frame_evidence["status_note"] = non_200_note

        obs_frame = Observation(
            id=f"{ctx.run_id}-obs-frame-protection",
            run_id=ctx.run_id,
            check=self.name,
            kind="frame_protection",
            timestamp=ctx.current_iso_timestamp,
            evidence=obs_frame_evidence,
            body_truncated=ctx.response.body_truncated,
        )
        result.observations.append(obs_frame)

        cand_frame = Finding(
            id=f"{ctx.run_id}-find-frame-protection",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Configuration finding: Frame protection evaluation",
            verification_predicate="has_frame_ancestors or has_xfo_deny_or_sameorigin",
            observation_ids=[obs_frame.id],
            timestamp=ctx.current_iso_timestamp,
            rule_id="frame_protection",
            target_origin=ctx.target.origin,
            stable_key="frame_protection",
        )

        if has_frame_ancestors or has_xfo_deny_or_sameorigin:
            result.findings.append(
                cand_frame.transition(
                    FindingStatus.rejected,
                    rationale="Configuration finding: Frame protection is effectively configured",
                )
            )
        elif xfo_count > 1 and len(set(v.strip().lower() for v in xfo_headers)) > 1:
            result.findings.append(
                cand_frame.transition(
                    FindingStatus.inconclusive,
                    rationale="Configuration finding: Conflicting duplicate X-Frame-Options headers observed",
                    reason_code="conflicting_duplicates",
                )
            )
        elif "x-frame-options" in accepted_absent:
            result.findings.append(
                cand_frame.transition(
                    FindingStatus.rejected,
                    rationale="Configuration finding: Frame protection header is absent but listed as accepted absent",
                    reason_code="configured_exception",
                )
            )
        elif non_200_note:
            result.findings.append(
                cand_frame.transition(
                    FindingStatus.inconclusive,
                    rationale=(
                        f"Configuration finding: Neither CSP frame-ancestors nor X-Frame-Options (DENY/SAMEORIGIN) "
                        f"observed on a {non_200_note}; the final destination response was not evaluated, "
                        "so absence is not confirmed"
                    ),
                    reason_code="non_200_response",
                )
            )
        else:
            result.findings.append(
                cand_frame.transition(
                    FindingStatus.confirmed,
                    severity=Severity.medium,
                    rationale="Configuration finding: Neither CSP frame-ancestors nor X-Frame-Options (DENY/SAMEORIGIN) is configured",
                )
            )

        # -------------------------------------------------------------
        # Rule 5: Referrer-Policy
        # -------------------------------------------------------------
        ref_headers = ctx.response.get_all("Referrer-Policy")
        ref_count = len(ref_headers)
        ref_sanitized = [sanitize_val(v) for v in ref_headers]

        obs_ref_evidence: dict[str, Any] = {
            "header": "Referrer-Policy",
            "count": ref_count,
            "values": ref_sanitized,
        }
        if non_200_note:
            obs_ref_evidence["status_note"] = non_200_note

        obs_ref = Observation(
            id=f"{ctx.run_id}-obs-referrer-policy",
            run_id=ctx.run_id,
            check=self.name,
            kind="referrer_policy",
            timestamp=ctx.current_iso_timestamp,
            evidence=obs_ref_evidence,
            body_truncated=ctx.response.body_truncated,
        )
        result.observations.append(obs_ref)

        cand_ref = Finding(
            id=f"{ctx.run_id}-find-referrer-policy",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Configuration finding: Referrer-Policy evaluation",
            verification_predicate="header_present == True",
            observation_ids=[obs_ref.id],
            timestamp=ctx.current_iso_timestamp,
            rule_id="referrer_policy",
            target_origin=ctx.target.origin,
            stable_key="referrer-policy",
        )

        if ref_count == 0:
            result.findings.append(
                absent_finding(cand_ref, "Referrer-Policy", "referrer-policy", Severity.low)
            )
        elif len(set(v.strip().lower() for v in ref_headers)) > 1:
            result.findings.append(
                cand_ref.transition(
                    FindingStatus.inconclusive,
                    rationale="Configuration finding: Conflicting duplicate Referrer-Policy headers observed",
                    reason_code="conflicting_duplicates",
                )
            )
        else:
            result.findings.append(
                cand_ref.transition(
                    FindingStatus.rejected,
                    rationale="Configuration finding: Referrer-Policy header is present",
                )
            )

        return result
