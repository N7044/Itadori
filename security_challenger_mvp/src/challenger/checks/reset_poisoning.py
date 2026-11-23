"""Password-reset poisoning: Host-header abuse of reset-link generation.

Attack flow: many applications build "click here to reset your password"
links from the incoming request's Host (or X-Forwarded-Host) header. An
attacker who submits a victim's email with a forged Host gets the reset email
to contain a link pointing at the ATTACKER's domain — the victim clicks it,
the token leaks, account taken over.

Black-box proof (honest about its boundary): we submit the reset form with a
unique canary host and look for that host inside reset-style links in the
HTTP response. Reflection proves the link-generation flaw. The true email
channel (did the victim's mailbox receive a poisoned link?) is not visible to
a black-box scanner and is stated as a limitation, matching how the SSRF
check documents its own boundaries.
"""

from __future__ import annotations

import re
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

_LINK_WITH_HOST_TEMPLATE = r"https?://{host}[^\s\"'<>]*"
_RESET_HINT_RE = re.compile(r"reset|recover|forgot|token", re.IGNORECASE)


class ResetPoisoningCheck:
    """Detect Host-header poisoning of password-reset link generation."""

    name = "reset_poisoning"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "reset_poisoning", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None or not ctx.target:
            return CheckResult()

        reset_paths = getattr(cfg, "reset_paths", None) or [
            "/reset", "/forgot-password", "/password/reset", "/auth/forgot",
        ]
        username_field = getattr(cfg, "username_field", "email") or "email"
        username_value = getattr(cfg, "username_value", "test@example.com") or "test@example.com"

        token = uuid.uuid4().hex[:8]
        # Canary must NOT contain reset keywords or every reflected link would
        # look like a reset link (the hint regex scans the full URL).
        canary_host = f"link-canary-{token}.example.com"
        body = f"{username_field}={username_value}".encode("utf-8")

        observations: list[Observation] = []
        findings: list[Finding] = []

        for path in reset_paths:
            for header_name in ("Host", "X-Forwarded-Host"):
                target = Target(
                    scheme=ctx.target.scheme,
                    hostname=ctx.target.hostname,
                    port=ctx.target.port,
                    path=path,
                )
                try:
                    resp = ctx.transport.request(
                        "POST",
                        target,
                        headers=[
                            (header_name, canary_host),
                            ("Content-Type", "application/x-www-form-urlencoded"),
                        ],
                        body=body,
                    )
                except Exception:
                    continue

                body_text = resp.body.decode("utf-8", errors="replace")
                link_re = re.compile(
                    _LINK_WITH_HOST_TEMPLATE.format(host=re.escape(canary_host)),
                    re.IGNORECASE,
                )
                reflected_links = link_re.findall(body_text)
                reset_link_hits = [u for u in reflected_links if _RESET_HINT_RE.search(u)]

                obs_id = f"{ctx.run_id}-obs-reset-{uuid.uuid4().hex[:8]}"
                observations.append(
                    Observation(
                        id=obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        timestamp=ctx.current_iso_timestamp,
                        kind="reset_poisoning_probe",
                        evidence={
                            "path": path,
                            "header": header_name,
                            "canary_host": canary_host,
                            "status_code": resp.status_code,
                            "canary_reflected": bool(reflected_links),
                            "reset_links_with_canary": reset_link_hits[:5],
                        },
                        body_truncated=False,
                    )
                )

                if reset_link_hits:
                    findings.append(
                        Finding(
                            id=f"{ctx.run_id}-find-reset-{uuid.uuid4().hex[:8]}",
                            run_id=ctx.run_id,
                            check=self.name,
                            rule_id="reset_poisoning_host_header",
                            status=FindingStatus.confirmed,
                            severity="high",
                            confidence=Confidence.high,
                            rationale=(
                                f"Password-reset endpoint '{path}' generated a reset link "
                                f"using the attacker-controlled {header_name} header "
                                f"('{reset_link_hits[0]}'). A poisoned reset email would "
                                "send the victim's token to the attacker's domain."
                            ),
                            reason_code="reset_link_uses_injected_host",
                            verification_predicate=(
                                "reset_link_contains_canary_host == True"
                            ),
                            references=["CWE-640", "CWE-20", "OWASP-A07:2021"],
                            target_origin=ctx.target.origin,
                            stable_key=f"reset_poisoning_{path}_{header_name.lower()}",
                            observation_ids=[obs_id],
                            timestamp=ctx.current_iso_timestamp,
                        )
                    )
                elif reflected_links:
                    findings.append(
                        Finding(
                            id=f"{ctx.run_id}-find-reset-{uuid.uuid4().hex[:8]}",
                            run_id=ctx.run_id,
                            check=self.name,
                            rule_id="reset_poisoning_host_header",
                            status=FindingStatus.inconclusive,
                            severity=None,
                            confidence=Confidence.medium,
                            rationale=(
                                f"Endpoint '{path}' reflected the injected {header_name} "
                                "in generated links, but none looked like reset links — "
                                "poisoning possible but not proven for the reset flow."
                            ),
                            reason_code="host_reflected_no_reset_link",
                            verification_predicate="canary_reflected and not reset_link",
                            references=["CWE-640", "OWASP-A07:2021"],
                            target_origin=ctx.target.origin,
                            stable_key=f"reset_poisoning_{path}_{header_name.lower()}",
                            observation_ids=[obs_id],
                            timestamp=ctx.current_iso_timestamp,
                        )
                    )

        if not observations:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-reset-none",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="reset_poisoning_host_header",
                    status=FindingStatus.inconclusive,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=(
                        "No reset endpoints responded; reset poisoning could not be "
                        "evaluated. Configure checks.reset_poisoning.reset_paths."
                    ),
                    reason_code="no_reset_endpoints_found",
                    verification_predicate="endpoint_responded == False",
                    references=["CWE-640"],
                    target_origin=ctx.target.origin,
                    stable_key="reset_poisoning_none",
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        elif not findings:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-reset-rejected",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="reset_poisoning_host_header",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=(
                        "Reset endpoints did not reflect the injected host header in "
                        "generated links; reset-link poisoning not observed."
                    ),
                    reason_code="host_not_reflected",
                    verification_predicate="canary_reflected == False",
                    references=["CWE-640"],
                    target_origin=ctx.target.origin,
                    stable_key="reset_poisoning_none",
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        return CheckResult(observations=observations, findings=findings)
