"""Host header injection detection.

Detection principle: many applications build absolute URLs (password-reset
links, canonical links, redirects) from the Host or X-Forwarded-Host header.
We send a request with a UNIQUE marker host and confirm only when the marker
appears in:
  - response headers (Location, Refresh), or
  - response body absolute URLs (href/src/action attributes)

The marker host is always a .invalid subdomain — it can never resolve to a
real attacker server, so a confirmed finding is proof of reflection without
any live callback.

SAFETY & OPERATIONAL GUARANTEES:
- Disabled by default; requires checks.host_header_injection.enabled +
  authorization.acknowledged.
- Marker host is a RFC-2606 .invalid domain — non-routable by design.
- One probe per header variant (Host, X-Forwarded-Host); read-only GET.
- Evidence stores the reflection channel and marker host, never bodies.
"""

import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import get_baseline_response, injection_gates
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity


class HostHeaderInjectionCheck(Check):
    """Host header injection check.

    Kill-chain phase: delivery — bounded configuration probe (the reflection
    itself is observed; downstream abuse like reset poisoning is not tested).
    """

    name: str = "host_header_injection"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "host_header_injection", None)
        gated = injection_gates(ctx, self.name, cfg)
        if gated is not None:
            return gated

        baseline, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err
        baseline_text = baseline.body.decode("utf-8", errors="replace")
        baseline_headers = {k.lower(): v for k, v in baseline.headers}

        observations: list[Observation] = []
        findings: list[Finding] = []

        token = uuid.uuid4().hex[:8]
        marker_host = f"challenger-{token}.host-header-check.invalid"

        variants = [
            ("host", [("Host", marker_host)]),
            ("x_forwarded_host", [("X-Forwarded-Host", marker_host)]),
        ]

        hit: tuple[str, str] | None = None  # (variant, channel)

        for variant, headers in variants:
            try:
                probe = ctx.transport.request("GET", ctx.target, headers=headers)
            except Exception as exc:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-hosthdr-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="host_header_probe_error",
                    evidence={"error": str(exc)},
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(err_obs)
                findings.append(
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="probe_request_failed",
                        message=f"Host header probe failed: {exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                break

            probe_text = probe.body.decode("utf-8", errors="replace")

            # Channel 1: response headers (Location/Refresh etc.)
            for hname, hval in probe.headers:
                if marker_host in hval and marker_host not in str(baseline_headers.get(hname.lower(), "")):
                    hit = (variant, f"response_header:{hname.lower()}")
                    break
            # Channel 2: body absolute URLs
            if hit is None and marker_host in probe_text and marker_host not in baseline_text:
                hit = (variant, "body_absolute_url")
            if hit is not None:
                break

        obs_id = f"{ctx.run_id}-obs-hosthdr-{uuid.uuid4().hex[:6]}"
        finding_id = f"{ctx.run_id}-find-hosthdr"
        stable_key = "host_header_injection"

        if hit is not None:
            variant, channel = hit
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="host_header_reflected",
                evidence={
                    "header_variant": variant,
                    "reflection_channel": channel,
                    "marker_host": marker_host,
                },
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity.medium,
                    confidence=Confidence.high,
                    rationale=(
                        f"The {variant.replace('_', '-')} header value was reflected into the "
                        f"{channel.replace('_', ' ')} with a non-routable marker host. The application "
                        "trusts attacker-controlled host headers when generating URLs — enabling "
                        "password-reset poisoning and cache poisoning scenarios. Marker used a .invalid "
                        "domain; no external server was contacted. (CWE-644)"
                    ),
                    verification_predicate="marker_host_reflected == True",
                    observation_ids=[obs_id],
                    reason_code="host_header_reflected",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="host_header_injection",
                    target_origin=ctx.target.origin,
                    stable_key=stable_key,
                )
            )
        else:
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="host_header_not_reflected",
                evidence={"marker_host": marker_host},
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=(
                        "Marker host sent via Host and X-Forwarded-Host was not reflected in response "
                        "headers or body URLs; this does not prove the application ignores host headers "
                        "in all code paths."
                    ),
                    verification_predicate="marker_host_reflected == False",
                    observation_ids=[obs_id],
                    reason_code="host_header_not_reflected",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="host_header_injection",
                    target_origin=ctx.target.origin,
                    stable_key=stable_key,
                )
            )

        return CheckResult(observations=observations, findings=findings)
