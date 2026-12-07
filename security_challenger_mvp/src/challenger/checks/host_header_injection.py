"""Host header injection detection.

Detection principle: many applications build absolute URLs (password-reset
links, canonical links, redirects) from the Host or X-Forwarded-Host header.
We send a request with a UNIQUE non-routable .invalid marker host:
  - CONFIRMED (medium): only when the marker is reflected into a ``Location``
    response header OR a generated link / absolute URL in the response body
    (e.g. ``href``, ``src``, ``action``, or ``https://<marker>``).
  - CANDIDATE (severity=None): when only bare reflection occurs in a
    non-Location header or plain text / echo body without forming a redirect
    target or generated link.
  - REJECTED: when the marker is not reflected at all.
"""

from __future__ import annotations

import re
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import get_baseline_response, injection_gates
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity


def _body_has_generated_link(body_text: str, marker_host: str) -> bool:
    escaped = re.escape(marker_host)
    link_re = re.compile(
        rf"""(?:https?:)?//[^\s"'<>]*{escaped}|"""
        rf"""(?:href|src|action)\s*=\s*["']?[^"'>\s]*{escaped}""",
        re.IGNORECASE,
    )
    return bool(link_re.search(body_text or ""))


class HostHeaderInjectionCheck(Check):
    """Host header injection check.

    Kill-chain phase: delivery — bounded configuration probe.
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

        confirmed_hit: tuple[str, str] | None = None
        bare_hit: tuple[str, str] | None = None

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
                return CheckResult(observations=observations, findings=findings)

            probe_text = probe.body.decode("utf-8", errors="replace")

            for hname, hval in probe.headers:
                if marker_host in hval and marker_host not in str(baseline_headers.get(hname.lower(), "")):
                    if hname.lower() == "location":
                        confirmed_hit = (variant, "response_header:location")
                        break
                    elif bare_hit is None:
                        bare_hit = (variant, f"response_header:{hname.lower()}")

            if confirmed_hit is None and marker_host in probe_text and marker_host not in baseline_text:
                if _body_has_generated_link(probe_text, marker_host):
                    confirmed_hit = (variant, "body_absolute_url")
                elif bare_hit is None:
                    bare_hit = (variant, "body_bare_reflection")

            if confirmed_hit is not None:
                break

        obs_id = f"{ctx.run_id}-obs-hosthdr-{uuid.uuid4().hex[:6]}"
        finding_id = f"{ctx.run_id}-find-hosthdr"
        stable_key = "host_header_injection"

        if confirmed_hit is not None:
            variant, channel = confirmed_hit
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="host_header_reflected",
                evidence={
                    "header_variant": variant,
                    "reflection_channel": channel,
                    "marker_host": marker_host,
                    "bare_only": False,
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
                        f"{channel.replace('_', ' ')} as a redirect or generated URL using a "
                        "non-routable marker host. Marker used a .invalid domain; no external "
                        "server was contacted. (CWE-644)"
                    ),
                    verification_predicate="marker_host_in_location_or_generated_link == True",
                    observation_ids=[obs_id],
                    reason_code="host_header_reflected",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="host_header_injection",
                    target_origin=ctx.target.origin,
                    stable_key=stable_key,
                )
            )
        elif bare_hit is not None:
            variant, channel = bare_hit
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="host_header_reflected",
                evidence={
                    "header_variant": variant,
                    "reflection_channel": channel,
                    "marker_host": marker_host,
                    "bare_only": True,
                },
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.candidate,
                    severity=None,
                    confidence=Confidence.medium,
                    rationale=(
                        f"The {variant.replace('_', '-')} header marker appeared as a bare reflection "
                        f"({channel}), not in a Location redirect or generated link — reported as "
                        "candidate pending impact verification. (CWE-644)"
                    ),
                    verification_predicate="marker_host_in_location_or_generated_link == True",
                    observation_ids=[obs_id],
                    reason_code="host_header_bare_reflection",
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
