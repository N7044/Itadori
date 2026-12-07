"""CRLF injection / HTTP response splitting detection.

Detection principle: inject URL-encoded CR+LF sequences into parameter
values. If the application reflects the value into a response header WITHOUT
sanitizing line breaks, the response gains an attacker-controlled header.
Confirmation requires the probe response to carry a header that contains our
unique token while the baseline response does not.

Payload families:
  - %0d%0a (standard URL-encoded CRLF)
  - %0D%0A (uppercase variant)
  - %250d%250a (double-encoded, bypasses single-decode filters)

SAFETY & OPERATIONAL GUARANTEES:
- Disabled by default; requires checks.crlf_injection.enabled +
  authorization.acknowledged.
- INERT MARKER HEADERS ONLY: the injected header is X-Challenger-CRLF with a
  random token value. Never injects Set-Cookie, Location, HTML bodies, or
  anything that could poison caches or sessions.
- Tests only parameters present in the target query string or listed in
  checks.crlf_injection.parameters.
- Evidence stores only the parameter and payload family. Full header lists
  are NEVER stored.
"""

import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import (
    get_baseline_response,
    injection_gates,
    iter_probe_points,
    send_probe,
)
from challenger.checks.probe_helpers import (
    get_point_baseline,
    is_root_query_point,
    refute_point,
    slug_for_point,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse, Target
from challenger.verification.refute import apply_outcome

_MARKER_HEADER = "x-challenger-crlf"

# (payload_family, payload_template) — {token} is replaced per probe.
# Payloads are inserted into the query string RAW (pre-encoded): the whole
# point is to control exactly which byte sequence reaches the server.
_PAYLOADS: list[tuple[str, str]] = [
    ("encoded_crlf", "%0d%0aX-Challenger-CRLF: {token}"),
    ("encoded_crlf_upper", "%0D%0AX-Challenger-CRLF: {token}"),
    ("double_encoded_crlf", "%250d%250aX-Challenger-CRLF: {token}"),
    ("encoded_crlf_sp", "%0d%0aX-Challenger-CRLF:%20{token}"),
    ("encoded_crlf_upper_sp", "%0D%0AX-Challenger-CRLF:%20{token}"),
]
_BODY_PAYLOADS: list[tuple[str, str]] = [
    ("raw_crlf", "challenger\r\nX-Challenger-CRLF: {token}"),
    ("encoded_crlf", "%0d%0aX-Challenger-CRLF:%20{token}"),
]


def _build_raw_probe_target(ctx: CheckContext, param: str, raw_value: str) -> Target:
    """Build a probe target with `raw_value` inserted into the query string
    WITHOUT re-encoding (payloads are already percent-encoded by design)."""
    pairs = (
        urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
        if ctx.target.query
        else []
    )
    parts: list[str] = []
    found = False
    for k, v in pairs:
        if k == param:
            parts.append(f"{urllib.parse.quote(k, safe='')}={raw_value}")
            found = True
        else:
            parts.append(f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}")
    if not found:
        parts.append(f"{urllib.parse.quote(param, safe='')}={raw_value}")
    return Target(
        scheme=ctx.target.scheme,
        hostname=ctx.target.hostname,
        port=ctx.target.port,
        path=ctx.target.path,
        query="&".join(parts),
    )


def _header_carries_token(resp, token: str) -> bool:
    for name, value in resp.headers:
        if name.lower() == _MARKER_HEADER and token in value:
            return True
    return False


class CRLFInjectionCheck(Check):
    """CRLF injection confirmation check.

    Kill-chain phase: exploitation_confirmation — a new attacker-controlled
    response header is proof the injection reached the HTTP layer.
    """

    name: str = "crlf_injection"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "crlf_injection", None)
        gated = injection_gates(ctx, self.name, cfg)
        if gated is not None:
            return gated

        points = iter_probe_points(
            ctx,
            getattr(cfg, "parameters", None),
            include_locations=("query", "json", "form", "multipart"),
        )
        if not points:
            return CheckResult()

        baseline, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err

        observations: list[Observation] = []
        findings: list[Finding] = []
        baseline_cache: dict[tuple[str, str, str], NetworkResponse] = {}

        for endpoint, location, param in points:
            ep_base, base_exc = get_point_baseline(
                ctx, endpoint, location, param, baseline, baseline_cache
            )
            tag, skey_suffix, target_url = slug_for_point(ctx, endpoint, location, param)
            extra_finding_kwargs: dict = {"target_url": target_url} if target_url else {}
            if ep_base is None:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-crlf-{tag}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="crlf_probe_error",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "error": str(base_exc),
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(err_obs)
                findings.append(
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="probe_request_failed",
                        message=f"CRLF baseline for {location} parameter '{param}' failed: {base_exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            token = uuid.uuid4().hex[:10]
            hit_family: str | None = None
            probe_failed = False
            payload_list = _PAYLOADS if location == "query" else _BODY_PAYLOADS

            for family, template in payload_list:
                payload = template.format(token=token)
                try:
                    if is_root_query_point(ctx, endpoint, location):
                        probe_target = _build_raw_probe_target(ctx, param, payload)
                        probe_resp = ctx.transport.request("GET", probe_target)
                    else:
                        probe_resp = send_probe(
                            ctx,
                            endpoint,
                            location,
                            param,
                            payload,
                            raw_query=(location == "query"),
                        )
                except Exception as exc:
                    err_obs = Observation(
                        id=f"{ctx.run_id}-obs-crlf-{tag}-{uuid.uuid4().hex[:6]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="crlf_probe_error",
                        evidence={
                            "parameter": param,
                            "location": location,
                            "endpoint": endpoint.url,
                            "error": str(exc),
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(err_obs)
                    findings.append(
                        make_error_finding(
                            ctx,
                            check_name=self.name,
                            reason_code="probe_request_failed",
                            message=f"CRLF probe for {location} parameter '{param}' failed: {exc}",
                            observation_ids=[err_obs.id],
                        )
                    )
                    probe_failed = True
                    break

                if _header_carries_token(probe_resp, token) and not _header_carries_token(
                    ep_base, token
                ):
                    hit_family = family
                    break

            if probe_failed and hit_family is None:
                continue

            obs_id = f"{ctx.run_id}-obs-crlf-{tag}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-crlf-{tag}"
            stable_key = f"crlf_{skey_suffix}"

            if hit_family is not None:
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="crlf_header_injected",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "payload_family": hit_family,
                        "injected_header": "X-Challenger-CRLF",
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                status = FindingStatus.confirmed
                severity = Severity.medium
                reason_code = "crlf_header_injected"
                rationale = (
                    f"CRLF sequence in {location} parameter '{param}' (family: {hit_family}) split the "
                    "HTTP response: a new attacker-controlled header appeared in the probe "
                    "response and not in baseline. Only an inert marker header was injected. (CWE-113)"
                )
                outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r, tok=token: _header_carries_token(r, tok),
                )
                if benign_reproduced:
                    status = FindingStatus.rejected
                    severity = None
                    reason_code = "crlf_benign_reproduced"
                    rationale = (
                        f"Header marker reproduced on benign control input for {location} parameter '{param}'; CRLF refuted."
                    )
                elif outcome is not None:
                    obs.evidence["refute_votes"] = [
                        {"name": v.name, "reproduced_signal": v.reproduced_signal, "detail": v.detail}
                        for v in outcome.votes
                    ]
                    status, severity, reason_code, rationale = apply_outcome(
                        status, severity, reason_code, rationale, outcome
                    )

                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=status,
                        severity=severity,
                        confidence=Confidence.high,
                        rationale=rationale,
                        verification_predicate="injected_header_present_in_probe_and_absent_in_baseline == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="crlf_header_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            else:
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="crlf_no_injection",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                    },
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
                            f"No CRLF response splitting observed for {location} parameter '{param}' across all "
                            "payload families; this does not show the parameter is safe."
                        ),
                        verification_predicate="injected_header_present_in_probe_and_absent_in_baseline == False",
                        observation_ids=[obs_id],
                        reason_code="no_crlf_injection",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="crlf_header_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
