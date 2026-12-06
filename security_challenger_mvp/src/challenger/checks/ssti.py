"""Server-Side Template Injection (SSTI) detection via arithmetic evaluation.

Detection principle: template engines evaluate arithmetic expressions inside
their expression syntax. We send PAIRS of arithmetic payloads with KNOWN,
UNCOMMON 4-digit results (e.g. 97*89=8633 and 71*83=5893) across the syntaxes
of common engines (Jinja2/Twig {{}}, FreeMarker/Velocity ${}, ERB <%= %>,
EL #{}, Thymeleaf *{}). Confirmation requires BOTH results to appear as
standalone numbers in their probe responses while neither the literal payload
nor either result appears in the baseline — one short number is never enough,
because randomized page content collides with it by chance.

A second-stage discriminator probe distinguishes Jinja2-style engines
({{7*'7'}} -> '7777777') from Twig-style ({{7*'7'}} -> '49') — engine
identification sharpens the finding but is not required for confirmation.

SAFETY & OPERATIONAL GUARANTEES:
- Disabled by default; requires checks.ssti.enabled + authorization.acknowledged.
- ARITHMETIC PROBES ONLY. Never sends object-graph traversal, command
  execution, file reads, or any payload capable of side effects
  (no self.__class__, no os., no system(), no .id/.config access).
- Tests only parameters present in the target query string or listed in
  checks.ssti.parameters.
- Evidence stores only the parameter, payload syntax family, and expected
  result token. Response bodies are never stored.
"""

import re
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import (
    build_probe_target,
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
from challenger.net.transport import NetworkResponse
from challenger.verification.refute import apply_outcome

# (syntax_family, payload, expected_output, confirmation_payload,
# confirmation_output). Confirmation requires TWO distinct arithmetic pairs to
# evaluate: single short numeric outputs (e.g. 481) collide by chance with
# randomized page content (SVG particle fields, timestamps, build hashes).
# Both results are 4-digit and matched on number boundaries, never as bare
# substrings, so "0.8633" or "x5893" in page noise does not count.
_ARITHMETIC_PROBES: list[tuple[str, str, str, str, str]] = [
    ("double_brace", "{{97*89}}", "8633", "{{71*83}}", "5893"),
    ("dollar_brace", "${97*89}", "8633", "${71*83}", "5893"),
    ("erb", "<%= 97*89 %>", "8633", "<%= 71*83 %>", "5893"),
    ("el_hash", "#{97*89}", "8633", "#{71*83}", "5893"),
    ("thymeleaf", "*{97*89}", "8633", "*{71*83}", "5893"),
]


def _contains_result(text: str, expected: str) -> bool:
    """True only when `expected` appears as a standalone number.

    Boundary-matched on both sides against digits, dots and word chars so the
    expected token cannot hide inside a longer number, float coordinate, hash,
    or word. This is the core defense against random-content false positives.
    """
    return re.search(rf"(?<![\w.]){re.escape(expected)}(?![\w.])", text) is not None

# Engine discriminators, applied only after a double_brace confirmation.
_ENGINE_DISCRIMINATORS: list[tuple[str, str, str, str]] = [
    # (payload, jinja2_output, twig_output, label)
    ("{{7*'7'}}", "7777777", "49", "double_brace_string_multiply"),
]


class SSTICheck(Check):
    """Server-Side Template Injection confirmation check.

    Kill-chain phase: exploitation_confirmation — a confirmation here is
    proof the server evaluates attacker-controlled template expressions.
    """

    name: str = "ssti"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "ssti", None)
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
            if ep_base is None:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-ssti-{param}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="ssti_probe_error",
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
                        message=f"SSTI baseline for {location} parameter '{param}' failed: {base_exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            baseline_text = ep_base.body.decode("utf-8", errors="replace")
            tag, skey_suffix, target_url = slug_for_point(ctx, endpoint, location, param)
            extra_finding_kwargs: dict = {"target_url": target_url} if target_url else {}

            def _send_ssti(val: str) -> NetworkResponse:
                if is_root_query_point(ctx, endpoint, location):
                    return ctx.transport.request("GET", build_probe_target(ctx, param, val))
                return send_probe(ctx, endpoint, location, param, val)

            confirmed_family: str | None = None
            confirmed_payload: str | None = None
            confirmed_expected: tuple[str, str] | None = None

            for family, payload, expected, confirm_payload, confirm_expected in _ARITHMETIC_PROBES:
                if _contains_result(baseline_text, expected) or _contains_result(
                    baseline_text, confirm_expected
                ):
                    continue

                try:
                    probe_resp = _send_ssti(payload)
                    probe_text = probe_resp.body.decode("utf-8", errors="replace")
                    first_evaluated = (
                        _contains_result(probe_text, expected)
                        and payload not in probe_text
                    )
                    if not first_evaluated:
                        continue
                    confirm_resp = _send_ssti(confirm_payload)
                    confirm_text = confirm_resp.body.decode("utf-8", errors="replace")
                except Exception as exc:
                    err_obs = Observation(
                        id=f"{ctx.run_id}-obs-ssti-{tag}-{uuid.uuid4().hex[:6]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="ssti_probe_error",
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
                            message=f"SSTI probe for {location} parameter '{param}' failed: {exc}",
                            observation_ids=[err_obs.id],
                        )
                    )
                    break

                if (
                    _contains_result(confirm_text, confirm_expected)
                    and confirm_payload not in confirm_text
                ):
                    confirmed_family = family
                    confirmed_payload = payload
                    confirmed_expected = (expected, confirm_expected)
                    break

            obs_id = f"{ctx.run_id}-obs-ssti-{tag}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-ssti-{tag}"
            stable_key = f"ssti_{skey_suffix}"

            if confirmed_family is not None:
                assert confirmed_expected is not None
                expected, confirm_expected = confirmed_expected
                engine_hint: str | None = None
                if confirmed_family == "double_brace":
                    for dpayload, jinja_out, twig_out, _label in _ENGINE_DISCRIMINATORS:
                        if _contains_result(baseline_text, jinja_out):
                            continue
                        try:
                            dresp = _send_ssti(dpayload)
                        except Exception:
                            continue
                        dtext = dresp.body.decode("utf-8", errors="replace")
                        if _contains_result(dtext, jinja_out):
                            engine_hint = "jinja2_style"
                            break
                        if _contains_result(dtext, twig_out) and not _contains_result(
                            baseline_text, twig_out
                        ):
                            engine_hint = "twig_style"
                            break

                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="ssti_arithmetic_evaluated",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "syntax_family": confirmed_family,
                        "expected_results": [expected, confirm_expected],
                        "engine_hint": engine_hint,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                rationale = (
                    f"Template expression probes for {location} parameter '{param}' were evaluated by the server: "
                    f"two distinct arithmetic payloads ('{confirmed_payload}' family) produced the "
                    f"computed results '{expected}' and '{confirm_expected}' (both absent from baseline, "
                    "boundary-matched as standalone numbers). Server-side template injection is confirmed."
                )
                if engine_hint:
                    rationale += f" Engine fingerprint suggests: {engine_hint}."
                rationale += " No command execution or object traversal was attempted. (CWE-1336)"

                status = FindingStatus.confirmed
                severity = Severity.high
                reason_code = "ssti_arithmetic_evaluated"
                outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r, exp=expected, cexp=confirm_expected: (
                        _contains_result(r.body.decode("utf-8", errors="replace"), exp)
                        or _contains_result(r.body.decode("utf-8", errors="replace"), cexp)
                    ),
                )
                if benign_reproduced:
                    status = FindingStatus.rejected
                    severity = None
                    reason_code = "ssti_benign_reproduced"
                    rationale = (
                        f"Expected arithmetic results reproduced on benign control input for "
                        f"{location} parameter '{param}'; SSTI signal refuted."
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
                        verification_predicate="arithmetic_expression_evaluated == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="ssti_arithmetic_evaluation",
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
                    kind="ssti_no_evaluation",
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
                            f"No template expression evaluation observed for {location} parameter '{param}' "
                            "across all tested syntax families; this does not show the parameter is safe."
                        ),
                        verification_predicate="arithmetic_expression_evaluated == False",
                        observation_ids=[obs_id],
                        reason_code="no_template_evaluation",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="ssti_arithmetic_evaluation",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
