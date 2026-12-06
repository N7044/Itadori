"""XPath injection detection (error signatures + boolean differential).

Two techniques:
1. ERROR-BASED: a single-quote syntax probe triggers XPath evaluator errors
   (XPathException, "Invalid expression", SimpleXMLElement::xpath warnings)
   absent from baseline.
2. BOOLEAN DIFFERENTIAL: `' or '1'='1` vs `' or '1'='2` — a true/false pair.
   Confirmation requires the true probe to match baseline while the false
   probe differs materially (status change or >=10% length change).

SAFETY & OPERATIONAL GUARANTEES:
- Disabled by default; requires checks.xpath_injection.enabled +
  authorization.acknowledged.
- READ-ONLY: comparison literals only ('1'='1' / '1'='2'). Never sends
  document(), never enumerates nodes, never extracts data.
- Tests only parameters present in the target query string or listed in
  checks.xpath_injection.parameters.
- Evidence stores parameter, technique, and status/length numbers only.
"""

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
    endpoint_probe_path,
    get_point_baseline,
    is_root_query_point,
    refute_point,
    slug_for_point,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse
from challenger.verification.refute import apply_outcome

_XPATH_SIGNATURES: tuple[str, ...] = (
    "xpathexception",
    "xpath error",
    "invalid xpath expression",
    "simplexmlelement::xpath",
    "xpath syntax error",
    "xmlxpath",
    "error evaluating xpath",
)


class XPathInjectionCheck(Check):
    """XPath injection confirmation check.

    Kill-chain phase: exploitation_confirmation — an evaluator error or a
    boolean differential proves the input reaches an XPath engine.
    """

    name: str = "xpath_injection"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "xpath_injection", None)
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

        soft404 = ctx.get_soft404_baseline()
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
                    id=f"{ctx.run_id}-obs-xpath-{tag}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="xpath_probe_error",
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
                        message=f"XPath baseline for {location} parameter '{param}' failed: {base_exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            baseline_lower = ep_base.body.decode("utf-8", errors="replace").lower()
            base_status = ep_base.status_code
            base_len = len(ep_base.body or b"")
            probe_path = endpoint_probe_path(ctx, endpoint)

            def _send_xpath(val: str) -> NetworkResponse:
                if is_root_query_point(ctx, endpoint, location):
                    return ctx.transport.request("GET", build_probe_target(ctx, param, val))
                return send_probe(ctx, endpoint, location, param, val)

            obs_id = f"{ctx.run_id}-obs-xpath-{tag}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-xpath-{tag}"
            stable_key = f"xpath_{skey_suffix}"

            technique: str | None = None
            detail: dict = {}

            # --- Technique 1: error-based ----------------------------------
            try:
                quote_resp = _send_xpath("'")
            except Exception as exc:
                err_obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="xpath_probe_error",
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
                        message=f"XPath probe for {location} parameter '{param}' failed: {exc}",
                        observation_ids=[obs_id],
                    )
                )
                continue

            probe_lower = quote_resp.body.decode("utf-8", errors="replace").lower()
            quote_is_soft404 = (
                soft404 is not None
                and soft404.matches_response(
                    quote_resp.status_code, quote_resp.body, probed_path=probe_path
                )
            )
            new_sig = (
                next(
                    (s for s in _XPATH_SIGNATURES if s in probe_lower and s not in baseline_lower),
                    None,
                )
                if not quote_is_soft404
                else None
            )
            if new_sig is not None:
                technique = "error_signature"
                detail = {"matched_signature": new_sig}

            # --- Technique 2: boolean differential -------------------------
            resp_false = None
            if technique is None:
                try:
                    resp_true = _send_xpath("' or '1'='1")
                    resp_false = _send_xpath("' or '1'='2")
                except Exception:
                    resp_true = resp_false = None

                if (
                    resp_true is not None
                    and resp_false is not None
                    and not (
                        soft404 is not None
                        and soft404.matches_response(
                            resp_true.status_code, resp_true.body, probed_path=probe_path
                        )
                        and soft404.matches_response(
                            resp_false.status_code, resp_false.body, probed_path=probe_path
                        )
                    )
                ):
                    len_true = len(resp_true.body or b"")
                    len_false = len(resp_false.body or b"")
                    true_matches_base = (
                        resp_true.status_code == base_status
                        and abs(len_true - base_len) <= max(50, int(base_len * 0.1))
                    )
                    status_diff = resp_false.status_code != resp_true.status_code
                    length_diff = (
                        abs(len_true - len_false) >= 20
                        and abs(len_true - len_false) / max(len_true, 1) >= 0.1
                    )
                    if true_matches_base and (status_diff or length_diff):
                        technique = "boolean_differential"
                        detail = {
                            "true_status": resp_true.status_code,
                            "false_status": resp_false.status_code,
                            "true_length": len_true,
                            "false_length": len_false,
                        }

            refute_outcome = None
            benign_reproduced = False
            if technique == "error_signature":
                sig = detail["matched_signature"]
                refute_outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r, s=sig: s in r.body.decode("utf-8", errors="replace").lower(),
                )
            elif technique == "boolean_differential" and resp_false is not None:
                false_status = resp_false.status_code
                refute_outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r, fs=false_status: (
                        (r.status_code >= 400 and r.status_code == fs)
                        or any(s in r.body.decode("utf-8", errors="replace").lower() for s in _XPATH_SIGNATURES)
                    ),
                )

            evidence = {
                "parameter": param,
                "location": location,
                "endpoint": endpoint.url,
                "technique": technique,
                "benign_reproduced": benign_reproduced,
                **detail,
            }
            if refute_outcome is not None:
                evidence["refute_votes"] = refute_outcome.to_evidence()

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="xpath_probe_result",
                evidence=evidence,
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            if technique in ("error_signature", "boolean_differential") and benign_reproduced:
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"Parameter '{param}' ({location}): benign control reproduced XPath signal; finding refuted."
                        ),
                        verification_predicate="xpath_injection_evidence == False",
                        observation_ids=[obs_id],
                        reason_code="xpath_benign_reproduced",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="xpath_error_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            elif technique == "error_signature":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.candidate,
                    None,
                    "xpath_error_signature",
                    (
                        f"Parameter '{param}' ({location}) produced an XPath evaluator error signature "
                        f"('{detail['matched_signature']}') absent from baseline upon a syntax probe. "
                        "Error signature alone is treated as a candidate signal pending boolean "
                        "differential confirmation. (CWE-643)"
                    ),
                    refute_outcome,
                )
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=status,
                        severity=severity,
                        confidence=Confidence.medium,
                        rationale=rationale,
                        verification_predicate="new_xpath_error_signature_detected == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="xpath_error_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            elif technique == "boolean_differential":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.medium,
                    "xpath_boolean_differential",
                    (
                        f"Parameter '{param}' ({location}) showed a significant response differential between "
                        "XPath true (' or '1'='1) and false (' or '1'='2) comparison probes while "
                        "the true probe matched baseline. Read-only literals only. (CWE-643)"
                    ),
                    refute_outcome,
                )
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=status,
                        severity=severity,
                        confidence=Confidence.medium,
                        rationale=rationale,
                        verification_predicate="boolean_comparison_probes_yield_differential == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="xpath_error_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"No XPath error signature or boolean differential observed for {location} parameter "
                            f"'{param}'; this does not show the parameter is safe."
                        ),
                        verification_predicate="xpath_injection_evidence == False",
                        observation_ids=[obs_id],
                        reason_code="no_xpath_evidence",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="xpath_error_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
