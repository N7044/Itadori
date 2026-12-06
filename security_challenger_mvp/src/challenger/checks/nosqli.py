"""NoSQL injection detection (MongoDB-family operators + driver errors).

Two confirmation techniques, both bounded and read-only:

1. OPERATOR BYPASS PROBE: adds a parallel query pair `param[$ne]=<random>`.
   On Mongo-backed endpoints that pass query objects straight into find(),
   `$ne` (not-equal) turns "match nothing" into "match everything".
   Confirmation requires a baseline auth-style failure (401/403) flipping to
   a success-class response (2xx) under the operator probe.

2. DRIVER ERROR PROBE: appends a single quote to the parameter value and
   looks for Mongo-family driver error signatures absent from baseline
   (MongoError, BSONError, CastError, ...).

SAFETY & OPERATIONAL GUARANTEES:
- Disabled by default; requires checks.nosqli.enabled + authorization.acknowledged.
- READ-ONLY operators only: $ne and $gt-style comparisons. Never sends
  $where, mapReduce, $regex-DoS patterns, or any write-capable operator.
- Tests only parameters present in the target query string or listed in
  checks.nosqli.parameters.
- Evidence stores parameter, technique, and status codes — never bodies.
"""

import difflib
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import (
    ProbeLocation,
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
    point_default_value,
    refute_point,
    slug_for_point,
)
from challenger.discovery.attack import EndpointSpec
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse, Target
from challenger.verification.refute import apply_outcome

_NOSQL_ERROR_SIGNATURES: tuple[str, ...] = (
    "mongoerror",
    "bsonerror",
    "casterror",
    "mongodb error",
    "bson:",
    "topology was destroyed",
    "$where is not allowed",
    "unknown operator",
)


def _has_new_signature(baseline_text: str, probe_text: str) -> str | None:
    base = baseline_text.lower()
    probe = probe_text.lower()
    for sig in _NOSQL_ERROR_SIGNATURES:
        if sig in probe and sig not in base:
            return sig
    return None


def _operator_target(ctx: CheckContext, param: str, operator: str, token: str) -> Target:
    """Replace ``param`` (or append) with ``param[operator]=<token>``."""
    pairs = (
        urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
        if ctx.target.query
        else []
    )
    kept = [f"{urllib.parse.quote_plus(k)}={urllib.parse.quote_plus(v)}" for k, v in pairs if k != param]
    extra = f"{urllib.parse.quote_plus(param)}[{operator}]={urllib.parse.quote_plus(token)}"
    kept.append(extra)
    return Target(
        scheme=ctx.target.scheme,
        hostname=ctx.target.hostname,
        port=ctx.target.port,
        path=ctx.target.path,
        query="&".join(kept),
    )


def _bodies_differ_materially(a: bytes, b: bytes) -> bool:
    ta = (a or b"").decode("utf-8", errors="replace")[:2000]
    tb = (b or b"").decode("utf-8", errors="replace")[:2000]
    if abs(len(a or b"") - len(b or b"")) < 20:
        return False
    return difflib.SequenceMatcher(None, ta, tb).ratio() < 0.85


def _bodies_similar(a: bytes, b: bytes) -> bool:
    ta = (a or b"").decode("utf-8", errors="replace")[:2000]
    tb = (b or b"").decode("utf-8", errors="replace")[:2000]
    return difflib.SequenceMatcher(None, ta, tb).ratio() >= 0.90


class NoSQLiCheck(Check):
    """NoSQL injection confirmation check.

    Kill-chain phase: exploitation_confirmation — an operator-induced auth
    bypass or driver error is proof the query layer interprets input.
    """

    name: str = "nosqli"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "nosqli", None)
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
                ctx, endpoint, location, param, baseline, baseline_cache, default_fallback="challenger-base"
            )
            if ep_base is None:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-nosqli-{param}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="nosqli_probe_error",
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
                        message=f"NoSQLi baseline probe for {location} parameter '{param}' failed: {base_exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            base_text = ep_base.body.decode("utf-8", errors="replace")
            probe_path = endpoint_probe_path(ctx, endpoint)
            tag, skey_suffix, target_url = slug_for_point(ctx, endpoint, location, param)
            token = uuid.uuid4().hex[:8]
            obs_id = f"{ctx.run_id}-obs-nosqli-{tag}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-nosqli-{tag}"
            stable_key = f"nosqli_{skey_suffix}"

            def _send_op(op: str, op_val: str) -> NetworkResponse:
                if is_root_query_point(ctx, endpoint, location):
                    return ctx.transport.request("GET", _operator_target(ctx, param, op, op_val))
                if location == "json":
                    return send_probe(ctx, endpoint, "json", param, {op: op_val})
                return send_probe(ctx, endpoint, location, f"{param}[{op}]", op_val)

            def _send_val(val: str) -> NetworkResponse:
                if is_root_query_point(ctx, endpoint, location):
                    return ctx.transport.request("GET", build_probe_target(ctx, param, val))
                return send_probe(ctx, endpoint, location, param, val)

            technique: str | None = None
            detail: dict = {}
            op_ne_resp = None

            # --- Technique 1: operator bypass (401/403 -> 2xx) -------------
            if ep_base.status_code in (401, 403):
                op_val = "" if location == "json" else token
                try:
                    op_resp = _send_op("$ne", op_val)
                except Exception as exc:
                    err_obs = Observation(
                        id=obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="nosqli_probe_error",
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
                            message=f"NoSQLi operator probe for '{param}' failed: {exc}",
                            observation_ids=[obs_id],
                        )
                    )
                    continue

                is_soft = soft404 is not None and soft404.matches_response(
                    op_resp.status_code, op_resp.body, probed_path=probe_path
                )
                detail = {
                    "baseline_status": ep_base.status_code,
                    "operator_status": op_resp.status_code,
                }
                if 200 <= op_resp.status_code < 300 and not is_soft:
                    technique = "operator_bypass"

            # --- Technique 1b: operator differential on 2xx responses ------
            elif 200 <= ep_base.status_code < 300:
                try:
                    op_ne_resp = _send_op("$ne", token)
                    op_eq_resp = _send_op("$eq", token)
                except Exception:
                    op_ne_resp = op_eq_resp = None
                if (
                    op_ne_resp is not None
                    and op_eq_resp is not None
                    and 200 <= op_ne_resp.status_code < 300
                    and 200 <= op_eq_resp.status_code < 300
                ):
                    ne_soft = soft404 is not None and soft404.matches_response(
                        op_ne_resp.status_code, op_ne_resp.body, probed_path=probe_path
                    )
                    if (
                        not ne_soft
                        and _bodies_differ_materially(op_ne_resp.body, op_eq_resp.body)
                        and _bodies_differ_materially(op_ne_resp.body, ep_base.body)
                    ):
                        technique = "operator_differential"
                        detail = {
                            "ne_status": op_ne_resp.status_code,
                            "eq_status": op_eq_resp.status_code,
                            "ne_length": len(op_ne_resp.body or b""),
                            "eq_length": len(op_eq_resp.body or b""),
                            "baseline_length": len(ep_base.body or b""),
                        }

            # --- Technique 2: driver error ---------------------------------
            if technique is None:
                curr_val = point_default_value(ctx, endpoint, location, param)
                quote_val = f"{curr_val}'" if curr_val else f"{token}'"
                try:
                    q_resp = _send_val(quote_val)
                except Exception:
                    q_resp = None
                if q_resp is not None and not (
                    soft404 is not None
                    and soft404.matches_response(
                        q_resp.status_code, q_resp.body, probed_path=probe_path
                    )
                ):
                    sig = _has_new_signature(
                        base_text, q_resp.body.decode("utf-8", errors="replace")
                    )
                    if sig is not None:
                        technique = "driver_error"
                        detail = {"matched_signature": sig}

            refute_outcome = None
            benign_reproduced = False
            if technique == "operator_bypass":
                refute_outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r: 200 <= r.status_code < 300,
                )
            elif technique == "operator_differential" and op_ne_resp is not None:
                ne_bytes = op_ne_resp.body or b""
                refute_outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r, nb=ne_bytes: (
                        200 <= r.status_code < 300 and _bodies_similar(r.body or b"", nb)
                    ),
                )
            elif technique == "driver_error":
                sig = detail["matched_signature"]
                refute_outcome, benign_reproduced = refute_point(
                    ctx,
                    endpoint,
                    location,
                    param,
                    signal_fn=lambda r, s=sig: s in r.body.decode("utf-8", errors="replace").lower(),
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
                evidence["refute_votes"] = [
                    {"name": v.name, "reproduced_signal": v.reproduced_signal, "detail": v.detail}
                    for v in refute_outcome.votes
                ]

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="nosqli_probe_result",
                evidence=evidence,
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            extra_finding_kwargs: dict = {}
            if target_url:
                extra_finding_kwargs["target_url"] = target_url

            if technique in ("operator_bypass", "operator_differential", "driver_error") and benign_reproduced:
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"Parameter '{param}' ({location}): benign control input reproduced the same "
                            "response signal; NoSQLi finding refuted."
                        ),
                        verification_predicate="nosql_injection_evidence == False",
                        observation_ids=[obs_id],
                        reason_code="nosql_benign_reproduced",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            elif technique == "operator_bypass":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.high,
                    "nosql_operator_bypass",
                    (
                        f"Parameter '{param}' ({location}): baseline returned HTTP {detail['baseline_status']} but the "
                        f"read-only operator probe [$ne] returned HTTP {detail['operator_status']}. "
                        "The NoSQL query layer interprets operator syntax, allowing a logic bypass. (CWE-943)"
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
                        confidence=Confidence.high,
                        rationale=rationale,
                        verification_predicate="operator_probe_flips_auth_failure_to_success == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            elif technique == "operator_differential":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.medium,
                    "nosql_operator_differential",
                    (
                        f"Parameter '{param}' ({location}) showed a material response differential between "
                        f"[$ne] ({detail['ne_length']}B) and [$eq] ({detail['eq_length']}B) "
                        "while a neutral value did not reproduce the [$ne] response. (CWE-943)"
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
                        verification_predicate="operator_ne_vs_eq_yields_differential == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            elif technique == "driver_error":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.high,
                    "nosql_driver_error",
                    (
                        f"Parameter '{param}' ({location}) produced a NoSQL driver error signature "
                        f"('{detail['matched_signature']}') absent from baseline upon a syntax probe. (CWE-943)"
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
                        confidence=Confidence.high,
                        rationale=rationale,
                        verification_predicate="new_driver_error_signature_detected == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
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
                            f"No NoSQL operator interpretation or driver error observed for {location} parameter "
                            f"'{param}'; this does not show the parameter is safe."
                        ),
                        verification_predicate="nosql_injection_evidence == False",
                        observation_ids=[obs_id],
                        reason_code="no_nosql_evidence",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
