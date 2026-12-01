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
    build_probe_target,
    candidate_params,
    get_baseline_response,
    injection_gates,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import Target
from challenger.verification.refute import apply_outcome, refute_gate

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

        params = candidate_params(ctx, getattr(cfg, "parameters", None))
        if not params:
            return CheckResult()

        baseline, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err
        baseline_text = baseline.body.decode("utf-8", errors="replace")
        soft404 = ctx.get_soft404_baseline()

        observations: list[Observation] = []
        findings: list[Finding] = []

        for param in params:
            token = uuid.uuid4().hex[:8]
            obs_id = f"{ctx.run_id}-obs-nosqli-{param}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-nosqli-{param}"
            stable_key = f"nosqli_{param}"

            technique: str | None = None
            detail: dict = {}
            op_ne_resp = None

            # --- Technique 1: operator bypass (401/403 -> 2xx) -------------
            if baseline.status_code in (401, 403):
                op_target = _operator_target(ctx, param, "$ne", token)
                try:
                    op_resp = ctx.transport.request("GET", op_target)
                except Exception as exc:
                    err_obs = Observation(
                        id=obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="nosqli_probe_error",
                        evidence={"parameter": param, "error": str(exc)},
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
                    op_resp.status_code, op_resp.body, probed_path=ctx.target.path
                )
                detail = {
                    "baseline_status": baseline.status_code,
                    "operator_status": op_resp.status_code,
                }
                if 200 <= op_resp.status_code < 300 and not is_soft:
                    technique = "operator_bypass"

            # --- Technique 1b: operator differential on 2xx responses ------
            elif 200 <= baseline.status_code < 300:
                ne_target = _operator_target(ctx, param, "$ne", token)
                eq_target = _operator_target(ctx, param, "$eq", token)
                try:
                    op_ne_resp = ctx.transport.request("GET", ne_target)
                    op_eq_resp = ctx.transport.request("GET", eq_target)
                except Exception:
                    op_ne_resp = op_eq_resp = None
                if (
                    op_ne_resp is not None
                    and op_eq_resp is not None
                    and 200 <= op_ne_resp.status_code < 300
                    and 200 <= op_eq_resp.status_code < 300
                ):
                    ne_soft = soft404 is not None and soft404.matches_response(
                        op_ne_resp.status_code, op_ne_resp.body, probed_path=ctx.target.path
                    )
                    if (
                        not ne_soft
                        and _bodies_differ_materially(op_ne_resp.body, op_eq_resp.body)
                        and _bodies_differ_materially(op_ne_resp.body, baseline.body)
                    ):
                        technique = "operator_differential"
                        detail = {
                            "ne_status": op_ne_resp.status_code,
                            "eq_status": op_eq_resp.status_code,
                            "ne_length": len(op_ne_resp.body or b""),
                            "eq_length": len(op_eq_resp.body or b""),
                            "baseline_length": len(baseline.body or b""),
                        }

            # --- Technique 2: driver error ---------------------------------
            if technique is None:
                quote_target = build_probe_target(ctx, param, f"{token}'")
                try:
                    q_resp = ctx.transport.request("GET", quote_target)
                except Exception:
                    q_resp = None
                if q_resp is not None and not (
                    soft404 is not None
                    and soft404.matches_response(
                        q_resp.status_code, q_resp.body, probed_path=ctx.target.path
                    )
                ):
                    sig = _has_new_signature(
                        baseline_text, q_resp.body.decode("utf-8", errors="replace")
                    )
                    if sig is not None:
                        technique = "driver_error"
                        detail = {"matched_signature": sig}

            refute_outcome = None
            if technique == "operator_bypass":
                refute_outcome = refute_gate(
                    ctx,
                    param=param,
                    signal_fn=lambda r: 200 <= r.status_code < 300,
                )
            elif technique == "operator_differential" and op_ne_resp is not None:
                ne_bytes = op_ne_resp.body or b""
                refute_outcome = refute_gate(
                    ctx,
                    param=param,
                    signal_fn=lambda r, nb=ne_bytes: (
                        200 <= r.status_code < 300 and _bodies_similar(r.body or b"", nb)
                    ),
                )
            elif technique == "driver_error":
                sig = detail["matched_signature"]
                refute_outcome = refute_gate(
                    ctx,
                    param=param,
                    signal_fn=lambda r, s=sig: s in r.body.decode("utf-8", errors="replace").lower(),
                )

            evidence = {"parameter": param, "technique": technique, **detail}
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

            if technique == "operator_bypass":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.high,
                    "nosql_operator_bypass",
                    (
                        f"Parameter '{param}': baseline returned HTTP {detail['baseline_status']} but the "
                        f"read-only operator probe param[$ne] returned HTTP {detail['operator_status']}. "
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
                    )
                )
            elif technique == "operator_differential":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.medium,
                    "nosql_operator_differential",
                    (
                        f"Parameter '{param}' showed a material response differential between "
                        f"param[$ne] ({detail['ne_length']}B) and param[$eq] ({detail['eq_length']}B) "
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
                    )
                )
            elif technique == "driver_error":
                status, severity, reason_code, rationale = apply_outcome(
                    FindingStatus.confirmed,
                    Severity.high,
                    "nosql_driver_error",
                    (
                        f"Parameter '{param}' produced a NoSQL driver error signature "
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
                            f"No NoSQL operator interpretation or driver error observed for parameter "
                            f"'{param}'; this does not show the parameter is safe."
                        ),
                        verification_predicate="nosql_injection_evidence == False",
                        observation_ids=[obs_id],
                        reason_code="no_nosql_evidence",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
