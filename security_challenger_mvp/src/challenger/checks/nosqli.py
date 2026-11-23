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


def _operator_target(ctx: CheckContext, param: str, token: str) -> Target:
    """Append `param[$ne]=<token>` as an additional query pair."""
    query = ctx.target.query or ""
    extra = f"{param}[$ne]={token}"
    new_query = f"{query}&{extra}" if query else extra
    return Target(
        scheme=ctx.target.scheme,
        hostname=ctx.target.hostname,
        port=ctx.target.port,
        path=ctx.target.path,
        query=new_query,
    )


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

        observations: list[Observation] = []
        findings: list[Finding] = []

        for param in params:
            token = uuid.uuid4().hex[:8]
            obs_id = f"{ctx.run_id}-obs-nosqli-{param}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-nosqli-{param}"
            stable_key = f"nosqli_{param}"

            technique: str | None = None
            detail: dict = {}

            # --- Technique 1: operator bypass ------------------------------
            if baseline.status_code in (401, 403):
                op_target = _operator_target(ctx, param, token)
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

                detail = {
                    "baseline_status": baseline.status_code,
                    "operator_status": op_resp.status_code,
                }
                if 200 <= op_resp.status_code < 300:
                    technique = "operator_bypass"

            # --- Technique 2: driver error ---------------------------------
            if technique is None:
                quote_target = build_probe_target(ctx, param, f"{token}'")
                try:
                    q_resp = ctx.transport.request("GET", quote_target)
                except Exception:
                    q_resp = None
                if q_resp is not None:
                    sig = _has_new_signature(
                        baseline_text, q_resp.body.decode("utf-8", errors="replace")
                    )
                    if sig is not None:
                        technique = "driver_error"
                        detail = {"matched_signature": sig}

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="nosqli_probe_result",
                evidence={"parameter": param, "technique": technique, **detail},
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            if technique == "operator_bypass":
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.high,
                        rationale=(
                            f"Parameter '{param}': baseline returned HTTP {detail['baseline_status']} but the "
                            f"read-only operator probe param[$ne] returned HTTP {detail['operator_status']}. "
                            "The NoSQL query layer interprets operator syntax, allowing a logic bypass. (CWE-943)"
                        ),
                        verification_predicate="operator_probe_flips_auth_failure_to_success == True",
                        observation_ids=[obs_id],
                        reason_code="nosql_operator_bypass",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="nosql_operator_injection",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )
            elif technique == "driver_error":
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.high,
                        rationale=(
                            f"Parameter '{param}' produced a NoSQL driver error signature "
                            f"('{detail['matched_signature']}') absent from baseline upon a syntax probe. (CWE-943)"
                        ),
                        verification_predicate="new_driver_error_signature_detected == True",
                        observation_ids=[obs_id],
                        reason_code="nosql_driver_error",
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
