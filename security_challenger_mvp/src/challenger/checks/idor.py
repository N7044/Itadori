"""IDOR / Broken Object Level Authorization check.

Proof model (unauthenticated variant): for each numeric object-reference
parameter, request the neighboring object ids (v-1, v+1). The weakness is
CONFIRMED only when the server honors the swapped reference — both neighbors
return HTTP 200 with object content that is distinct from the baseline AND
from each other (three different objects, no authentication challenge).
Anything else (401/403/404, redirect to login, identical body) is rejected.

Active check: disabled by default, requires authorization.acknowledged.
"""

from __future__ import annotations

import hashlib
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


def _body_fingerprint(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


class IDORCheck(Check):
    name: str = "idor"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "idor", None)
        gate = injection_gates(ctx, self.name, cfg)
        if gate is not None:
            return gate

        baseline, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err

        params = candidate_params(ctx, getattr(cfg, "parameters", None))
        observations: list[Observation] = []
        findings: list[Finding] = []

        base_qsl = (
            urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            if ctx.target.query
            else []
        )

        for param in params:
            current = dict(base_qsl).get(param)
            if current is None or not current.isdigit():
                continue  # only numeric object references are in scope
            value = int(current)
            neighbors = [v for v in (value - 1, value + 1) if v > 0]
            if not neighbors:
                continue

            obs_id = f"{ctx.run_id}-obs-idor-{param}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-idor-{param}"
            stable_key = f"idor_{param}"

            baseline_fp = _body_fingerprint(baseline.body)
            baseline_status = baseline.status_code

            neighbor_results = []
            failed = False
            for neighbor in neighbors:
                probe_target = build_probe_target(ctx, param, str(neighbor))
                try:
                    resp = ctx.transport.request("GET", probe_target)
                except Exception as exc:
                    observations.append(
                        Observation(
                            id=f"{obs_id}-err",
                            run_id=ctx.run_id,
                            check=self.name,
                            kind="idor_probe_error",
                            evidence={"parameter": param, "error": str(exc)},
                            timestamp=ctx.current_iso_timestamp,
                        )
                    )
                    findings.append(
                        make_error_finding(
                            ctx,
                            check_name=self.name,
                            reason_code="probe_request_failed",
                            message=f"IDOR probe for parameter '{param}' failed: {exc}",
                            observation_ids=[f"{obs_id}-err"],
                        )
                    )
                    failed = True
                    break
                neighbor_results.append(
                    (neighbor, resp.status_code, _body_fingerprint(resp.body), resp)
                )
            if failed:
                continue

            # Locate redirect-to-login style auth challenges: any 3xx whose
            # Location points at a login/auth path.
            def _auth_challenged(resp) -> bool:
                if resp.status_code in (401, 403):
                    return True
                if 300 <= resp.status_code < 400:
                    locations = resp.get_all("Location")
                    return any(
                        "login" in loc.lower() or "signin" in loc.lower()
                        for loc in locations
                    )
                return False

            challenged = any(_auth_challenged(r) for *_, r in neighbor_results)
            all_200 = all(s == 200 for _, s, _, _ in neighbor_results)
            fingerprints = {fp for _, _, fp, _ in neighbor_results}
            distinct_objects = len(fingerprints) == len(neighbor_results) and (
                baseline_fp not in fingerprints or baseline_status != 200
            )

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="idor_object_reference_probe",
                evidence={
                    "parameter": param,
                    "baseline_value": current,
                    "baseline_status": baseline_status,
                    "baseline_body_sha256": baseline_fp,
                    "neighbors": [
                        {"value": n, "status": s, "body_sha256": fp}
                        for n, s, fp, _ in neighbor_results
                    ],
                    "auth_challenged": challenged,
                    "distinct_objects": distinct_objects,
                },
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            if all_200 and distinct_objects and not challenged:
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.high,
                        rationale=(
                            f"Object-reference parameter '{param}' (value {current}) honored "
                            f"swapped ids {neighbors}: each returned HTTP 200 with distinct object "
                            "content and no authentication challenge — broken object-level "
                            "authorization."
                        ),
                        verification_predicate=(
                            "all neighbor probes returned 200 AND distinct object content "
                            "AND no auth challenge"
                        ),
                        observation_ids=[obs_id],
                        reason_code="idor_object_reference_honored",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="idor_bola",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        references=["CWE-639", "CWE-284", "OWASP-A01:2021"],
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
                            f"Object-reference parameter '{param}' did not expose swapped objects "
                            f"(auth_challenged={challenged}, all_200={all_200}, "
                            f"distinct_objects={distinct_objects})."
                        ),
                        verification_predicate=(
                            "all neighbor probes returned 200 AND distinct object content "
                            "AND no auth challenge"
                        ),
                        observation_ids=[obs_id],
                        reason_code="idor_object_reference_protected",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="idor_bola",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        references=["CWE-639", "OWASP-A01:2021"],
                    )
                )

        return CheckResult(observations=observations, findings=findings)
