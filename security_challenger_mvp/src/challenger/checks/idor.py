"""IDOR / Broken Object Level Authorization check.

Proof model: for each numeric object-reference parameter, request neighboring
object ids (v-1, v+1).

- Unauthenticated numeric-id responses returning distinct HTTP 200 objects
  could be public catalog endpoints (not necessarily private records), so they
  yield at most ``candidate`` (``idor_public_or_unknown_privacy``).
- ``confirmed`` (HIGH) requires BOTH an anonymous baseline demonstrating that
  authentication is required (HTTP 401/403 or login redirect) AND supplied
  credentials unlocking distinct HTTP 200 objects across neighbor ids.
- Catch-all SPA shells, identical bodies, or blocked neighbor probes are
  ``rejected``.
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


def _auth_challenged(resp) -> bool:
    if resp.status_code in (401, 403):
        return True
    if 300 <= resp.status_code < 400:
        locations = resp.get_all("Location")
        return any("login" in loc.lower() or "signin" in loc.lower() for loc in locations)
    return False


def _configured_auth_headers(ctx: CheckContext, cfg) -> dict[str, str]:
    headers = dict(getattr(cfg, "auth_headers", None) or {})
    if headers:
        return headers
    ma = getattr(ctx.config.checks, "multi_account_idor", None)
    ma_headers = dict(getattr(ma, "account_a_headers", None) or {}) if ma is not None else {}
    return ma_headers


class IDORCheck(Check):
    name: str = "idor"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "idor", None)
        gate = injection_gates(ctx, self.name, cfg)
        if gate is not None:
            return gate

        anon_baseline, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err

        params = candidate_params(ctx, getattr(cfg, "parameters", None))
        observations: list[Observation] = []
        findings: list[Finding] = []
        supplied_headers = _configured_auth_headers(ctx, cfg)
        soft404 = ctx.get_soft404_baseline()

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

            anon_status = anon_baseline.status_code
            anon_requires_auth = _auth_challenged(anon_baseline)

            eval_baseline = anon_baseline
            probe_headers: dict[str, str] | None = None
            if supplied_headers:
                probe_headers = supplied_headers
                try:
                    eval_baseline = ctx.transport.request("GET", ctx.target, headers=supplied_headers)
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
                            message=f"IDOR authenticated baseline for '{param}' failed: {exc}",
                            observation_ids=[f"{obs_id}-err"],
                        )
                    )
                    continue

            baseline_fp = _body_fingerprint(eval_baseline.body)
            baseline_status = eval_baseline.status_code

            neighbor_results = []
            failed = False
            for neighbor in neighbors:
                probe_target = build_probe_target(ctx, param, str(neighbor))
                try:
                    resp = (
                        ctx.transport.request("GET", probe_target, headers=probe_headers)
                        if probe_headers
                        else ctx.transport.request("GET", probe_target)
                    )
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

            challenged = any(_auth_challenged(r) for *_, r in neighbor_results)
            all_200 = all(s == 200 for _, s, _, _ in neighbor_results)
            if soft404.available and all(
                soft404.matches_response(r.status_code, r.body, probed_path=ctx.target.path or "/")
                for *_, r in neighbor_results
            ):
                distinct_objects = False
            else:
                fingerprints = {fp for _, _, fp, _ in neighbor_results}
                distinct_objects = len(fingerprints) == len(neighbor_results) and (
                    baseline_fp not in fingerprints or baseline_status != 200
                )

            auth_outcome_changed = bool(
                supplied_headers and anon_requires_auth and baseline_status == 200
            )

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="idor_object_reference_probe",
                evidence={
                    "parameter": param,
                    "baseline_value": current,
                    "anon_baseline_status": anon_status,
                    "anon_requires_auth": anon_requires_auth,
                    "credentials_supplied": bool(supplied_headers),
                    "auth_outcome_changed": auth_outcome_changed,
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
                if auth_outcome_changed:
                    findings.append(
                        Finding(
                            id=finding_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.confirmed,
                            severity=Severity.high,
                            confidence=Confidence.high,
                            rationale=(
                                f"Object-reference parameter '{param}' (value {current}) rejected "
                                f"anonymous baseline (HTTP {anon_status}) but supplied credentials "
                                f"unlocked distinct HTTP 200 neighbor ids {neighbors} — confirmed "
                                "auth-gated object-reference exposure."
                            ),
                            verification_predicate=(
                                "anon baseline requires auth AND supplied credential unlocks 200 "
                                "AND all neighbor probes returned distinct 200 objects"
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
                            status=FindingStatus.candidate,
                            severity=None,
                            confidence=Confidence.medium,
                            rationale=(
                                f"Object-reference parameter '{param}' (value {current}) returned "
                                f"distinct HTTP 200 responses for neighbor ids {neighbors} without an "
                                "anonymous auth challenge, so this may be a public catalog rather "
                                "than broken authorization."
                            ),
                            verification_predicate=(
                                "anon baseline requires auth (401/403/login redirect) AND "
                                "supplied credential unlocks distinct neighbor objects"
                            ),
                            observation_ids=[obs_id],
                            reason_code="idor_public_or_unknown_privacy",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="idor_bola",
                            target_origin=ctx.target.origin,
                            stable_key=stable_key,
                            references=["CWE-639", "OWASP-A01:2021"],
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
