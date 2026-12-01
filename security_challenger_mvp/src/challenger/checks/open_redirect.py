from typing import Any
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import Target


class OpenRedirectCheck(Check):
    """Open Redirect Scanner.

    Probes candidate parameters using NO-FOLLOW requests pointing to a synthetic
    marker domain ('https://redirect-marker.invalid/').
    Never connects to the marker domain.
    """

    name: str = "open_redirect"
    required: bool = True

    MARKER_URL: str = "https://redirect-marker.invalid/"
    MARKER_HOST: str = "redirect-marker.invalid"

    def _bypass_variants(self, target_host: str) -> list[tuple[str, str]]:
        return [
            ("protocol_relative", f"//{self.MARKER_HOST}/"),
            ("userinfo_allowlist", f"https://{target_host}@{self.MARKER_HOST}/"),
            ("query_allowlist", f"https://{self.MARKER_HOST}/?allow={target_host}"),
            ("fragment_allowlist", f"https://{self.MARKER_HOST}/#{target_host}"),
        ]

    @staticmethod
    def _probe_target(ctx: CheckContext, param: str, value: str) -> Target:
        parsed_query = []
        if ctx.target.query:
            parsed_query = urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
        filtered_query = [(k, v) for k, v in parsed_query if k != param]
        filtered_query.append((param, value))
        return Target(
            scheme=ctx.target.scheme,
            hostname=ctx.target.hostname,
            port=ctx.target.port,
            path=ctx.target.path,
            query=urllib.parse.urlencode(filtered_query),
        )

    def _evaluate_response(
        self,
        ctx: CheckContext,
        cand: Finding,
        resp: Any,
        param: str,
        raw_location: str | None,
        variant: str | None = None,
    ) -> Finding:
        if not (300 <= resp.status_code < 400):
            return cand.transition(
                FindingStatus.rejected,
                rationale=f"Parameter '{param}' did not trigger a 3xx redirect (status {resp.status_code})",
                reason_code="no_redirect_observed",
            )
        if not raw_location:
            return cand.transition(
                FindingStatus.inconclusive,
                reason_code="missing_location_header",
                rationale=f"Parameter '{param}' triggered {resp.status_code} redirect, but Location header was missing or empty",
            )
        try:
            parsed_loc = urllib.parse.urlsplit(raw_location)
        except Exception:
            return cand.transition(
                FindingStatus.inconclusive,
                reason_code="invalid_location_header",
                rationale=f"Parameter '{param}' returned unparseable Location header '{raw_location[:100]}'",
            )
        if not parsed_loc.hostname:
            return cand.transition(
                FindingStatus.rejected,
                rationale=f"Parameter '{param}' redirected to relative or host-less destination: '{raw_location[:100]}'",
                reason_code="relative_redirect_only",
            )
        parsed_host = parsed_loc.hostname.lower().rstrip(".")
        allowed_hosts = {h.lower() for h in (ctx.config.scope.allowed_hosts or [])}
        if parsed_host == self.MARKER_HOST:
            suffix = f" (via {variant} bypass variant)" if variant else ""
            return cand.transition(
                FindingStatus.confirmed,
                severity=Severity.medium,
                reason_code="open_redirect_confirmed",
                rationale=(
                    f"Open redirect confirmed on parameter '{param}'{suffix}: target reflected "
                    f"marker destination host '{self.MARKER_HOST}' in Location header"
                ),
            )
        if parsed_host == ctx.target.hostname.lower().rstrip(".") or parsed_host in allowed_hosts:
            return cand.transition(
                FindingStatus.rejected,
                rationale=f"Parameter '{param}' redirected to safe same-host or allowed scope host '{parsed_host}'",
                reason_code="safe_redirect_target",
            )
        return cand.transition(
            FindingStatus.rejected,
            rationale=f"Parameter '{param}' Location host '{parsed_host}' does not match marker host '{self.MARKER_HOST}'",
            reason_code="marker_host_not_matched",
        )

    def run(self, ctx: CheckContext) -> CheckResult:
        if ctx.transport is None:
            return CheckResult(
                findings=[
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="transport_unavailable",
                        message="Transport not provided in check context",
                    )
                ]
            )

        candidate_params = ["next", "url", "redirect", "return", "returnUrl"]
        if (
            hasattr(ctx.config.checks, "open_redirect")
            and ctx.config.checks.open_redirect.parameters
        ):
            candidate_params = list(ctx.config.checks.open_redirect.parameters)

        existing_query_keys = {
            k for k, _ in urllib.parse.parse_qsl(ctx.target.query or "", keep_blank_values=True)
        }
        observations: list[Observation] = []
        findings: list[Finding] = []

        for param in candidate_params:
            probe_target = self._probe_target(ctx, param, self.MARKER_URL)

            try:
                resp = ctx.transport.request("GET", probe_target, follow_redirects=False)
            except Exception as exc:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-open-redirect-{param}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="open_redirect_probe_error",
                    evidence={
                        "parameter": param,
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
                        message=f"Open redirect probe for parameter '{param}' failed: {exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            locations = resp.get_all("Location")
            raw_location = locations[0].strip() if locations else None
            obs_id = f"{ctx.run_id}-obs-open-redirect-{param}-{uuid.uuid4().hex[:6]}"
            cand = Finding(
                id=f"{ctx.run_id}-find-open-redirect-{param}",
                run_id=ctx.run_id,
                check=self.name,
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.high,
                rationale=f"Candidate open redirect evaluation for parameter '{param}'",
                verification_predicate=f"location_host == '{self.MARKER_HOST}'",
                observation_ids=[obs_id],
                timestamp=ctx.current_iso_timestamp,
                rule_id="open_redirect_reflection",
                target_origin=ctx.target.origin,
                stable_key=param,
            )

            resolved = self._evaluate_response(ctx, cand, resp, param, raw_location)
            best_evidence = {
                "parameter": param,
                "status_code": resp.status_code,
                "location": raw_location[:200] if raw_location else None,
                "marker_url_sent": self.MARKER_URL,
            }

            should_try_bypasses = (
                resolved.status != FindingStatus.confirmed
                and (
                    300 <= resp.status_code < 400
                    or resp.status_code in (400, 403, 406, 422)
                    or param in existing_query_keys
                )
            )
            if should_try_bypasses:
                for variant_name, variant_url in self._bypass_variants(ctx.target.hostname):
                    v_target = self._probe_target(ctx, param, variant_url)
                    try:
                        v_resp = ctx.transport.request("GET", v_target, follow_redirects=False)
                    except Exception:
                        continue
                    v_locs = v_resp.get_all("Location")
                    v_raw_loc = v_locs[0].strip() if v_locs else None
                    v_resolved = self._evaluate_response(
                        ctx, cand, v_resp, param, v_raw_loc, variant=variant_name
                    )
                    if v_resolved.status == FindingStatus.confirmed:
                        resolved = v_resolved
                        best_evidence = {
                            "parameter": param,
                            "status_code": v_resp.status_code,
                            "location": v_raw_loc[:200] if v_raw_loc else None,
                            "marker_url_sent": variant_url,
                            "bypass_variant": variant_name,
                        }
                        break

            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="open_redirect_probe",
                    evidence=best_evidence,
                    timestamp=ctx.current_iso_timestamp,
                )
            )
            findings.append(resolved)

        return CheckResult(observations=observations, findings=findings)
