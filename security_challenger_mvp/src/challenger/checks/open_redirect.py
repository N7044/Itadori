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

        observations: list[Observation] = []
        findings: list[Finding] = []

        for param in candidate_params:
            # Build target with parameter set to synthetic marker
            parsed_query = []
            if ctx.target.query:
                parsed_query = urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            # Remove any existing occurrences of this param and set marker URL
            filtered_query = [(k, v) for k, v in parsed_query if k != param]
            filtered_query.append((param, self.MARKER_URL))
            new_query_str = urllib.parse.urlencode(filtered_query)

            probe_target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=ctx.target.path,
                query=new_query_str,
            )

            # 1. Execute NO-FOLLOW request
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

            obs = Observation(
                id=f"{ctx.run_id}-obs-open-redirect-{param}-{uuid.uuid4().hex[:6]}",
                run_id=ctx.run_id,
                check=self.name,
                kind="open_redirect_probe",
                evidence={
                    "parameter": param,
                    "status_code": resp.status_code,
                    "location": raw_location[:200] if raw_location else None,
                    "marker_url_sent": self.MARKER_URL,
                },
                timestamp=ctx.current_iso_timestamp,
            )
            observations.append(obs)

            cand = Finding(
                id=f"{ctx.run_id}-find-open-redirect-{param}",
                run_id=ctx.run_id,
                check=self.name,
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.high,
                rationale=f"Candidate open redirect evaluation for parameter '{param}'",
                verification_predicate=f"location_host == '{self.MARKER_HOST}'",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
                rule_id="open_redirect_reflection",
                target_origin=ctx.target.origin,
                stable_key=param,
            )

            # 2. Evaluate response status and Location header
            if 300 <= resp.status_code < 400:
                if not raw_location:
                    resolved = cand.transition(
                        FindingStatus.inconclusive,
                        reason_code="missing_location_header",
                        rationale=f"Parameter '{param}' triggered {resp.status_code} redirect, but Location header was missing or empty",
                    )
                else:
                    try:
                        parsed_loc = urllib.parse.urlsplit(raw_location)
                    except Exception:
                        resolved = cand.transition(
                            FindingStatus.inconclusive,
                            reason_code="invalid_location_header",
                            rationale=f"Parameter '{param}' returned unparseable Location header '{raw_location[:100]}'",
                        )
                        findings.append(resolved)
                        continue

                    # Check if parsed location has a hostname
                    if not parsed_loc.hostname:
                        # Relative redirect or missing host
                        resolved = cand.transition(
                            FindingStatus.rejected,
                            rationale=f"Parameter '{param}' redirected to relative or host-less destination: '{raw_location[:100]}'",
                            reason_code="relative_redirect_only",
                        )
                    else:
                        parsed_host = parsed_loc.hostname.lower()
                        # Strict exact host match after parsing (reject substring tricks)
                        if parsed_host == self.MARKER_HOST:
                            resolved = cand.transition(
                                FindingStatus.confirmed,
                                severity=Severity.medium,
                                reason_code="open_redirect_confirmed",
                                rationale=f"Open redirect confirmed on parameter '{param}': target reflected marker destination host '{self.MARKER_HOST}' in Location header",
                            )
                        elif (
                            parsed_host == ctx.target.hostname.lower()
                            or parsed_host in ctx.config.scope.allowed_hosts
                        ):
                            resolved = cand.transition(
                                FindingStatus.rejected,
                                rationale=f"Parameter '{param}' redirected to safe same-host or allowed scope host '{parsed_host}'",
                                reason_code="safe_redirect_target",
                            )
                        else:
                            # Substring trick or other host (e.g. redirect-marker.invalid.evil.test)
                            resolved = cand.transition(
                                FindingStatus.rejected,
                                rationale=f"Parameter '{param}' Location host '{parsed_host}' does not match marker host '{self.MARKER_HOST}'",
                                reason_code="marker_host_not_matched",
                            )
            else:
                resolved = cand.transition(
                    FindingStatus.rejected,
                    rationale=f"Parameter '{param}' did not trigger a 3xx redirect (status {resp.status_code})",
                    reason_code="no_redirect_observed",
                )

            findings.append(resolved)

        return CheckResult(observations=observations, findings=findings)
