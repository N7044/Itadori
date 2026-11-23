from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
from typing import Any
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.policy import select_pinned_ip
from challenger.net.transport import Target
from challenger.oob import CallbackHit, CallbackListener, RemoteCallbackChannel

__all__ = ["CallbackHit", "CallbackListener", "SSRFCheck"]


def _is_target_loopback(ctx: CheckContext) -> bool:
    """Determine whether the target's pinned IP is a loopback address.

    The local callback listener binds strictly to 127.0.0.1 and cannot be reached
    by a remote target. SSRF testing is only valid for lab targets on loopback.
    """
    transport = ctx.transport
    if transport is not None and hasattr(transport, "resolve_pinned_ip"):
        try:
            pinned_ip = transport.resolve_pinned_ip(ctx.target)
            return ipaddress.ip_address(pinned_ip).is_loopback
        except Exception:
            return False

    if transport is not None and hasattr(transport, "resolver"):
        try:
            answers = transport.resolver.resolve(ctx.target.hostname, ctx.target.port)
            pinned_ip = select_pinned_ip(ctx.target.hostname, answers, lab=ctx.config.lab)
            return ipaddress.ip_address(pinned_ip).is_loopback
        except Exception:
            return False

    try:
        ip = ipaddress.ip_address(ctx.target.hostname)
        return ip.is_loopback
    except ValueError:
        pass

    if ctx.target.hostname.lower() in ("localhost", "127.0.0.1", "::1"):
        return True

    return False


class SSRFCheck(Check):
    """Server-Side Request Forgery Scanner via Local Controlled Callback.

    Probes user-configured parameters with a local callback URL (127.0.0.1).
    Never connects to external addresses or cloud metadata.
    Disabled by default, requires explicit opt-in.
    """

    name: str = "ssrf"
    required: bool = False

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

        if not ctx.config.authorization.acknowledged:
            return CheckResult(
                findings=[
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="authorization_unacknowledged",
                        message="SSRF check requires authorization acknowledgment",
                    )
                ]
            )

        ssrf_cfg = getattr(ctx.config.checks, "ssrf", None)
        candidate_params = list(
            getattr(ssrf_cfg, "parameters", None) or ["webhook_url", "image_url", "callback", "url"]
        )
        timeout_seconds = float(getattr(ssrf_cfg, "timeout_seconds", 2.0))

        if not candidate_params:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-ssrf-no-parameters",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale="No candidate parameters configured for SSRF check",
                        verification_predicate="parameters_configured == False",
                        reason_code="no_parameters_configured",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="ssrf_callback",
                        target_origin=ctx.target.origin,
                        stable_key="no_params",
                    )
                ]
            )

        if not _is_target_loopback(ctx) and not getattr(ssrf_cfg, "oob_public_base_url", None):
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-ssrf-callback-unreachable",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale="Callback listener is bound to loopback and cannot be reached by a remote server; SSRF not tested against remote targets.",
                        verification_predicate="target_ip_is_loopback == True",
                        reason_code="callback_unreachable_from_target",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="ssrf_callback",
                        target_origin=ctx.target.origin,
                        stable_key="callback_unreachable_from_target",
                    )
                ]
            )

        observations: list[Observation] = []
        findings: list[Finding] = []

        public_base = getattr(ssrf_cfg, "oob_public_base_url", None)
        public_key = getattr(ssrf_cfg, "oob_api_key", None)

        listener: CallbackListener | None = None
        channel: RemoteCallbackChannel | None = None
        if public_base:
            channel = RemoteCallbackChannel(public_base, api_key=public_key)
        else:
            listener = CallbackListener()

        try:
            for param in candidate_params:
                probe_id = uuid.uuid4().hex[:12]
                if channel is not None:
                    callback_url = (
                        f"{channel.base_url}/{probe_id}"
                        f"?probe={probe_id}&param={urllib.parse.quote(param)}"
                    )
                else:
                    assert listener is not None
                    callback_url = f"http://127.0.0.1:{listener.port}/callback?probe={probe_id}&param={param}"

                parsed_query = []
                if ctx.target.query:
                    parsed_query = urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
                filtered_query = [(k, v) for k, v in parsed_query if k != param]
                filtered_query.append((param, callback_url))
                new_query_str = urllib.parse.urlencode(filtered_query)

                probe_target = Target(
                    scheme=ctx.target.scheme,
                    hostname=ctx.target.hostname,
                    port=ctx.target.port,
                    path=ctx.target.path,
                    query=new_query_str,
                )

                cand = Finding(
                    id=f"{ctx.run_id}-find-ssrf-{param}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.candidate,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=f"Candidate SSRF evaluation for parameter '{param}'",
                    verification_predicate="callback_received == True",
                    observation_ids=[],
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="ssrf_callback",
                    target_origin=ctx.target.origin,
                    stable_key=f"ssrf_param_{param}",
                )

                try:
                    resp = ctx.transport.request("GET", probe_target)
                except Exception as exc:
                    obs_err = Observation(
                        id=f"{ctx.run_id}-obs-ssrf-{param}-err-{uuid.uuid4().hex[:6]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="ssrf_probe_error",
                        evidence={
                            "parameter": param,
                            "error": str(exc),
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(obs_err)
                    findings.append(
                        cand.transition(
                            FindingStatus.error,
                            severity=None,
                            reason_code="probe_request_failed",
                            rationale=f"SSRF probe request for parameter '{param}' failed: {exc}",
                        )
                    )
                    continue

                # Wait for callback listener to receive hit
                if channel is not None:
                    hit = channel.wait_hit(probe_id, timeout_seconds)
                else:
                    assert listener is not None
                    hit = listener.wait_for_hit(probe_id=probe_id, timeout=timeout_seconds)

                if hit is not None:
                    obs = Observation(
                        id=f"{ctx.run_id}-obs-ssrf-{param}-{uuid.uuid4().hex[:6]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="ssrf_callback_received",
                        evidence={
                            "parameter": param,
                            "callback_url": callback_url,
                            "callback_hit_timestamp": hit.timestamp,
                            "callback_client_ip": hit.client_ip,
                            "probe_status_code": resp.status_code,
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(obs)
                    resolved = cand.transition(
                        FindingStatus.confirmed,
                        severity=Severity.high,
                        reason_code="ssrf_callback_received",
                        rationale=f"Target triggered a server-side request to local callback listener for parameter '{param}'",
                    )
                    resolved = Finding(
                        id=resolved.id,
                        run_id=resolved.run_id,
                        check=resolved.check,
                        status=resolved.status,
                        severity=resolved.severity,
                        confidence=resolved.confidence,
                        rationale=resolved.rationale,
                        verification_predicate=resolved.verification_predicate,
                        observation_ids=[obs.id],
                        reason_code=resolved.reason_code,
                        timestamp=resolved.timestamp,
                        rule_id=resolved.rule_id,
                        target_origin=resolved.target_origin,
                        stable_key=resolved.stable_key,
                    )
                    findings.append(resolved)
                else:
                    if resp.status_code in (400, 404, 405, 422):
                        obs = Observation(
                            id=f"{ctx.run_id}-obs-ssrf-{param}-{uuid.uuid4().hex[:6]}",
                            run_id=ctx.run_id,
                            check=self.name,
                            kind="ssrf_parameter_unsupported",
                            evidence={
                                "parameter": param,
                                "probe_status_code": resp.status_code,
                                "note": "Target returned client error status indicating parameter may be unsupported",
                            },
                            timestamp=ctx.current_iso_timestamp,
                        )
                        observations.append(obs)
                        resolved = cand.transition(
                            FindingStatus.inconclusive,
                            severity=None,
                            reason_code="parameter_unsupported",
                            rationale=f"Target returned HTTP {resp.status_code} indicating parameter '{param}' is unsupported or endpoint not found",
                        )
                        resolved = Finding(
                            id=resolved.id,
                            run_id=resolved.run_id,
                            check=resolved.check,
                            status=resolved.status,
                            severity=resolved.severity,
                            confidence=resolved.confidence,
                            rationale=resolved.rationale,
                            verification_predicate=resolved.verification_predicate,
                            observation_ids=[obs.id],
                            reason_code=resolved.reason_code,
                            timestamp=resolved.timestamp,
                            rule_id=resolved.rule_id,
                            target_origin=resolved.target_origin,
                            stable_key=resolved.stable_key,
                        )
                        findings.append(resolved)
                    else:
                        obs = Observation(
                            id=f"{ctx.run_id}-obs-ssrf-{param}-{uuid.uuid4().hex[:6]}",
                            run_id=ctx.run_id,
                            check=self.name,
                            kind="ssrf_no_callback",
                            evidence={
                                "parameter": param,
                                "probe_status_code": resp.status_code,
                                "callback_received": False,
                            },
                            timestamp=ctx.current_iso_timestamp,
                        )
                        observations.append(obs)
                        resolved = cand.transition(
                            FindingStatus.rejected,
                            severity=None,
                            reason_code="no_callback_received",
                            rationale=f"No callback observed for parameter '{param}' within the tested window",
                        )
                        resolved = Finding(
                            id=resolved.id,
                            run_id=resolved.run_id,
                            check=resolved.check,
                            status=resolved.status,
                            severity=resolved.severity,
                            confidence=resolved.confidence,
                            rationale=resolved.rationale,
                            verification_predicate=resolved.verification_predicate,
                            observation_ids=[obs.id],
                            reason_code=resolved.reason_code,
                            timestamp=resolved.timestamp,
                            rule_id=resolved.rule_id,
                            target_origin=resolved.target_origin,
                            stable_key=resolved.stable_key,
                        )
                        findings.append(resolved)
        finally:
            if listener is not None:
                listener.close()

        return CheckResult(observations=observations, findings=findings)
