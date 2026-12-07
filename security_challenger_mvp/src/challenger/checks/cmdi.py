"""OS command injection detection (time-based, reproducible-delay proof).

Detection principle: append shell-metacharacter delay payloads to parameter
values. If the parameter reaches a shell, the response time jumps by the
injected delay. Confirmation requires a REPRODUCIBLE delta: two delayed
probes while an interleaved control request stays at baseline speed.

Payload families cover POSIX separators (; | & backtick $()) and a Windows
ping-based delay. Delay is bounded (2s default) and never destructive — sleep
and ping only, no filesystem/process/network commands.

SAFETY & OPERATIONAL GUARANTEES:
- Disabled by default; requires checks.cmdi.enabled + authorization.acknowledged.
- BENIGN DELAY COMMANDS ONLY: sleep / ping -n. Never sends commands that read,
  write, delete, or exfiltrate (no ls/cat/rm/curl/wget/id/whoami).
- Tests only parameters present in the target query string or listed in
  checks.cmdi.parameters.
- Evidence stores parameter, payload family, and timing numbers only.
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
    get_point_baseline,
    is_root_query_point,
    point_default_value,
    slug_for_point,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse

_DELAY_S = 2.0
_THRESHOLD_MS = _DELAY_S * 1000.0 * 0.8

# (payload_family, payload_template) — {d} is the integer delay.
# POSIX sleep payloads are platform-accurate: `sleep` behaves identically on
# every Unix-like target. The Windows ping delay is kept as a secondary,
# NON-CONFIRMING family: on Linux/macOS/serverless targets `ping -n 3` does
# not sleep (flag mismatch), so a windows-only differential is treated as a
# platform/latency artifact, never as confirmation. This is the fix for the
# observed false positive where a Cloudflare/Linux endpoint "confirmed" cmdi
# via windows_ping with two ~2s probes that did not reproduce serially.
_POSIX_PAYLOADS: list[tuple[str, str]] = [
    ("posix_semicolon", "; sleep {d}"),
    ("posix_pipe", "| sleep {d}"),
    ("posix_ampersand", "& sleep {d}"),
    ("posix_backtick", "`sleep {d}`"),
    ("posix_dollar_paren", "$(sleep {d})"),
]
_WINDOWS_PAYLOADS: list[tuple[str, str]] = [
    ("windows_ping", "& ping -n 3 127.0.0.1"),
]
_PAYLOADS: list[tuple[str, str]] = _POSIX_PAYLOADS + _WINDOWS_PAYLOADS


class CommandInjectionCheck(Check):
    """OS command injection confirmation check (time-based).

    Kill-chain phase: exploitation_confirmation — a reproducible server-side
    delay proves the value reached a shell.
    """

    name: str = "cmdi"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "cmdi", None)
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

        def _measure_target(target) -> float | None:
            try:
                resp = ctx.transport.request("GET", target)
            except Exception:
                return None
            return resp.elapsed_ms

        for endpoint, location, param in points:
            ep_base, base_exc = get_point_baseline(
                ctx, endpoint, location, param, baseline, baseline_cache, default_fallback="1"
            )
            tag, skey_suffix, target_url = slug_for_point(ctx, endpoint, location, param)
            extra_finding_kwargs: dict = {"target_url": target_url} if target_url else {}
            if ep_base is None:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-cmdi-{tag}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cmdi_timing_unavailable",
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
                        message=f"CMDi baseline for {location} parameter '{param}' failed: {base_exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            base_ms = ep_base.elapsed_ms
            if base_ms is None and is_root_query_point(ctx, endpoint, location):
                base_ms = _measure_target(ctx.target)
            if base_ms is None:
                obs = Observation(
                    id=f"{ctx.run_id}-obs-cmdi-{tag}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cmdi_timing_unavailable",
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
                        id=f"{ctx.run_id}-find-cmdi-{tag}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.low,
                        rationale=(
                            f"Timing measurement unavailable for {location} parameter '{param}' "
                            "(transport did not report elapsed time); time-based command "
                            "injection could not be evaluated."
                        ),
                        verification_predicate="timing_measurable == False",
                        observation_ids=[obs.id],
                        reason_code="timing_unavailable",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="cmdi_time_based",
                        target_origin=ctx.target.origin,
                        stable_key=f"cmdi_{skey_suffix}",
                        **extra_finding_kwargs,
                    )
                )
                continue

            obs_id = f"{ctx.run_id}-obs-cmdi-{tag}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-cmdi-{tag}"
            stable_key = f"cmdi_{skey_suffix}"
            curr_val = point_default_value(ctx, endpoint, location, param) or "1"

            def _measure_val(val: str) -> float | None:
                try:
                    if is_root_query_point(ctx, endpoint, location):
                        resp = ctx.transport.request("GET", build_probe_target(ctx, param, val))
                    else:
                        resp = send_probe(ctx, endpoint, location, param, val)
                except Exception:
                    return None
                return resp.elapsed_ms

            def _measure_ctrl() -> float | None:
                if is_root_query_point(ctx, endpoint, location):
                    return _measure_target(ctx.target)
                return _measure_val(curr_val)

            confirmed_family: str | None = None
            measured: list[float] = []
            control_ms: float | None = None
            windows_only: tuple[str, list[float], float] | None = None

            def _probe_family(family: str, template: str) -> tuple[list[float], float] | None:
                value = curr_val + template.format(d=int(_DELAY_S))
                t1 = _measure_val(value)
                if t1 is None:
                    return None
                control = _measure_ctrl()
                t2 = _measure_val(value)
                if t2 is None or control is None:
                    return None
                if (
                    t1 >= base_ms + _THRESHOLD_MS
                    and t2 >= base_ms + _THRESHOLD_MS
                    and control < base_ms + _THRESHOLD_MS
                ):
                    return [t1, t2], control
                return None

            for family, template in _POSIX_PAYLOADS:
                hit = _probe_family(family, template)
                if hit is not None:
                    confirmed_family = family
                    measured, control_ms = hit
                    break

            if confirmed_family is None:
                for family, template in _WINDOWS_PAYLOADS:
                    hit = _probe_family(family, template)
                    if hit is not None:
                        w_measured, w_control = hit
                        windows_only = (family, w_measured, w_control)
                        break

            if confirmed_family is not None:
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cmdi_time_differential",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "payload_family": confirmed_family,
                        "baseline_ms": round(base_ms, 1),
                        "delayed_ms": [round(m, 1) for m in measured],
                        "control_ms": round(control_ms, 1),
                        "delay_seconds": _DELAY_S,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.medium,
                        rationale=(
                            f"Parameter '{param}' ({location}) showed a reproducible server-side delay with the "
                            f"'{confirmed_family}' payload: two probes took >= {_DELAY_S:g}s while the "
                            "interleaved control request stayed at baseline speed. The value reaches a "
                            "shell. Only benign sleep/ping delays were sent. (CWE-78)"
                        ),
                        verification_predicate="reproducible_delay_with_normal_control == True",
                        observation_ids=[obs_id],
                        reason_code="cmdi_time_differential",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="cmdi_time_based",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )
            elif windows_only is not None:
                family, w_measured, w_control = windows_only
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cmdi_windows_family_only",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "payload_family": family,
                        "baseline_ms": round(base_ms, 1),
                        "delayed_ms": [round(m, 1) for m in w_measured],
                        "control_ms": round(w_control, 1),
                        "delay_seconds": _DELAY_S,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.medium,
                        rationale=(
                            f"Parameter '{param}' ({location}) showed a reproducible delay only for the "
                            f"'{family}' payload and for no POSIX 'sleep' family. 'ping -n' is "
                            "Windows-specific and cannot produce this delay on Linux/macOS/"
                            "serverless stacks, so this is most likely scan-load or latency "
                            "noise. Re-run serially (concurrency 1) and confirm the target OS "
                            "before treating this as command injection. (CWE-78)"
                        ),
                        verification_predicate="posix_corroborated_delay == True",
                        observation_ids=[obs_id],
                        reason_code="windows_family_uncorroborated",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="cmdi_time_based",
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
                    kind="cmdi_no_differential",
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
                            f"No reproducible timing differential observed for {location} parameter '{param}' "
                            "across shell-metacharacter delay payloads; this does not show the "
                            "parameter is safe."
                        ),
                        verification_predicate="reproducible_delay_with_normal_control == False",
                        observation_ids=[obs_id],
                        reason_code="no_cmdi_differential",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="cmdi_time_based",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
