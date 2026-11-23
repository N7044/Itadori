"""Race condition testing: last-byte synchronized parallel requests.

Technique: open N connections to the same endpoint, send each request EXCEPT
its final byte, release all final bytes at once (threading barrier), then read
the responses. The requests land within milliseconds of each other, exposing
time-of-check/time-of-use (TOCTOU) flaws — e.g. a one-time coupon redeemed
twice, a balance spent past its limit.

Honesty model: without knowing endpoint semantics we cannot claim a
vulnerability from parallel successes alone. The operator marks the endpoint
`expect_single_success` (a one-time action). Multiple success responses under
the barrier then confirm the race; otherwise the result is inconclusive with
the full status/timing distribution as evidence.

Raw sockets are policy-gated (checked resolver + pinned bare IP), same
hygiene pattern as the TLS probe and WebSocket check.
"""

from __future__ import annotations

import threading
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.policy import select_pinned_ip
from challenger.net.rawhttp import (
    RawResponse,
    build_http_request,
    open_raw_socket,
    read_until_idle,
)


class RaceConditionCheck:
    """Detect TOCTOU race conditions via synchronized parallel requests."""

    name = "race_condition"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "race_condition", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None or ctx.dns_resolver is None or not ctx.target:
            return CheckResult()

        path = getattr(cfg, "path", None)
        count = int(getattr(cfg, "requests", 5))
        method = getattr(cfg, "method", "POST")
        body_text = getattr(cfg, "body", None)
        expect_single = bool(getattr(cfg, "expect_single_success", False))
        timeout = float(getattr(cfg, "timeout_seconds", 6.0))

        if not path:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-race-nopath",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="race_condition_toctou",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            "No endpoint configured for race testing. Set "
                            "checks.race_condition.path to a state-changing, "
                            "ideally single-use endpoint."
                        ),
                        reason_code="no_endpoint_configured",
                        verification_predicate="endpoint_configured == False",
                        references=["CWE-367"],
                        target_origin=ctx.target.origin,
                        stable_key="race_no_endpoint",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        use_tls = ctx.target.scheme == "https"
        port = ctx.target.port or (443 if use_tls else 80)
        try:
            answers = ctx.dns_resolver.resolve(ctx.target.hostname, port)
            pinned_ip = select_pinned_ip(
                ctx.target.hostname, answers, lab=ctx.config.lab
            )
        except Exception as exc:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-race-resolve",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="race_condition_toctou",
                        status=FindingStatus.error,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Cannot resolve/pin target for race probe: {exc}",
                        reason_code="resolve_failed",
                        verification_predicate="resolve_succeeded == True",
                        references=["CWE-367"],
                        target_origin=ctx.target.origin,
                        stable_key="race_resolve",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        body = (body_text or "").encode("utf-8")
        headers: list[tuple[str, str]] = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Content-Length", str(len(body))),
            ("Connection", "keep-alive"),
        ]
        full_request = build_http_request(
            method, path, ctx.target.hostname, headers=headers, body=body
        )

        responses = self._fire_barrier(
            ctx, pinned_ip, port, use_tls, full_request, count, timeout
        )
        obs = self._observation(ctx, path, method, responses)
        findings = self._verdict(ctx, obs, expect_single)
        return CheckResult(observations=[obs], findings=findings)

    def _fire_barrier(
        self,
        ctx: CheckContext,
        ip: str,
        port: int,
        use_tls: bool,
        full_request: bytes,
        count: int,
        timeout: float,
    ) -> list[RawResponse]:
        """Send `count` copies of the request with last-byte synchronization."""
        count = max(2, min(count, 20))
        head, tail = full_request[:-1], full_request[-1:]
        barrier = threading.Barrier(count)
        results: list[RawResponse | None] = [None] * count

        def worker(index: int) -> None:
            try:
                sock = open_raw_socket(
                    host=ctx.target.hostname, ip=ip, port=port,
                    use_tls=use_tls, timeout=timeout,
                )
            except (ConnectionError, OSError, TimeoutError) as exc:
                results[index] = RawResponse(
                    status_code=None, head=b"", body=b"",
                    elapsed_seconds=0.0, error=f"connect: {exc}",
                )
                return
            try:
                sock.sendall(head)
                barrier.wait(timeout=timeout)
                import time

                started = time.monotonic()
                sock.sendall(tail)
                raw = read_until_idle(sock, idle_timeout=timeout)
                elapsed = time.monotonic() - started
                resp_head, _, resp_body = raw.partition(b"\r\n\r\n")
                status = None
                parts = resp_head.split(b"\r\n", 1)[0].split(b" ")
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
                results[index] = RawResponse(
                    status_code=status, head=resp_head, body=resp_body,
                    elapsed_seconds=elapsed,
                )
            except (threading.BrokenBarrierError, ConnectionError, OSError,
                    TimeoutError) as exc:
                results[index] = RawResponse(
                    status_code=None, head=b"", body=b"",
                    elapsed_seconds=0.0, error=str(exc),
                )
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        threads = [threading.Thread(target=worker, args=(i,), daemon=True)
                   for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=timeout * 3)
        return [r for r in results if r is not None]

    def _observation(
        self,
        ctx: CheckContext,
        path: str,
        method: str,
        responses: list[RawResponse],
    ) -> Observation:
        obs_id = f"{ctx.run_id}-obs-race-{uuid.uuid4().hex[:8]}"
        statuses = [r.status_code for r in responses]
        elapsed = [round(r.elapsed_seconds, 3) for r in responses]
        return Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="race_condition_probe",
            evidence={
                "path": path,
                "method": method,
                "request_count": len(responses),
                "status_codes": statuses,
                "success_count": sum(1 for s in statuses if s and 200 <= s < 300),
                "elapsed_seconds": elapsed,
                "max_spread_seconds": (max(elapsed) - min(elapsed)) if elapsed else None,
                "errors": [r.error for r in responses if r.error],
            },
            body_truncated=False,
        )

    def _verdict(
        self,
        ctx: CheckContext,
        obs: Observation,
        expect_single: bool,
    ) -> list[Finding]:
        ev = obs.evidence
        successes = ev["success_count"]
        total = ev["request_count"]

        if successes == 0:
            status = FindingStatus.inconclusive
            reason = "no_successful_responses"
            rationale = (
                f"None of the {total} parallel requests succeeded; race "
                "behavior cannot be assessed on a failing endpoint."
            )
            severity = None
        elif expect_single and successes > 1:
            status = FindingStatus.confirmed
            reason = "single_use_action_succeeded_multiple_times"
            rationale = (
                f"Endpoint was sent {total} synchronized requests and "
                f"{successes} succeeded — a supposedly single-use action was "
                "honored multiple times (TOCTOU race condition)."
            )
            severity = "high"
        elif successes > 1:
            status = FindingStatus.inconclusive
            reason = "multiple_successes_semantics_unknown"
            rationale = (
                f"{successes}/{total} synchronized requests succeeded. Whether "
                "this is a race depends on endpoint semantics — set "
                "expect_single_success for one-time actions to confirm."
            )
            severity = None
        else:
            status = FindingStatus.rejected
            reason = "single_success_only"
            rationale = (
                f"Only {successes}/{total} synchronized requests succeeded; "
                "no race behavior observed."
            )
            severity = None

        return [
            Finding(
                id=f"{ctx.run_id}-find-race-{uuid.uuid4().hex[:8]}",
                run_id=ctx.run_id,
                check=self.name,
                rule_id="race_condition_toctou",
                status=status,
                severity=severity,
                confidence=Confidence.medium if status == FindingStatus.confirmed else Confidence.high,
                rationale=rationale,
                reason_code=reason,
                verification_predicate="success_count > 1 and expect_single_success",
                references=["CWE-367", "CWE-362", "OWASP-A04:2021"],
                target_origin=ctx.target.origin,
                stable_key=f"race_{ev['method']}_{ev['path']}",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
            )
        ]
