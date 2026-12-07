"""HTTP request smuggling detection: CL.TE and TE.CL desync probes.

Technique (timing-based, non-destructive): classic smuggling PoCs poison the
next victim's request. This check instead uses HANG probes that leave nothing
queued behind them:

- CL.TE probe: Content-Length covers a complete chunked body
  ("1\\r\\nZ\\r\\n", 6 bytes). A front-end honoring CL forwards it; a back-end
  honoring TE parses chunk "1"/"Z" then waits forever for the next chunk-size
  line -> the response hangs.
- TE.CL probe: Content-Length: 15 with a chunked body whose de-chunked payload
  is 5 bytes ("ABCDE"). A front-end honoring TE considers the message complete
  and forwards the 5-byte body with the stale CL: 15; a back-end honoring CL
  waits for 10 more bytes -> the response hangs.

A hang in BOTH probes while the baseline answers quickly is strong evidence
of a front/back parsing disagreement (desync). A single-direction hang is
reported as inconclusive — proxies can legitimately be slow.

Raw sockets are policy-gated: hostname resolved via the caller's checked
resolver, socket connected to the pinned bare IP (same hygiene pattern as
the TLS probe and WebSocket check).
"""

from __future__ import annotations

import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.policy import select_pinned_ip
from challenger.net.rawhttp import (
    RawResponse,
    build_http_request,
    open_raw_socket,
    roundtrip,
)


class RequestSmugglingCheck:
    """Detect front-end/back-end HTTP framing disagreement (desync)."""

    name = "request_smuggling"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "request_smuggling", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None or ctx.dns_resolver is None or not ctx.target:
            return CheckResult()

        timeout = float(getattr(cfg, "timeout_seconds", 6.0))
        threshold = float(getattr(cfg, "delay_threshold_seconds", 3.0))
        repetitions = max(2, int(getattr(cfg, "repetitions", 2)))
        use_tls = ctx.target.scheme == "https"
        port = ctx.target.port or (443 if use_tls else 80)
        path = ctx.target.path or "/"

        try:
            answers = ctx.dns_resolver.resolve(ctx.target.hostname, port)
            pinned_ip = select_pinned_ip(
                ctx.target.hostname, answers, lab=ctx.config.lab
            )
        except Exception as exc:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-smuggle-resolve",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="request_smuggling_desync",
                        status=FindingStatus.error,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Cannot resolve/pin target for raw probes: {exc}",
                        reason_code="resolve_failed",
                        verification_predicate="resolve_succeeded == True",
                        references=["CWE-444"],
                        target_origin=ctx.target.origin,
                        stable_key="smuggling_resolve",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        obs = self._probe(ctx, pinned_ip, port, use_tls, path, timeout, threshold, repetitions)
        findings = self._verdict(ctx, obs, threshold)
        return CheckResult(observations=[obs], findings=findings)

    def _send(
        self,
        ctx: CheckContext,
        ip: str,
        port: int,
        use_tls: bool,
        request: bytes,
        timeout: float,
    ) -> RawResponse:
        ssl_factory = getattr(ctx.transport, "ssl_context_factory", None)
        ssl_context = ssl_factory() if callable(ssl_factory) else getattr(ctx.transport, "ssl_context", None)
        try:
            sock = open_raw_socket(
                host=ctx.target.hostname, ip=ip, port=port,
                use_tls=use_tls, timeout=timeout, ssl_context=ssl_context,
            )
        except (ConnectionError, OSError, TimeoutError) as exc:
            return RawResponse(
                status_code=None, head=b"", body=b"", elapsed_seconds=0.0,
                error=f"connect: {exc}",
            )
        try:
            return roundtrip(sock, request, idle_timeout=timeout)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _probe(
        self,
        ctx: CheckContext,
        ip: str,
        port: int,
        use_tls: bool,
        path: str,
        timeout: float,
        threshold: float,
        repetitions: int = 2,
    ) -> Observation:
        # Baseline: ordinary well-formed POST.
        baseline_req = build_http_request(
            "POST", path, ctx.target.hostname,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Length", "3"),
                ("Connection", "close"),
            ],
            body=b"a=1",
        )

        # CL.TE hang probe: CL covers a complete chunked message.
        clte_body = b"1\r\nZ\r\n"
        clte_req = build_http_request(
            "POST", path, ctx.target.hostname,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Length", str(len(clte_body))),
                ("Transfer-Encoding", "chunked"),
                ("Connection", "keep-alive"),
            ],
            body=clte_body,
        )

        # TE.CL hang probe: de-chunked body (5 bytes) shorter than CL (15).
        tecl_body = b"5\r\nABCDE\r\n0\r\n\r\n"
        tecl_req = build_http_request(
            "POST", path, ctx.target.hostname,
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Length", "15"),
                ("Transfer-Encoding", "chunked"),
                ("Connection", "keep-alive"),
            ],
            body=tecl_body,
        )

        rounds: list[dict] = []
        for idx in range(repetitions):
            base_clte = _resp_dict(self._send(ctx, ip, port, use_tls, baseline_req, timeout))
            clte = _resp_dict(self._send(ctx, ip, port, use_tls, clte_req, timeout))
            base_tecl = _resp_dict(self._send(ctx, ip, port, use_tls, baseline_req, timeout))
            tecl = _resp_dict(self._send(ctx, ip, port, use_tls, tecl_req, timeout))
            rounds.append({
                "round": idx + 1,
                "baseline_clte": base_clte,
                "clte": clte,
                "baseline_tecl": base_tecl,
                "tecl": tecl,
                "clte_hang": _hangs(clte, base_clte, threshold),
                "tecl_hang": _hangs(tecl, base_tecl, threshold),
            })

        clte_hang_count = sum(1 for r in rounds if r["clte_hang"])
        tecl_hang_count = sum(1 for r in rounds if r["tecl_hang"])

        obs_id = f"{ctx.run_id}-obs-smuggle-{uuid.uuid4().hex[:8]}"
        return Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="request_smuggling_probe",
            evidence={
                "repetitions": repetitions,
                "baseline": rounds[-1]["baseline_clte"],
                "clte": rounds[-1]["clte"],
                "tecl": rounds[-1]["tecl"],
                "rounds": rounds,
                "clte_hang_count": clte_hang_count,
                "tecl_hang_count": tecl_hang_count,
                "delay_threshold_seconds": threshold,
            },
            body_truncated=False,
        )

    def _verdict(
        self,
        ctx: CheckContext,
        obs: Observation,
        threshold: float,
    ) -> list[Finding]:
        ev = obs.evidence
        rounds = ev.get("rounds") or []
        if not rounds:
            rounds = [{
                "baseline_clte": ev["baseline"],
                "clte": ev["clte"],
                "baseline_tecl": ev["baseline"],
                "tecl": ev["tecl"],
                "clte_hang": _hangs(ev["clte"], ev["baseline"], threshold),
                "tecl_hang": _hangs(ev["tecl"], ev["baseline"], threshold),
            }]

        all_baselines_ok = all(
            r["baseline_clte"]["error"] is None
            and not r["baseline_clte"]["timed_out"]
            and r["baseline_tecl"]["error"] is None
            and not r["baseline_tecl"]["timed_out"]
            for r in rounds
        )
        clte_consistent = all(bool(r["clte_hang"]) for r in rounds)
        tecl_consistent = all(bool(r["tecl_hang"]) for r in rounds)
        clte_any = any(bool(r["clte_hang"]) for r in rounds)
        tecl_any = any(bool(r["tecl_hang"]) for r in rounds)
        both_edge_rejected = all(
            (r["clte"]["status_code"] or 0) >= 400
            and (r["tecl"]["status_code"] or 0) >= 400
            for r in rounds
        )

        if not all_baselines_ok:
            status = FindingStatus.inconclusive
            reason = "baseline_unreliable"
            rationale = (
                "Baseline request failed or timed out; timing-based desync "
                "detection is not meaningful against an unresponsive target."
            )
            severity = None
            confidence = Confidence.high
        elif clte_consistent and tecl_consistent:
            # Timing-only probes never yield 'confirmed' directly; only serial
            # re-verification (concurrency 1) promotes candidate -> confirmed.
            status = FindingStatus.candidate
            reason = "desync_timing_differential"
            rationale = (
                f"Both CL.TE and TE.CL probes stalled without a response across all {len(rounds)} "
                "interleaved repetitions while baselines answered promptly; marked candidate pending "
                "serial timing re-verification."
            )
            severity = None
            confidence = Confidence.medium
        elif clte_consistent or tecl_consistent:
            status = FindingStatus.inconclusive
            which = "CL.TE" if clte_consistent else "TE.CL"
            reason = f"single_direction_hang_{'clte' if clte_consistent else 'tecl'}"
            rationale = (
                f"The {which} probe consistently stalled across repetitions while the other did not; "
                "single-direction timing evidence is not conclusive."
            )
            severity = None
            confidence = Confidence.low
        elif clte_any or tecl_any:
            status = FindingStatus.inconclusive
            reason = "inconsistent_timing_across_repetitions"
            rationale = (
                "Desync probe hung in one repetition but answered in another; "
                "transient timing jitter is treated as inconclusive rather than a vulnerability."
            )
            severity = None
            confidence = Confidence.low
        elif both_edge_rejected:
            # Edge rejected both probes with HTTP 4xx/5xx: no front/back framing split.
            status = FindingStatus.rejected
            reason = "edge_rejected_both_probes"
            rationale = (
                "Both desync probes were rejected with HTTP error responses across all repetitions "
                f"(CL.TE={ev['clte']['status_code']}, TE.CL={ev['tecl']['status_code']}); "
                "no front/back framing disagreement detected."
            )
            severity = None
            confidence = Confidence.high
        else:
            status = FindingStatus.rejected
            reason = "no_desync_observed"
            rationale = (
                "Neither desync probe stalled consistently relative to baseline; no "
                "front/back framing disagreement observed."
            )
            severity = None
            confidence = Confidence.high

        return [
            Finding(
                id=f"{ctx.run_id}-find-smuggle-{uuid.uuid4().hex[:8]}",
                run_id=ctx.run_id,
                check=self.name,
                rule_id="request_smuggling_desync",
                status=status,
                severity=severity,
                confidence=confidence,
                rationale=rationale,
                reason_code=reason,
                verification_predicate="clte_consistent_hang and tecl_consistent_hang and all_baselines_responsive and serial_reverified",
                references=["CWE-444", "OWASP-A05:2021"],
                target_origin=ctx.target.origin,
                stable_key=f"smuggling_{ctx.target.origin}",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
            )
        ]


def _resp_dict(resp: RawResponse) -> dict:
    return {
        "status_code": resp.status_code,
        "elapsed_seconds": round(resp.elapsed_seconds, 3),
        "timed_out": resp.timed_out,
        "error": resp.error,
    }


def _hangs(probe: dict, baseline: dict, threshold: float) -> bool:
    """A probe 'hangs' only when it stalls with no complete HTTP response."""
    if probe.get("error") is not None:
        return False
    if probe.get("status_code") is not None:
        # Any complete HTTP response (e.g. a slow 500 or 400) means the peer
        # responded rather than stalling mid-framing.
        return False
    if probe.get("timed_out"):
        return True
    return (probe["elapsed_seconds"] - baseline["elapsed_seconds"]) >= threshold
