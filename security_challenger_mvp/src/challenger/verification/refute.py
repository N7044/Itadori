"""Refute-vote verification protocol implementation."""

from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

from challenger.checks.base import CheckContext
from challenger.checks.injection_common import build_probe_target
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse


class RefuteVerdict(str, enum.Enum):
    """pass: all refute votes failed to reproduce the signal (confirmation
    stands). refuted: a vote reproduced the signal without the payload.
    inconclusive: target health could not be established."""

    PASS = "pass"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


@dataclass
class Vote:
    name: str
    reproduced_signal: bool
    detail: str


@dataclass
class RefuteOutcome:
    verdict: RefuteVerdict
    target_healthy: bool
    votes: list[Vote] = field(default_factory=list)


def run_refute_votes(
    ctx: CheckContext,
    *,
    param: str | None,
    signal_fn: Callable[[NetworkResponse], bool],
    neutral_value: str = "challenger-neutral",
    canary_value: str | None = None,
    method: str = "GET",
    retries: int = 1,
    backoff_seconds: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
) -> RefuteOutcome:
    """Execute the three refute votes against the current context target.

    `signal_fn` must return True when the response carries the same signal
    that justified confirmation (e.g. the probe marker reflected unescaped).
    `param` is the query parameter the payload was injected into; when None,
    the plain target is replayed for every vote.
    """
    votes: list[Vote] = []

    # ---- Vote 1: baseline repeat (target health) --------------------------
    # The baseline may be retried with capped backoff so transient drops are
    # not misread as target-down.
    baseline_ok = False
    last_error = ""
    for attempt in range(1 + max(0, retries)):
        try:
            ctx.transport.request("GET", ctx.target)
            baseline_ok = True
            break
        except Exception as exc:
            last_error = str(exc)
            if attempt < retries:
                sleep(backoff_seconds * (2**attempt))
    if not baseline_ok:
        votes.append(
            Vote(
                name="baseline_repeat",
                reproduced_signal=False,
                detail=f"target unhealthy after {1 + retries} attempt(s): {last_error}",
            )
        )
        return RefuteOutcome(
            verdict=RefuteVerdict.INCONCLUSIVE, target_healthy=False, votes=votes
        )
    votes.append(
        Vote(name="baseline_repeat", reproduced_signal=False, detail="target healthy")
    )

    def _vote(name: str, value: str) -> Vote:
        target = (
            build_probe_target(ctx, param, value) if param is not None else ctx.target
        )
        try:
            resp = ctx.transport.request(method, target)
        except Exception as exc:
            # A failed refute request cannot refute; note it and treat as not
            # reproduced so the vote never silently confirms anything.
            return Vote(
                name=name,
                reproduced_signal=False,
                detail=f"request failed: {exc}",
            )
        reproduced = bool(signal_fn(resp))
        return Vote(
            name=name,
            reproduced_signal=reproduced,
            detail=("signal reproduced without payload" if reproduced else "no signal"),
        )

    # ---- Vote 2: neutralized payload --------------------------------------
    votes.append(_vote("neutralized_payload", neutral_value))

    # ---- Vote 3: canary ----------------------------------------------------
    canary = canary_value or f"challenger-canary-{uuid.uuid4().hex[:8]}"
    votes.append(_vote("canary", canary))

    refuted = any(v.reproduced_signal for v in votes if v.name != "baseline_repeat")
    return RefuteOutcome(
        verdict=RefuteVerdict.REFUTED if refuted else RefuteVerdict.PASS,
        target_healthy=True,
        votes=votes,
    )


def refute_gate(
    ctx: CheckContext,
    *,
    param: str | None,
    signal_fn: Callable[[NetworkResponse], bool],
) -> RefuteOutcome | None:
    """Run the refute-vote protocol when verification.refute_votes_enabled is
    set; return None (no-op) otherwise. Shared entry point for all checks."""
    cfg = getattr(ctx.config, "verification", None)
    if cfg is None or not cfg.refute_votes_enabled:
        return None
    return run_refute_votes(
        ctx,
        param=param,
        signal_fn=signal_fn,
        retries=cfg.retries,
        backoff_seconds=cfg.backoff_seconds,
    )


def apply_outcome(
    status: FindingStatus,
    severity,
    reason_code: str,
    rationale: str,
    outcome: RefuteOutcome | None,
) -> tuple[FindingStatus, object, str, str]:
    """Apply a refute outcome to a would-be confirmed finding.

    PASS / None: unchanged. REFUTED: downgrade to rejected. INCONCLUSIVE:
    target health unestablished — inconclusive, never silently confirmed.
    """
    if outcome is None or outcome.verdict is RefuteVerdict.PASS:
        return status, severity, reason_code, rationale
    if outcome.verdict is RefuteVerdict.REFUTED:
        return (
            FindingStatus.rejected,
            None,
            f"{reason_code}_refuted",
            rationale
            + " REFUTED by the verification protocol: the signal was reproduced "
            "without the payload (see refute_votes evidence).",
        )
    return (
        FindingStatus.inconclusive,
        None,
        f"{reason_code}_unverified",
        rationale
        + " Verification inconclusive: target unhealthy during refute-vote "
        "baseline repeat (see refute_votes evidence).",
    )
