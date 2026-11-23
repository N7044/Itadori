"""Unified verification layer: refute-vote protocol for active checks.

Before any finding may stand as confirmed, the signal that justified it must
survive three refutation attempts:

  1. baseline_repeat — the unmodified target is re-requested. If the target
     stopped answering, a missing signal means "target down", not "safe":
     the verdict is inconclusive, never a silent pass/fail.
  2. neutralized_payload — the same request with the payload replaced by an
     inert value. If the signal still appears, it was not caused by the
     payload (endpoint reflects/errors on everything): refuted.
  3. canary — an unrelated random marker. If the signal appears, the endpoint
     is not answering our probes at all: refuted.

A finding is confirmed only when every refute vote FAILS to reproduce the
signal. This is the shared protocol any active check can opt into.
"""

from challenger.verification.refute import (
    RefuteOutcome,
    RefuteVerdict,
    Vote,
    run_refute_votes,
)

__all__ = ["RefuteOutcome", "RefuteVerdict", "Vote", "run_refute_votes"]
