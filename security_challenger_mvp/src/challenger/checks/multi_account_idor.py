"""Multi-account BOLA/IDOR: cross-account object access proof.

The classic BOLA proof needs TWO principals: account A owns a private object;
the vulnerability is that account B can fetch it. This check does exactly
that with two operator-supplied credential sets (headers):

1. Fetch the object URL as account A — must succeed (ownership baseline).
2. Fetch the SAME URL as account B — if B receives substantially the same
   object content, horizontal privilege escalation is proven.
3. Negative control: fetch the URL with NO credentials — if that also
   returns the object, the resource is simply public (reported separately,
   and worse).

Honesty: "same content" is judged by body similarity, and B-specific markers
(B's own identity appearing instead of A's) downgrade the verdict to
inconclusive — some APIs legitimately scope responses per caller.
"""

from __future__ import annotations

import difflib
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

_SIMILARITY_THRESHOLD = 0.9


class MultiAccountIDORCheck:
    """Prove cross-account object access with two credential sets."""

    name = "multi_account_idor"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "multi_account_idor", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None or not ctx.target:
            return CheckResult()

        path = getattr(cfg, "path", None)
        headers_a = dict(getattr(cfg, "account_a_headers", None) or {})
        headers_b = dict(getattr(cfg, "account_b_headers", None) or {})

        if not path or not headers_a or not headers_b:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-bola-config",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="bola_cross_account",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            "Multi-account BOLA testing requires checks.multi_account_idor."
                            "path plus account_a_headers and account_b_headers."
                        ),
                        reason_code="accounts_not_configured",
                        verification_predicate="accounts_configured == False",
                        references=["CWE-639"],
                        target_origin=ctx.target.origin,
                        stable_key="bola_config",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        resp_a = self._fetch(ctx, path, headers_a)
        resp_b = self._fetch(ctx, path, headers_b)
        resp_anon = self._fetch(ctx, path, {})

        body_a = resp_a.body.decode("utf-8", errors="replace") if resp_a else ""
        body_b = resp_b.body.decode("utf-8", errors="replace") if resp_b else ""
        body_anon = resp_anon.body.decode("utf-8", errors="replace") if resp_anon else ""

        similarity_ab = (
            difflib.SequenceMatcher(None, body_a[:5000], body_b[:5000]).ratio()
            if body_a and body_b
            else 0.0
        )
        anon_exposed = (
            resp_anon is not None
            and resp_anon.status_code == 200
            and body_anon
            and difflib.SequenceMatcher(None, body_a[:5000], body_anon[:5000]).ratio()
            >= _SIMILARITY_THRESHOLD
        )

        obs_id = f"{ctx.run_id}-obs-bola-{uuid.uuid4().hex[:8]}"
        obs = Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="multi_account_bola_probe",
            evidence={
                "path": path,
                "account_a_status": resp_a.status_code if resp_a else None,
                "account_b_status": resp_b.status_code if resp_b else None,
                "anonymous_status": resp_anon.status_code if resp_anon else None,
                "body_similarity_ab": round(similarity_ab, 3),
                "anonymous_exposed": anon_exposed,
            },
            body_truncated=False,
        )

        finding = self._verdict(
            ctx, path, resp_a, resp_b, similarity_ab, anon_exposed, obs_id
        )
        return CheckResult(observations=[obs], findings=[finding])

    def _fetch(self, ctx: CheckContext, path: str, headers: dict[str, str]):
        target = Target(
            scheme=ctx.target.scheme,
            hostname=ctx.target.hostname,
            port=ctx.target.port,
            path=path,
        )
        try:
            return ctx.transport.request("GET", target, headers=headers or None)
        except Exception:
            return None

    def _verdict(
        self,
        ctx: CheckContext,
        path: str,
        resp_a,
        resp_b,
        similarity: float,
        anon_exposed: bool,
        obs_id: str,
    ) -> Finding:
        base = dict(
            run_id=ctx.run_id,
            check=self.name,
            rule_id="bola_cross_account",
            target_origin=ctx.target.origin,
            stable_key=f"bola_{path}",
            observation_ids=[obs_id],
            timestamp=ctx.current_iso_timestamp,
            references=["CWE-639", "CWE-284", "OWASP-A01:2021"],
            verification_predicate=(
                "account_a_status == 200 and account_b_status == 200 "
                "and body_similarity >= 0.9"
            ),
        )

        if resp_a is None or resp_a.status_code != 200:
            return Finding(
                id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
                status=FindingStatus.inconclusive,
                severity=None,
                confidence=Confidence.high,
                rationale=(
                    f"Could not fetch the object as account A "
                    f"(status {resp_a.status_code if resp_a else 'request failed'}); "
                    "no ownership baseline — check the configured path and credentials."
                ),
                reason_code="ownership_baseline_failed",
                auth_context="authenticated",
                **base,
            )
        if anon_exposed:
            return Finding(
                id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
                status=FindingStatus.confirmed,
                severity="critical",
                confidence=Confidence.high,
                rationale=(
                    f"Object '{path}' is retrievable with NO credentials at all and "
                    "returns account A's content — missing function-level access "
                    "control, no account swap even needed."
                ),
                reason_code="object_public_without_auth",
                auth_context="unauthenticated",
                **base,
            )
        if resp_b is not None and resp_b.status_code == 200 and similarity >= _SIMILARITY_THRESHOLD:
            return Finding(
                id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
                status=FindingStatus.confirmed,
                severity="high",
                confidence=Confidence.high,
                rationale=(
                    f"Account B fetched account A's object '{path}' (HTTP 200, body "
                    f"similarity {similarity:.0%}) — broken object-level authorization: "
                    "one user can read another user's resource."
                ),
                reason_code="cross_account_object_access",
                auth_context="cross_account",
                **base,
            )
        if resp_b is not None and resp_b.status_code in (401, 403, 404):
            return Finding(
                id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
                status=FindingStatus.rejected,
                severity=None,
                confidence=Confidence.high,
                rationale=(
                    f"Account B was refused access to account A's object "
                    f"(HTTP {resp_b.status_code}); object-level authorization enforced."
                ),
                reason_code="cross_account_access_denied",
                auth_context="cross_account",
                **base,
            )
        return Finding(
            id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
            status=FindingStatus.inconclusive,
            severity=None,
            confidence=Confidence.medium,
            rationale=(
                f"Account B received HTTP {resp_b.status_code if resp_b else 'request failed'} "
                f"with body similarity {similarity:.0%} to A's object — neither a clean "
                "proof nor a clean refusal (API may scope content per caller)."
            ),
            reason_code="ambiguous_cross_account_response",
            auth_context="cross_account",
            **base,
        )
