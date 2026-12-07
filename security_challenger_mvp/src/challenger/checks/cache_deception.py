"""Web cache deception testing: trick shared caches into storing private pages.

Technique: some origin stacks confuse paths — /account/settings serves the
private account page, and /account/settings/anything.css serves THE SAME page
because the router ignores everything after a certain segment. A shared cache
(CDN, reverse proxy) in front keys on the URL suffix: .css looks static, so it
caches the response — now anyone can read the private page from the cache.

Proof steps (black-box, honest):
1. Soft-404 guard: obtain the origin's cached soft-404 baseline via
   ctx.get_soft404_baseline(). A catch-all / SPA shell is NEVER treated as a
   private page.
2. Baseline & privacy proof: fetch the private path (using configured auth
   headers if present). Confirmation requires EITHER configured auth headers OR
   a private-data signal in the baseline response.
3. Deception probe & cache HIT: fetch <private path>/deception-<token>.css; if
   the body substantially matches the baseline AND repeat/probe headers show an
   explicit shared-cache HIT (Age > 0 or X-Cache/CF-Cache-Status HIT), confirm
   HIGH; otherwise at most inconclusive.
"""

from __future__ import annotations

import difflib
import re
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

_CACHE_HIT_RE = re.compile(r"hit", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PRIVATE_SIGNAL_RE = re.compile(
    r"\b(account settings|billing address|api[_-]?key|access[_-]?token|"
    r"ssn|social security|date of birth|change password|private profile)\b",
    re.IGNORECASE,
)


def _configured_auth_headers(ctx: CheckContext, cfg) -> dict[str, str]:
    headers = dict(getattr(cfg, "auth_headers", None) or {})
    if headers:
        return headers
    ma = getattr(ctx.config.checks, "multi_account_idor", None)
    return dict(getattr(ma, "account_a_headers", None) or {}) if ma is not None else {}


def _has_private_data_signal(resp, body_text: str) -> bool:
    for name, value in resp.headers or []:
        lname = name.lower()
        if lname == "set-cookie":
            return True
        if lname == "cache-control":
            lval = value.lower()
            if "private" in lval or "no-store" in lval:
                return True
    if _EMAIL_RE.search(body_text):
        return True
    if _PRIVATE_SIGNAL_RE.search(body_text):
        return True
    return False


class CacheDeceptionCheck:
    """Detect origin path-confusion that lets caches store private pages."""

    name = "cache_deception"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "cache_deception", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None or not ctx.target:
            return CheckResult()

        private_paths = getattr(cfg, "private_paths", None) or [
            "/account", "/profile", "/dashboard", "/settings",
        ]
        suffix = getattr(cfg, "static_suffix", ".css") or ".css"
        token = uuid.uuid4().hex[:8]
        auth_headers = _configured_auth_headers(ctx, cfg)
        soft404 = ctx.get_soft404_baseline()

        observations: list[Observation] = []
        findings: list[Finding] = []

        for private_path in private_paths:
            result = self._probe_path(
                ctx,
                private_path,
                suffix,
                token,
                observations,
                auth_headers=auth_headers,
                soft404=soft404,
            )
            if result is not None:
                findings.append(result)

        return CheckResult(observations=observations, findings=findings)

    def _get(self, ctx: CheckContext, path: str, *, headers: dict[str, str] | None = None):
        target = Target(
            scheme=ctx.target.scheme,
            hostname=ctx.target.hostname,
            port=ctx.target.port,
            path=path,
        )
        try:
            if headers:
                return ctx.transport.request("GET", target, headers=headers)
            return ctx.transport.request("GET", target)
        except Exception:
            return None

    @staticmethod
    def _headers_dict(resp) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, value in resp.headers or []:
            out[name.lower()] = value
        return out

    def _probe_path(
        self,
        ctx: CheckContext,
        private_path: str,
        suffix: str,
        token: str,
        observations: list[Observation],
        *,
        auth_headers: dict[str, str],
        soft404,
    ) -> Finding | None:
        hdrs = auth_headers or None
        baseline = self._get(ctx, private_path, headers=hdrs)
        if baseline is None or baseline.status_code != 200:
            return None
        if soft404.available and soft404.matches_response(
            baseline.status_code, baseline.body or b"", probed_path=private_path
        ):
            return None  # catch-all / SPA shell is not a private page
        baseline_body = baseline.body.decode("utf-8", errors="replace")
        if len(baseline_body) < 100:
            return None  # too small to be a meaningful private page

        deception_path = f"{private_path.rstrip('/')}/deception-{token}{suffix}"
        probe = self._get(ctx, deception_path, headers=hdrs)
        if probe is None or probe.status_code != 200:
            return None
        if soft404.available and soft404.matches_response(
            probe.status_code, probe.body or b"", probed_path=deception_path
        ):
            return None
        probe_body = probe.body.decode("utf-8", errors="replace")

        similarity = difflib.SequenceMatcher(
            None, baseline_body[:5000], probe_body[:5000]
        ).ratio()
        if similarity < 0.7:
            return None  # not the same page — no confusion

        headers = self._headers_dict(probe)
        cache_control = headers.get("cache-control", "")
        age = headers.get("age")
        x_cache = headers.get("x-cache") or headers.get("cf-cache-status") or ""
        cacheable_cc = (
            "public" in cache_control.lower()
            or "s-maxage" in cache_control.lower()
            or ("max-age" in cache_control.lower()
                and "private" not in cache_control.lower()
                and "no-store" not in cache_control.lower())
        )

        # Repeat fetch: an Age/X-Cache HIT proves the shared cache stored it.
        repeat = self._get(ctx, deception_path, headers=hdrs)
        repeat_headers = self._headers_dict(repeat) if repeat else {}
        repeat_age = repeat_headers.get("age")
        repeat_x_cache = (
            repeat_headers.get("x-cache") or repeat_headers.get("cf-cache-status") or ""
        )
        served_from_cache = (
            (repeat_age is not None and str(repeat_age).isdigit() and int(repeat_age) > 0)
            or bool(_CACHE_HIT_RE.search(repeat_x_cache or ""))
            or (age is not None and str(age).isdigit() and int(age) > 0)
            or bool(_CACHE_HIT_RE.search(x_cache or ""))
        )

        has_auth = bool(auth_headers)
        private_signal = _has_private_data_signal(baseline, baseline_body)
        has_privacy_proof = has_auth or private_signal

        obs_id = f"{ctx.run_id}-obs-cachedec-{uuid.uuid4().hex[:8]}"
        observations.append(
            Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                timestamp=ctx.current_iso_timestamp,
                kind="cache_deception_probe",
                evidence={
                    "private_path": private_path,
                    "deception_path": deception_path,
                    "baseline_status": baseline.status_code,
                    "probe_status": probe.status_code,
                    "body_similarity": round(similarity, 3),
                    "cache_control": cache_control or None,
                    "age": repeat_age or age,
                    "x_cache": repeat_x_cache or x_cache or None,
                    "served_from_cache": served_from_cache,
                    "auth_configured": has_auth,
                    "private_data_signal": private_signal,
                },
                body_truncated=False,
            )
        )

        if served_from_cache and not has_privacy_proof:
            return Finding(
                id=f"{ctx.run_id}-find-cachedec-{uuid.uuid4().hex[:8]}",
                run_id=ctx.run_id,
                check=self.name,
                rule_id="cache_deception_private_cached",
                status=FindingStatus.inconclusive,
                severity=None,
                confidence=Confidence.low,
                rationale=(
                    f"Path '{deception_path}' mirrored '{private_path}' (similarity {similarity:.0%}) "
                    "and showed a cache HIT, but neither configured auth headers nor a private-data "
                    "signal proved the response contains private user data rather than public content."
                ),
                reason_code="path_confusion_privacy_unproven",
                verification_predicate=(
                    "not soft404 AND (auth_configured OR private_data_signal) AND cache_hit_observed"
                ),
                references=["CWE-525", "OWASP-A05:2021"],
                target_origin=ctx.target.origin,
                stable_key=f"cache_deception_{private_path}",
                observation_ids=[obs_id],
                timestamp=ctx.current_iso_timestamp,
            )

        if served_from_cache or cacheable_cc:
            confirmed = served_from_cache and has_privacy_proof
            return Finding(
                id=f"{ctx.run_id}-find-cachedec-{uuid.uuid4().hex[:8]}",
                run_id=ctx.run_id,
                check=self.name,
                rule_id="cache_deception_private_cached",
                status=FindingStatus.confirmed if confirmed else FindingStatus.inconclusive,
                severity="high" if confirmed else None,
                confidence=Confidence.high if confirmed else Confidence.medium,
                rationale=(
                    f"Private page '{private_path}' is served under the static-looking "
                    f"URL '{deception_path}' (similarity {similarity:.0%}) and was observed "
                    "served from a shared cache — private content is publicly retrievable."
                    if confirmed else
                    f"Private page '{private_path}' is path-confused with '{deception_path}' "
                    f"(similarity {similarity:.0%}) and the response is cacheable "
                    f"('{cache_control}'), but no cache HIT was observed — a shared cache "
                    "in front would store it."
                ),
                reason_code=(
                    "private_content_served_from_cache" if confirmed
                    else "path_confusion_cacheable_not_proven"
                ),
                verification_predicate=(
                    "not soft404 AND (auth_configured OR private_data_signal) AND body_similarity > 0.7 AND cache_hit_observed"
                ),
                references=["CWE-525", "CWE-200", "OWASP-A05:2021"],
                target_origin=ctx.target.origin,
                stable_key=f"cache_deception_{private_path}",
                observation_ids=[obs_id],
                timestamp=ctx.current_iso_timestamp,
            )

        return Finding(
            id=f"{ctx.run_id}-find-cachedec-{uuid.uuid4().hex[:8]}",
            run_id=ctx.run_id,
            check=self.name,
            rule_id="cache_deception_private_cached",
            status=FindingStatus.inconclusive,
            severity=None,
            confidence=Confidence.medium,
            rationale=(
                f"Origin is path-confused ('{deception_path}' mirrors '{private_path}', "
                f"similarity {similarity:.0%}) but the response is not cacheable and no "
                "cache HIT was observed."
            ),
            reason_code="path_confusion_not_cacheable",
            verification_predicate="body_similarity > 0.7 and not cacheable",
            references=["CWE-525", "OWASP-A05:2021"],
            target_origin=ctx.target.origin,
            stable_key=f"cache_deception_{private_path}",
            observation_ids=[obs_id],
            timestamp=ctx.current_iso_timestamp,
        )
