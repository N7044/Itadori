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
import json
import re
import urllib.parse
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

_SIMILARITY_THRESHOLD = 0.9
_TEMPLATE_PARAM_RE = re.compile(r"\{[^}]+\}")
_STATIC_ASSET_EXTS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map",
    ".xml", ".txt", ".pdf", ".zip",
)
_NON_OBJECT_PATHS = frozenset({
    "/", "/login", "/signin", "/logout", "/signout", "/register", "/signup",
    "/robots.txt", "/sitemap.xml", "/favicon.ico", "/health", "/healthz", "/metrics",
})
_NON_OBJECT_PREFIXES = ("/swagger", "/openapi", "/api-docs")
_IDENTITY_JSON_KEYS = frozenset({
    "user", "username", "email", "owner", "account", "user_id", "account_id",
    "owner_id", "sub", "name", "login",
})


def _path_pattern(path_only: str) -> str:
    segs = [s for s in path_only.strip("/").split("/") if s]
    norm = ["<id>" if (s.isdigit() or _TEMPLATE_PARAM_RE.fullmatch(s)) else s for s in segs]
    return "/" + "/".join(norm)


def _has_numeric_id(path_only: str, query: str) -> bool:
    for seg in path_only.strip("/").split("/"):
        if seg.isdigit() and 0 < int(seg) < 10_000_000:
            return True
    if query:
        for _, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
            if v.isdigit() and 0 < int(v) < 10_000_000:
                return True
    return False


def _same_origin(raw_url: str, target: Target) -> bool:
    p = urllib.parse.urlsplit(raw_url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    if not scheme or not host:
        return False
    port = p.port or (443 if scheme == "https" else 80 if scheme == "http" else 0)
    return (scheme, host, port) == (
        target.scheme.lower(),
        target.hostname.lower(),
        target.port,
    )


def _is_excluded_non_id_path(ep_path: str) -> bool:
    lowered = (ep_path or "/").lower()
    if lowered in _NON_OBJECT_PATHS:
        return True
    if lowered.startswith(_NON_OBJECT_PREFIXES):
        return True
    return lowered.endswith(_STATIC_ASSET_EXTS)


def _extract_identity_markers(username: str | None) -> list[str]:
    markers: list[str] = []
    raw = (username or "").strip().lower()
    if len(raw) >= 3:
        markers.append(raw)
        if "@" in raw:
            local = raw.split("@", 1)[0].strip()
            if len(local) >= 3 and local not in markers:
                markers.append(local)
    return markers


def _collect_json_identity_scalars(obj: object, depth: int = 0) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    if depth > 3:
        return found
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _IDENTITY_JSON_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool):
                sv = str(v).strip().lower()
                if sv:
                    found.setdefault(kl, set()).add(sv)
            elif isinstance(v, (dict, list)):
                for ck, cvals in _collect_json_identity_scalars(v, depth + 1).items():
                    found.setdefault(ck, set()).update(cvals)
    elif isinstance(obj, list):
        for item in obj[:5]:
            for ck, cvals in _collect_json_identity_scalars(item, depth + 1).items():
                found.setdefault(ck, set()).update(cvals)
    return found


def _response_is_caller_scoped(ctx: CheckContext, body_a: str, body_b: str) -> str | None:
    """Detect when Account B's response reflects B's own identity rather than A's."""
    auth_cfg = getattr(ctx.config, "auth", None)
    if not (auth_cfg is not None and getattr(auth_cfg, "enabled", False)):
        auth_cfg = getattr(getattr(ctx.config, "crawler", None), "auth", None)
    b_markers: list[str] = []
    if auth_cfg is not None:
        sec = (getattr(auth_cfg, "secondary_accounts", None) or {}).get("account_b")
        if sec is not None:
            b_markers = _extract_identity_markers(getattr(sec, "username", None))
    lower_a = body_a.lower()
    lower_b = body_b.lower()
    for marker in b_markers:
        if marker in lower_b and marker not in lower_a:
            return "account_b_identity_marker_in_response"

    stripped_a = body_a.lstrip()
    stripped_b = body_b.lstrip()
    if stripped_a.startswith("{") and stripped_b.startswith("{"):
        try:
            json_a = json.loads(body_a)
            json_b = json.loads(body_b)
        except ValueError:
            return None
        ids_a = _collect_json_identity_scalars(json_a)
        ids_b = _collect_json_identity_scalars(json_b)
        for key in set(ids_a) & set(ids_b):
            if ids_a[key] != ids_b[key]:
                return f"per_caller_identity_field_diff:{key}"
    return None


class MultiAccountIDORCheck:
    """Prove cross-account object access with two credential sets or live AuthSessions."""

    name = "multi_account_idor"
    required = False

    def _resolve_credentials(
        self, ctx: CheckContext, cfg
    ) -> tuple[dict[str, str], dict[str, str], str | None]:
        """Return ``(headers_a, headers_b, account_b_failure_detail)``."""
        headers_a = dict(getattr(cfg, "account_a_headers", None) or {})
        headers_b = dict(getattr(cfg, "account_b_headers", None) or {})
        sessions = getattr(ctx, "sessions", None)
        if sessions is not None:
            if not headers_a:
                sess_a = sessions.session_for(ctx.target.origin, "account_a", include_failed=True)
                if sess_a is not None and sess_a.success:
                    headers_a = sess_a.request_headers()
            if not headers_b:
                sess_b = sessions.session_for(ctx.target.origin, "account_b", include_failed=True)
                if sess_b is not None:
                    if not sess_b.success:
                        return headers_a, {}, sess_b.detail
                    headers_b = sess_b.request_headers()
        return headers_a, headers_b, None

    def _discover_candidates(
        self, ctx: CheckContext, cfg, *, max_paths: int = 12
    ) -> list[tuple[str, bool]]:
        """Discover ``(path_with_query, is_non_id)`` candidates on the target origin."""
        explicit = getattr(cfg, "path", None)
        if explicit:
            return [(explicit, False)]

        candidates: list[tuple[str, bool]] = []
        seen_paths: set[str] = set()
        seen_patterns: set[str] = set()
        target_origin = ctx.target.origin.rstrip("/")

        def _maybe_add_id(raw_url: str, *, allow_template: bool = False) -> None:
            if len(candidates) >= max_paths:
                return
            p = urllib.parse.urlsplit(raw_url)
            ep_path = p.path or "/"
            if allow_template and _TEMPLATE_PARAM_RE.search(ep_path):
                pat = _path_pattern(ep_path)
                if pat in seen_patterns:
                    return
                ep_path = _TEMPLATE_PARAM_RE.sub("1", ep_path)
            elif not _has_numeric_id(ep_path, p.query):
                return
            full_path = f"{ep_path}?{p.query}" if p.query else ep_path
            if full_path in seen_paths:
                return
            seen_paths.add(full_path)
            seen_patterns.add(_path_pattern(ep_path))
            candidates.append((full_path, False))

        # Tier 1: explicit ID-bearing & templated GET endpoints (highest signal)
        for u in getattr(ctx, "discovered_urls", ()) or ():
            if _same_origin(u, ctx.target):
                _maybe_add_id(u, allow_template=False)

        for ep in getattr(ctx, "endpoints", ()) or ():
            if (getattr(ep, "method", "GET") or "GET").upper() != "GET":
                continue
            if not _same_origin(ep.url, ctx.target):
                continue
            _maybe_add_id(ep.url, allow_template=bool(getattr(ep, "path_params", None)))

        # Tier 2: arbitrary non-ID GET endpoints discovered during crawl
        non_id_pool: list[tuple[int, str]] = []
        seen_non_id: set[str] = set()

        def _collect_non_id(raw_url: str, priority: int) -> None:
            p = urllib.parse.urlsplit(raw_url)
            ep_path = p.path or "/"
            if _is_excluded_non_id_path(ep_path):
                return
            full_path = f"{ep_path}?{p.query}" if p.query else ep_path
            if full_path in seen_paths or full_path in seen_non_id:
                return
            seen_non_id.add(full_path)
            non_id_pool.append((priority, full_path))

        for ep in getattr(ctx, "endpoints", ()) or ():
            if (getattr(ep, "method", "GET") or "GET").upper() != "GET":
                continue
            if not _same_origin(ep.url, ctx.target):
                continue
            # Prefer auth-gated and API/parameterized routes over plain pages
            if getattr(ep, "auth_required", None) is True:
                prio = 0
            elif getattr(ep, "query_params", None) or "/api/" in ep.url.lower():
                prio = 1
            else:
                prio = 2
            _collect_non_id(ep.url, prio)

        for u in getattr(ctx, "discovered_urls", ()) or ():
            if not _same_origin(u, ctx.target):
                continue
            prio = 1 if ("?" in u or "/api/" in u.lower()) else 2
            _collect_non_id(u, prio)

        non_id_pool.sort(key=lambda item: item[0])
        for _, full_path in non_id_pool:
            if len(candidates) >= max_paths:
                break
            seen_paths.add(full_path)
            candidates.append((full_path, True))

        return candidates

    def _discover_paths(self, ctx: CheckContext, cfg, *, max_paths: int = 12) -> list[str]:
        return [p for p, _ in self._discover_candidates(ctx, cfg, max_paths=max_paths)]

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "multi_account_idor", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None or not ctx.target:
            return CheckResult()

        headers_a, headers_b, b_failure_detail = self._resolve_credentials(ctx, cfg)
        if b_failure_detail is not None:
            obs_id = f"{ctx.run_id}-obs-bola-bfail-{uuid.uuid4().hex[:6]}"
            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                timestamp=ctx.current_iso_timestamp,
                kind="multi_account_bola_login_failed",
                evidence={"identity": "account_b", "detail": b_failure_detail},
                body_truncated=False,
            )
            return CheckResult(
                observations=[obs],
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-bola-b-login-failed",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="bola_cross_account",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            "Multi-account BOLA testing degraded to single-account mode because "
                            f"secondary account 'account_b' login failed: {b_failure_detail}."
                        ),
                        reason_code="account_b_login_failed",
                        verification_predicate="account_b_session_active == True",
                        auth_context="authenticated",
                        references=["CWE-639"],
                        observation_ids=[obs_id],
                        target_origin=ctx.target.origin,
                        stable_key="bola_account_b_login_failed",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ],
            )

        explicit_path = getattr(cfg, "path", None)
        if not headers_a or not headers_b:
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
                            "Multi-account BOLA testing requires either auth primary + "
                            "secondary_accounts.account_b sessions OR checks.multi_account_idor."
                            "account_a_headers and account_b_headers."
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

        candidates = self._discover_candidates(ctx, cfg)
        if not candidates:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-bola-nopath",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="bola_cross_account",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            "No checks.multi_account_idor.path configured and no testable GET "
                            "endpoints were discovered to test cross-account object access."
                        ),
                        reason_code="accounts_not_configured" if not explicit_path and not getattr(ctx, "sessions", None) else "no_id_bearing_paths_discovered",
                        verification_predicate="id_bearing_target_path_available == False",
                        auth_context="authenticated",
                        references=["CWE-639"],
                        target_origin=ctx.target.origin,
                        stable_key="bola_config",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        observations: list[Observation] = []
        findings: list[Finding] = []
        for path, is_non_id in candidates:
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
            caller_scope_reason = (
                _response_is_caller_scoped(ctx, body_a, body_b)
                if (resp_b is not None and resp_b.status_code == 200 and similarity_ab >= _SIMILARITY_THRESHOLD)
                else None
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
                    "endpoint_scope": "non_id" if is_non_id else "id_bearing",
                    "account_a_status": resp_a.status_code if resp_a else None,
                    "account_b_status": resp_b.status_code if resp_b else None,
                    "anonymous_status": resp_anon.status_code if resp_anon else None,
                    "body_similarity_ab": round(similarity_ab, 3),
                    "anonymous_exposed": anon_exposed,
                    "caller_scope_heuristic": caller_scope_reason,
                },
                body_truncated=False,
            )
            observations.append(obs)
            findings.append(
                self._verdict(
                    ctx,
                    path,
                    resp_a,
                    resp_b,
                    similarity_ab,
                    anon_exposed,
                    obs_id,
                    is_non_id=is_non_id,
                    caller_scope_reason=caller_scope_reason,
                )
            )

        return CheckResult(observations=observations, findings=findings)

    def _fetch(self, ctx: CheckContext, path: str, headers: dict[str, str]):
        p = urllib.parse.urlsplit(path)
        clean_path = p.path or "/"
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path
        target = Target(
            scheme=ctx.target.scheme,
            hostname=ctx.target.hostname,
            port=ctx.target.port,
            path=clean_path,
            query=p.query,
        )
        try:
            return ctx.unauthenticated_request("GET", target, headers=headers or None)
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
        *,
        is_non_id: bool = False,
        caller_scope_reason: str | None = None,
    ) -> Finding:
        p = urllib.parse.urlsplit(path)
        norm_path = p.path or "/"
        if not norm_path.startswith("/"):
            norm_path = f"/{norm_path}"
        is_default_port = (ctx.target.scheme == "http" and ctx.target.port == 80) or (
            ctx.target.scheme == "https" and ctx.target.port == 443
        )
        netloc = (
            ctx.target.hostname
            if (is_default_port or not ctx.target.port)
            else f"{ctx.target.hostname}:{ctx.target.port}"
        )
        canonical_url = urllib.parse.urlunsplit((ctx.target.scheme, netloc, norm_path, p.query, ""))
        base = dict(
            run_id=ctx.run_id,
            check=self.name,
            rule_id="bola_cross_account",
            target_origin=ctx.target.origin,
            target_url=canonical_url,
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
            if is_non_id:
                return Finding(
                    id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=(
                        f"Non-ID endpoint '{path}' returned identical HTTP 200 content without "
                        "credentials; treated as a public/shared route rather than a user-private "
                        "cross-account resource."
                    ),
                    reason_code="public_endpoint_not_user_scoped",
                    auth_context="unauthenticated",
                    **base,
                )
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
            if caller_scope_reason:
                return Finding(
                    id=f"{ctx.run_id}-find-bola-{uuid.uuid4().hex[:8]}",
                    status=FindingStatus.inconclusive,
                    severity=None,
                    confidence=Confidence.medium,
                    rationale=(
                        f"Account B received HTTP 200 on '{path}' with high structural similarity "
                        f"({similarity:.0%}), but response differs on caller identity ({caller_scope_reason}) "
                        "— API appears to scope responses per caller rather than leaking Account A's data."
                    ),
                    reason_code="ambiguous_cross_account_response",
                    auth_context="cross_account",
                    **base,
                )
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
