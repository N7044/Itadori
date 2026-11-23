"""JWT structural analysis check.

Inspects response headers and cookies for JWT-shaped strings (three base64url segments).
Decodes header and payload WITHOUT verifying signatures (never attempts to use or modify the token).
Detects:
- alg: none -> Confirmed High (CWE-347)
- weak alg (HS256, etc.) -> Informational observation only (no brute-forcing)
- missing exp claim -> Confirmed Low (CWE-613)
- exp far in the future (>1 year) -> Confirmed Low (CWE-613)
Strictly redacts sensitive claim values (retains keys and value types only).
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import re
from typing import Any

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

JWT_PATTERN = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
JWT_SEARCH_PATTERN = re.compile(r"([A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)")


def _b64url_decode(s: str) -> bytes:
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.urlsafe_b64decode(s.encode("ascii"))


def _redact_claims(claims: dict[str, Any]) -> dict[str, Any]:
    redacted: dict[str, Any] = {}
    for k, v in claims.items():
        if k in ("exp", "iat", "nbf") and isinstance(v, (int, float)):
            redacted[k] = v
        elif isinstance(v, dict):
            redacted[k] = _redact_claims(v)
        elif isinstance(v, list):
            redacted[k] = [f"<{type(x).__name__}>" for x in v[:5]]
        else:
            redacted[k] = f"<{type(v).__name__}>"
    return redacted


def _extract_jwts(ctx: CheckContext) -> list[tuple[str, str, dict[str, Any], dict[str, Any]]]:
    """Extract candidate JWTs from response headers and cookies.
    
    Returns list of (source_name, raw_token_preview, header_dict, payload_dict).
    """
    if not ctx.response:
        return []

    found: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []

    # 1. Inspect Set-Cookie headers
    cookie_headers = ctx.response.get_all("Set-Cookie")
    for cookie in cookie_headers:
        parts = [p.strip() for p in cookie.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        c_name, c_val = parts[0].split("=", 1)
        c_val = c_val.strip("\"'")
        if JWT_PATTERN.match(c_val):
            parsed = _parse_jwt(c_val)
            if parsed:
                found.append((f"cookie:{c_name.strip()}", c_val[:15] + "...", parsed[0], parsed[1]))

    # 2. Inspect Authorization / other headers
    for hdr_name, hdr_val in ctx.response.headers:
        if hdr_name.lower() in ("authorization", "x-access-token", "token", "x-auth-token"):
            val = hdr_val.strip()
            if val.lower().startswith("bearer "):
                val = val[7:].strip()
            if JWT_PATTERN.match(val):
                parsed = _parse_jwt(val)
                if parsed:
                    found.append((f"header:{hdr_name}", val[:15] + "...", parsed[0], parsed[1]))

    return found


def _parse_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header_bytes = _b64url_decode(parts[0])
        payload_bytes = _b64url_decode(parts[1])
        header = json.loads(header_bytes.decode("utf-8", errors="replace"))
        payload = json.loads(payload_bytes.decode("utf-8", errors="replace"))
        if isinstance(header, dict) and isinstance(payload, dict):
            return header, payload
    except Exception:
        return None
    return None


class JWTAnalysisCheck:
    """Read-only structural analysis of JWT tokens found in response headers/cookies."""

    name = "jwt_analysis"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "jwt_analysis", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        jwts = _extract_jwts(ctx)
        norm_origin = ctx.target.origin
        ts = ctx.current_iso_timestamp

        if not jwts:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-jwt-none-alg-no-jwt",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="No JWT tokens observed in response cookies or headers",
                    verification_predicate="jwt_token_present == True",
                    observation_ids=[],
                    reason_code="no_jwt_observed",
                    timestamp=ts,
                    rule_id="jwt_none_algorithm",
                    target_origin=norm_origin,
                    stable_key="none_algorithm",
                )
            )
            return CheckResult(findings=findings, observations=observations)

        now_sec = ctx.now().timestamp() if hasattr(ctx, "now") else datetime.now(timezone.utc).timestamp()
        ONE_YEAR_SEC = 365 * 86400

        for source_name, preview, header, payload in jwts:
            alg = str(header.get("alg", "")).strip()
            redacted_header = {k: f"<{type(v).__name__}>" for k, v in header.items()}
            redacted_header["alg"] = alg
            redacted_claims = _redact_claims(payload)

            obs = Observation(
                id=f"{ctx.run_id}-obs-jwt-{source_name.replace(':', '_')}",
                run_id=ctx.run_id,
                check=self.name,
                kind="jwt_structure",
                timestamp=ts,
                evidence={
                    "source": source_name,
                    "preview": preview,
                    "header_structure": redacted_header,
                    "claims_structure": redacted_claims,
                },
                body_truncated=False,
            )
            observations.append(obs)

            # 1. alg: none -> Confirmed High (CWE-347)
            if alg.lower() == "none":
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-jwt-none-{source_name.replace(':', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.high,
                        rationale=f"JWT in {source_name} specifies algorithm 'none' (CWE-347), allowing signature bypass",
                        verification_predicate="jwt_alg_none == False",
                        observation_ids=[obs.id],
                        reason_code="none_algorithm",
                        timestamp=ts,
                        rule_id="jwt_none_algorithm",
                        target_origin=norm_origin,
                        stable_key=f"none_alg_{source_name}",
                        references=["CWE-347"],
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-jwt-none-ok-{source_name.replace(':', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"JWT in {source_name} specifies signing algorithm '{alg}'",
                        verification_predicate="jwt_alg_none == False",
                        observation_ids=[obs.id],
                        reason_code="algorithm_specified",
                        timestamp=ts,
                        rule_id="jwt_none_algorithm",
                        target_origin=norm_origin,
                        stable_key=f"none_alg_{source_name}",
                    )
                )

            # Weak alg (HS256 etc.) -> informational observation only
            if alg.upper() in ("HS256", "HS384", "HS512"):
                observations.append(
                    Observation(
                        id=f"{ctx.run_id}-obs-jwt-weak-alg-{source_name.replace(':', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="jwt_informational",
                        timestamp=ts,
                        evidence={
                            "source": source_name,
                            "alg": alg,
                            "note": f"Symmetric algorithm '{alg}' detected. In accordance with safety rules, no secret brute-forcing or key-guessing was attempted.",
                        },
                        body_truncated=False,
                    )
                )

            # 2. Expiration checks
            exp = payload.get("exp")
            if exp is None:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-jwt-no-exp-{source_name.replace(':', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.low,
                        confidence=Confidence.high,
                        rationale=f"JWT in {source_name} payload lacks an expiration ('exp') claim (CWE-613)",
                        verification_predicate="jwt_exp_present == True",
                        observation_ids=[obs.id],
                        reason_code="missing_expiration",
                        timestamp=ts,
                        rule_id="jwt_missing_expiration",
                        target_origin=norm_origin,
                        stable_key=f"missing_exp_{source_name}",
                        references=["CWE-613"],
                    )
                )
            elif isinstance(exp, (int, float)):
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-jwt-no-exp-ok-{source_name.replace(':', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"JWT in {source_name} includes an expiration claim ('exp')",
                        verification_predicate="jwt_exp_present == True",
                        observation_ids=[obs.id],
                        reason_code="expiration_present",
                        timestamp=ts,
                        rule_id="jwt_missing_expiration",
                        target_origin=norm_origin,
                        stable_key=f"missing_exp_{source_name}",
                    )
                )

                # Check if exp is far in future (> 1 year)
                delta_sec = exp - now_sec
                if delta_sec > ONE_YEAR_SEC:
                    delta_days = int(delta_sec // 86400)
                    findings.append(
                        Finding(
                            id=f"{ctx.run_id}-jwt-far-exp-{source_name.replace(':', '_')}",
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.confirmed,
                            severity=Severity.low,
                            confidence=Confidence.high,
                            rationale=f"JWT in {source_name} expiration timestamp is set {delta_days} days in the future, exceeding the 365-day maximum (CWE-613)",
                            verification_predicate="jwt_exp_reasonable == True",
                            observation_ids=[obs.id],
                            reason_code="excessive_expiration",
                            timestamp=ts,
                            rule_id="jwt_excessive_expiration",
                            target_origin=norm_origin,
                            stable_key=f"excessive_exp_{source_name}",
                            references=["CWE-613"],
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            id=f"{ctx.run_id}-jwt-far-exp-ok-{source_name.replace(':', '_')}",
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.rejected,
                            severity=None,
                            confidence=Confidence.high,
                            rationale=f"JWT in {source_name} expiration timestamp is within 365 days of current time",
                            verification_predicate="jwt_exp_reasonable == True",
                            observation_ids=[obs.id],
                            reason_code="expiration_reasonable",
                            timestamp=ts,
                            rule_id="jwt_excessive_expiration",
                            target_origin=norm_origin,
                            stable_key=f"excessive_exp_{source_name}",
                        )
                    )

        return CheckResult(findings=findings, observations=observations)
