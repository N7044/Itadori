from typing import Any

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

SESSION_INDICATORS = ("session", "sid", "auth", "token")


class CookiesCheck:
    """Evaluates Set-Cookie headers for Secure, HttpOnly, and SameSite attributes."""

    name: str = "cookies"
    required: bool = True

    def run(self, ctx: CheckContext) -> CheckResult:
        result = CheckResult()
        raw_cookie_headers = ctx.response.get_all("Set-Cookie")

        if not raw_cookie_headers:
            result.observations.append(
                Observation(
                    id=f"{ctx.run_id}-obs-no-cookies",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="no_cookies_set",
                    timestamp=ctx.current_iso_timestamp,
                    evidence={"message": "No Set-Cookie headers observed in response"},
                    body_truncated=ctx.response.body_truncated,
                )
            )
            return result

        for idx, raw_header in enumerate(raw_cookie_headers):
            parts = [p.strip() for p in raw_header.split(";") if p.strip()]
            if not parts or "=" not in parts[0]:
                # Malformed cookie
                obs_malformed = Observation(
                    id=f"{ctx.run_id}-obs-cookie-{idx}-malformed",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cookie_security",
                    timestamp=ctx.current_iso_timestamp,
                    evidence={"raw_name": "<unparseable>"},
                    body_truncated=ctx.response.body_truncated,
                )
                result.observations.append(obs_malformed)

                cand = Finding(
                    id=f"{ctx.run_id}-find-cookie-{idx}-unparseable",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.candidate,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="Configuration finding: Set-Cookie header could not be parsed. Note: name-based session detection is a heuristic.",
                    verification_predicate="cookie_is_parseable == True",
                    observation_ids=[obs_malformed.id],
                    timestamp=ctx.current_iso_timestamp,
                )
                result.findings.append(
                    cand.transition(
                        FindingStatus.inconclusive,
                        rationale="Configuration finding: Malformed Set-Cookie header; unable to extract name or attributes",
                        reason_code="unparseable_cookie",
                    )
                )
                continue

            # Extract cookie name ONLY. The value is strictly discarded and never stored.
            name_part = parts[0]
            cookie_name = name_part.split("=", 1)[0].strip()
            if not cookie_name:
                obs_empty = Observation(
                    id=f"{ctx.run_id}-obs-cookie-{idx}-empty-name",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cookie_security",
                    timestamp=ctx.current_iso_timestamp,
                    evidence={"raw_name": "<empty_name>"},
                    body_truncated=ctx.response.body_truncated,
                )
                result.observations.append(obs_empty)
                cand = Finding(
                    id=f"{ctx.run_id}-find-cookie-{idx}-empty",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.candidate,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="Configuration finding: Set-Cookie header has empty cookie name.",
                    verification_predicate="len(cookie_name) > 0",
                    observation_ids=[obs_empty.id],
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="cookie_secure",
                    target_origin=ctx.target.origin,
                    stable_key="unparseable",
                )
                result.findings.append(
                    cand.transition(
                        FindingStatus.inconclusive,
                        rationale="Configuration finding: Empty cookie name in Set-Cookie header",
                        reason_code="unparseable_cookie",
                    )
                )
                continue

            has_secure = False
            has_httponly = False
            samesite_val: str | None = None

            for attr in parts[1:]:
                attr_lower = attr.lower()
                if attr_lower == "secure":
                    has_secure = True
                elif attr_lower == "httponly":
                    has_httponly = True
                elif attr_lower.startswith("samesite="):
                    samesite_val = attr.split("=", 1)[1].strip()

            looks_session = any(k in cookie_name.lower() for k in SESSION_INDICATORS)

            obs = Observation(
                id=f"{ctx.run_id}-obs-cookie-{idx}",
                run_id=ctx.run_id,
                check=self.name,
                kind="cookie_security",
                timestamp=ctx.current_iso_timestamp,
                evidence={
                    "name": cookie_name,
                    "secure": has_secure,
                    "httponly": has_httponly,
                    "samesite": samesite_val,
                    "looks_session": looks_session,
                },
                body_truncated=ctx.response.body_truncated,
            )
            result.observations.append(obs)

            # Rule 1: Secure attribute
            cand_sec = Finding(
                id=f"{ctx.run_id}-find-cookie-{idx}-secure",
                run_id=ctx.run_id,
                check=self.name,
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.high,
                rationale=f"Configuration finding: Cookie '{cookie_name}' Secure flag evaluation. Note: name-based session detection is a heuristic.",
                verification_predicate="secure == True",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
                rule_id="cookie_secure",
                target_origin=ctx.target.origin,
                stable_key=cookie_name,
            )
            if not has_secure:
                sec_severity = Severity.medium if looks_session else Severity.low
                result.findings.append(
                    cand_sec.transition(
                        FindingStatus.confirmed,
                        severity=sec_severity,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' is missing Secure flag over HTTPS transport. Note: name-based session detection is a heuristic.",
                    )
                )
            else:
                result.findings.append(
                    cand_sec.transition(
                        FindingStatus.rejected,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' has Secure flag configured",
                    )
                )

            # Rule 2: HttpOnly attribute
            cand_http = Finding(
                id=f"{ctx.run_id}-find-cookie-{idx}-httponly",
                run_id=ctx.run_id,
                check=self.name,
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.high,
                rationale=f"Configuration finding: Cookie '{cookie_name}' HttpOnly flag evaluation. Note: name-based session detection is a heuristic.",
                verification_predicate="httponly == True",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
                rule_id="cookie_httponly",
                target_origin=ctx.target.origin,
                stable_key=cookie_name,
            )
            if not has_httponly:
                http_severity = Severity.medium if looks_session else Severity.low
                result.findings.append(
                    cand_http.transition(
                        FindingStatus.confirmed,
                        severity=http_severity,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' is missing HttpOnly flag. Note: name-based session detection is a heuristic.",
                    )
                )
            else:
                result.findings.append(
                    cand_http.transition(
                        FindingStatus.rejected,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' has HttpOnly flag configured",
                    )
                )

            # Rule 3: SameSite attribute
            cand_same = Finding(
                id=f"{ctx.run_id}-find-cookie-{idx}-samesite",
                run_id=ctx.run_id,
                check=self.name,
                status=FindingStatus.candidate,
                severity=None,
                confidence=Confidence.high if samesite_val and samesite_val.lower() == "none" else Confidence.medium,
                rationale=f"Configuration finding: Cookie '{cookie_name}' SameSite attribute evaluation. Note: name-based session detection is a heuristic.",
                verification_predicate="samesite is not None and (samesite.lower() != 'none' or secure == True)",
                observation_ids=[obs.id],
                timestamp=ctx.current_iso_timestamp,
                rule_id="cookie_samesite",
                target_origin=ctx.target.origin,
                stable_key=cookie_name,
            )
            if samesite_val is None:
                result.findings.append(
                    cand_same.transition(
                        FindingStatus.confirmed,
                        severity=Severity.low,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' is missing SameSite attribute. Note: name-based session detection is a heuristic.",
                    )
                )
            elif samesite_val.lower() == "none" and not has_secure:
                result.findings.append(
                    cand_same.transition(
                        FindingStatus.confirmed,
                        severity=Severity.medium,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' specifies SameSite=None without Secure flag. Note: name-based session detection is a heuristic.",
                    )
                )
            else:
                result.findings.append(
                    cand_same.transition(
                        FindingStatus.rejected,
                        rationale=f"Configuration finding: Cookie '{cookie_name}' has compliant SameSite={samesite_val} configured",
                    )
                )

        return result
