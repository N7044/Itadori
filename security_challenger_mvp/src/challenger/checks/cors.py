from datetime import datetime, timezone
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.ratelimit import RateLimitExceeded
from challenger.net.transport import NetworkResponse


class CorsProbeResult:
    def __init__(
        self,
        origin: str,
        response: NetworkResponse | None = None,
        error: Exception | None = None,
        rate_limited: bool = False,
    ) -> None:
        self.origin = origin
        self.response = response
        self.error = error
        self.rate_limited = rate_limited

        self.acao_list: list[str] = []
        self.acac_list: list[str] = []
        self.vary_list: list[str] = []
        self.vary_has_origin: bool = False
        self.has_malformed: bool = False
        self.acao_val: str | None = None
        self.acac_raw: str | None = None
        self.acac_bool: bool = False
        self.is_reflected: bool = False
        self.is_wildcard_with_creds: bool = False

        if response is not None:
            self.acao_list = response.get_all("Access-Control-Allow-Origin")
            self.acac_list = response.get_all("Access-Control-Allow-Credentials")
            self.vary_list = response.get_all("Vary")

            for v in self.vary_list:
                parts = [p.strip().lower() for p in v.split(",")]
                if "origin" in parts:
                    self.vary_has_origin = True
                    break

            if len(self.acao_list) > 1:
                self.has_malformed = True
            if len(self.acac_list) > 1:
                self.has_malformed = True

            self.acao_val = self.acao_list[0] if self.acao_list else None
            self.acac_raw = self.acac_list[0] if self.acac_list else None
            self.acac_bool = (self.acac_raw == "true") if self.acac_raw is not None else False
            self.is_reflected = (self.acao_val == origin) if self.acao_val is not None else False
            self.is_wildcard_with_creds = (self.acao_val == "*" and self.acac_bool is True)


class CorsPreflightProbeResult:
    def __init__(
        self,
        origin: str,
        response: NetworkResponse | None = None,
        error: Exception | None = None,
        rate_limited: bool = False,
    ) -> None:
        self.origin = origin
        self.response = response
        self.error = error
        self.rate_limited = rate_limited

        self.status_code: int | None = None
        self.acao_list: list[str] = []
        self.acac_list: list[str] = []
        self.acam_list: list[str] = []
        self.acah_list: list[str] = []
        self.acao_val: str | None = None
        self.acac_raw: str | None = None
        self.acac_bool: bool = False
        self.is_reflected: bool = False
        self.allows_get: bool = False
        self.allows_content_type: bool = False
        self.has_malformed: bool = False
        self.preflight_status: str = "missing"  # "permissive" | "restrictive" | "missing"

        if response is not None:
            self.status_code = response.status_code
            self.acao_list = response.get_all("Access-Control-Allow-Origin")
            self.acac_list = response.get_all("Access-Control-Allow-Credentials")
            self.acam_list = response.get_all("Access-Control-Allow-Methods")
            self.acah_list = response.get_all("Access-Control-Allow-Headers")

            if len(self.acao_list) > 1 or len(self.acac_list) > 1:
                self.has_malformed = True

            self.acao_val = self.acao_list[0] if self.acao_list else None
            self.acac_raw = self.acac_list[0] if self.acac_list else None
            self.acac_bool = (self.acac_raw == "true") if self.acac_raw is not None else False
            self.is_reflected = (self.acao_val == origin) if self.acao_val is not None else False

            # Parse allowed methods (case-insensitive)
            allowed_methods: set[str] = set()
            for header_val in self.acam_list:
                for method in header_val.split(","):
                    m = method.strip().upper()
                    if m:
                        allowed_methods.add(m)
            self.allows_get = ("*" in allowed_methods) or ("GET" in allowed_methods)

            # Parse allowed headers (case-insensitive)
            allowed_headers: set[str] = set()
            for header_val in self.acah_list:
                for hdr in header_val.split(","):
                    h = hdr.strip().lower()
                    if h:
                        allowed_headers.add(h)
            self.allows_content_type = ("*" in allowed_headers) or ("content-type" in allowed_headers)

            # Determine preflight status
            if self.status_code in (200, 204):
                if not self.acao_list and not self.acam_list and not self.acah_list:
                    self.preflight_status = "missing"
                elif (self.is_reflected or self.acao_val == "*") and self.allows_get and self.allows_content_type:
                    self.preflight_status = "permissive"
                else:
                    self.preflight_status = "restrictive"
            else:
                self.preflight_status = "restrictive"


class CorsCheck(Check):
    """CORS Behavior Scanner.
    
    Evaluates origin reflection and credentials permissions using controlled simple GET probes
    and OPTIONS preflight probes for allowed methods and headers.
    """

    name: str = "cors"
    required: bool = True

    ORIGIN_A = "https://evil.invalid"
    ORIGIN_B = "https://attacker.invalid"
    ORIGIN_NULL = "null"

    @staticmethod
    def _regex_bypass_origins(ctx: CheckContext) -> list[str]:
        scheme = ctx.target.scheme
        host = ctx.target.hostname.lower().rstrip(".")
        candidates = [
            f"{scheme}://{host}.evil.invalid",
            f"{scheme}://evil-{host}",
        ]
        if "." in host:
            candidates.append(f"{scheme}://{host.replace('.', 'x', 1)}")
        seen: list[str] = []
        for orig in candidates:
            if orig not in seen:
                seen.append(orig)
        return seen

    def run(self, ctx: CheckContext) -> CheckResult:
        if ctx.transport is None:
            return CheckResult(
                findings=[
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="transport_unavailable",
                        message="Transport not provided in check context",
                    )
                ]
            )

        probes: dict[str, CorsProbeResult] = {}
        preflights: dict[str, CorsPreflightProbeResult] = {}
        observations: list[Observation] = []
        obs_by_origin: dict[str, list[str]] = {}
        preflight_obs_by_origin: dict[str, list[str]] = {}

        # Execute 3 controlled simple GET probes and 3 OPTIONS preflight probes
        for origin in [self.ORIGIN_A, self.ORIGIN_B, self.ORIGIN_NULL]:
            # 1. Simple GET probe
            probe = self._probe(ctx, origin)
            probes[origin] = probe

            obs_ids = []
            if probe.response is not None:
                sanitized_acao = probe.acao_val[:200] if probe.acao_val else None
                sanitized_acac = probe.acac_raw[:200] if probe.acac_raw else None

                obs = Observation(
                    id=f"{ctx.run_id}-obs-cors-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cors_response",
                    evidence={
                        "origin_sent": origin,
                        "status_code": probe.response.status_code,
                        "acao": sanitized_acao,
                        "acac": sanitized_acac,
                        "vary_has_origin": probe.vary_has_origin,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)
                obs_ids.append(obs.id)

                if probe.is_wildcard_with_creds:
                    wild_obs = Observation(
                        id=f"{ctx.run_id}-obs-cors-wildcard-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="wildcard_with_credentials_invalid",
                        evidence={
                            "origin_sent": origin,
                            "acao": sanitized_acao,
                            "acac": sanitized_acac,
                            "note": "ACAO is '*' with ACAC 'true', browsers reject this configuration",
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(wild_obs)
                    obs_ids.append(wild_obs.id)
            else:
                reason = "rate_limited" if probe.rate_limited else "request_failed"
                obs = Observation(
                    id=f"{ctx.run_id}-obs-cors-failed-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cors_probe_failed",
                    evidence={
                        "origin_sent": origin,
                        "reason": reason,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)
                obs_ids.append(obs.id)

            obs_by_origin[origin] = obs_ids

            # 2. OPTIONS preflight probe
            preflight = self._probe_preflight(ctx, origin)
            preflights[origin] = preflight

            pf_obs_ids = []
            if preflight.response is not None:
                sanitized_acao = preflight.acao_val[:200] if preflight.acao_val else None
                sanitized_acac = preflight.acac_raw[:200] if preflight.acac_raw else None
                sanitized_acam = (", ".join(preflight.acam_list))[:200] if preflight.acam_list else None
                sanitized_acah = (", ".join(preflight.acah_list))[:200] if preflight.acah_list else None

                pf_obs = Observation(
                    id=f"{ctx.run_id}-obs-cors-preflight-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cors_preflight_response",
                    evidence={
                        "origin_sent": origin,
                        "status_code": preflight.status_code,
                        "acao": sanitized_acao,
                        "acac": sanitized_acac,
                        "acam": sanitized_acam,
                        "acah": sanitized_acah,
                        "allows_method_get": preflight.allows_get,
                        "allows_header_content_type": preflight.allows_content_type,
                        "preflight_status": preflight.preflight_status,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(pf_obs)
                pf_obs_ids.append(pf_obs.id)
            else:
                reason = "rate_limited" if preflight.rate_limited else "request_failed"
                pf_obs = Observation(
                    id=f"{ctx.run_id}-obs-cors-preflight-failed-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cors_preflight_failed",
                    evidence={
                        "origin_sent": origin,
                        "reason": reason,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(pf_obs)
                pf_obs_ids.append(pf_obs.id)

            preflight_obs_by_origin[origin] = pf_obs_ids

        findings: list[Finding] = []

        # 1. Two-marker evaluation (A and B together)
        cand_ab = Finding(
            id=f"{ctx.run_id}-find-cors-two-marker",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Candidate CORS two-marker evaluation",
            verification_predicate="origin_reflection_tested == True",
            observation_ids=(
                obs_by_origin[self.ORIGIN_A]
                + obs_by_origin[self.ORIGIN_B]
                + preflight_obs_by_origin[self.ORIGIN_A]
                + preflight_obs_by_origin[self.ORIGIN_B]
            ),
            timestamp=ctx.current_iso_timestamp,
            rule_id="cors_origin_reflection",
            target_origin=ctx.target.origin,
            stable_key="two_marker_reflection",
        )

        p_a = probes[self.ORIGIN_A]
        p_b = probes[self.ORIGIN_B]

        if p_a.rate_limited or p_b.rate_limited:
            resolved_ab = cand_ab.transition(
                FindingStatus.error,
                severity=None,
                reason_code="rate_limited",
                rationale="Rate limit exceeded during CORS simple-request probes (tested simple-request response behavior)",
            )
        elif p_a.error or p_b.error or p_a.response is None or p_b.response is None:
            resolved_ab = cand_ab.transition(
                FindingStatus.error,
                severity=None,
                reason_code="request_failed",
                rationale="Request failed or was blocked during CORS simple-request probes (tested simple-request response behavior)",
            )
        elif p_a.has_malformed or p_b.has_malformed:
            resolved_ab = cand_ab.transition(
                FindingStatus.inconclusive,
                severity=None,
                reason_code="malformed_cors_headers",
                rationale="Multiple or conflicting ACAO or ACAC headers detected in CORS probe response (tested simple-request response behavior)",
            )
        elif p_a.is_reflected and p_b.is_reflected:
            if p_a.acac_bool and p_b.acac_bool:
                resolved_ab = cand_ab.transition(
                    FindingStatus.confirmed,
                    severity=Severity.high,
                    reason_code="reflected_with_credentials",
                    rationale="Both marker origins were reflected with Access-Control-Allow-Credentials: true (tested simple-request response behavior)",
                )
            else:
                resolved_ab = cand_ab.transition(
                    FindingStatus.confirmed,
                    severity=Severity.low,
                    reason_code="reflected_no_credentials",
                    rationale="Both marker origins were reflected without credentials (tested simple-request response behavior)",
                )
        elif p_a.is_reflected or p_b.is_reflected:
            resolved_ab = cand_ab.transition(
                FindingStatus.inconclusive,
                severity=None,
                reason_code="origin_dependent_behavior",
                rationale="Only one test marker origin was reflected, indicating origin-dependent behavior (tested simple-request response behavior)",
            )
        else:
            resolved_ab = cand_ab.transition(
                FindingStatus.rejected,
                severity=None,
                rationale="Neither marker origin was reflected (tested simple-request response behavior)",
            )

        findings.append(resolved_ab)

        # 1b. Regex-bypass origins when arbitrary origins were rejected
        if (
            p_a.response is not None
            and p_b.response is not None
            and not p_a.has_malformed
            and not p_b.has_malformed
            and not p_a.is_reflected
            and not p_b.is_reflected
        ):
            for bypass_origin in self._regex_bypass_origins(ctx):
                rp = self._probe(ctx, bypass_origin)
                if rp.response is None:
                    continue
                sanitized_acao = rp.acao_val[:200] if rp.acao_val else None
                sanitized_acac = rp.acac_raw[:200] if rp.acac_raw else None
                rp_obs = Observation(
                    id=f"{ctx.run_id}-obs-cors-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cors_response",
                    evidence={
                        "origin_sent": bypass_origin,
                        "status_code": rp.response.status_code,
                        "acao": sanitized_acao,
                        "acac": sanitized_acac,
                        "vary_has_origin": rp.vary_has_origin,
                        "regex_bypass_probe": True,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(rp_obs)
                if rp.is_reflected and not rp.has_malformed:
                    if rp.acac_bool:
                        findings.append(
                            Finding(
                                id=f"{ctx.run_id}-find-cors-regex-bypass",
                                run_id=ctx.run_id,
                                check=self.name,
                                status=FindingStatus.confirmed,
                                severity=Severity.high,
                                confidence=Confidence.high,
                                rationale=(
                                    f"Regex-bypass origin '{bypass_origin}' was reflected with "
                                    "Access-Control-Allow-Credentials: true while arbitrary origins were blocked "
                                    "(weak Origin validation; tested simple-request response behavior)."
                                ),
                                verification_predicate="regex_bypass_origin_reflected == True",
                                observation_ids=[rp_obs.id],
                                reason_code="regex_bypass_with_credentials",
                                timestamp=ctx.current_iso_timestamp,
                                rule_id="cors_origin_reflection",
                                target_origin=ctx.target.origin,
                                stable_key="regex_bypass_reflection",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                id=f"{ctx.run_id}-find-cors-regex-bypass",
                                run_id=ctx.run_id,
                                check=self.name,
                                status=FindingStatus.confirmed,
                                severity=Severity.low,
                                confidence=Confidence.high,
                                rationale=(
                                    f"Regex-bypass origin '{bypass_origin}' was reflected without credentials "
                                    "while arbitrary origins were blocked (weak Origin validation; "
                                    "tested simple-request response behavior)."
                                ),
                                verification_predicate="regex_bypass_origin_reflected == True",
                                observation_ids=[rp_obs.id],
                                reason_code="regex_bypass_no_credentials",
                                timestamp=ctx.current_iso_timestamp,
                                rule_id="cors_origin_reflection",
                                target_origin=ctx.target.origin,
                                stable_key="regex_bypass_reflection",
                            )
                        )
                    break

        # 2. Null-origin evaluation (C) INDEPENDENT
        p_null = probes[self.ORIGIN_NULL]
        cand_null = Finding(
            id=f"{ctx.run_id}-find-cors-null-origin",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Candidate CORS null-origin evaluation",
            verification_predicate="null_origin_tested == True",
            observation_ids=obs_by_origin[self.ORIGIN_NULL] + preflight_obs_by_origin[self.ORIGIN_NULL],
            timestamp=ctx.current_iso_timestamp,
            rule_id="cors_null_origin",
            target_origin=ctx.target.origin,
            stable_key="null_origin",
        )

        if p_null.rate_limited:
            resolved_null = cand_null.transition(
                FindingStatus.error,
                severity=None,
                reason_code="rate_limited",
                rationale="Rate limit exceeded during null-origin CORS probe (tested simple-request response behavior)",
            )
        elif p_null.error or p_null.response is None:
            resolved_null = cand_null.transition(
                FindingStatus.error,
                severity=None,
                reason_code="request_failed",
                rationale="Request failed or was blocked during null-origin CORS probe (tested simple-request response behavior)",
            )
        elif p_null.has_malformed:
            resolved_null = cand_null.transition(
                FindingStatus.inconclusive,
                severity=None,
                reason_code="malformed_cors_headers",
                rationale="Multiple or conflicting ACAO or ACAC headers detected in null-origin probe response (tested simple-request response behavior)",
            )
        elif p_null.is_reflected:
            if p_null.acac_bool:
                resolved_null = cand_null.transition(
                    FindingStatus.confirmed,
                    severity=Severity.high,
                    reason_code="null_origin_with_credentials",
                    rationale="Origin 'null' was reflected with Access-Control-Allow-Credentials: true (tested simple-request response behavior)",
                )
            else:
                resolved_null = cand_null.transition(
                    FindingStatus.confirmed,
                    severity=Severity.low,
                    reason_code="null_origin_no_credentials",
                    rationale="Origin 'null' was reflected without credentials (tested simple-request response behavior)",
                )
        else:
            resolved_null = cand_null.transition(
                FindingStatus.rejected,
                severity=None,
                rationale="Origin 'null' was not reflected (tested simple-request response behavior)",
            )

        findings.append(resolved_null)

        # 3. Preflight evaluation
        cand_preflight = Finding(
            id=f"{ctx.run_id}-find-cors-preflight",
            run_id=ctx.run_id,
            check=self.name,
            status=FindingStatus.candidate,
            severity=None,
            confidence=Confidence.high,
            rationale="Candidate CORS preflight evaluation",
            verification_predicate="preflight_options_tested == True",
            observation_ids=preflight_obs_by_origin[self.ORIGIN_A] + preflight_obs_by_origin[self.ORIGIN_B],
            timestamp=ctx.current_iso_timestamp,
            rule_id="cors_preflight",
            target_origin=ctx.target.origin,
            stable_key="preflight_evaluation",
        )

        pf_a = preflights[self.ORIGIN_A]
        pf_b = preflights[self.ORIGIN_B]

        if pf_a.rate_limited or pf_b.rate_limited:
            resolved_pf = cand_preflight.transition(
                FindingStatus.error,
                severity=None,
                reason_code="rate_limited",
                rationale="Rate limit exceeded during CORS preflight OPTIONS probe",
            )
        elif pf_a.error or pf_b.error or pf_a.response is None or pf_b.response is None:
            resolved_pf = cand_preflight.transition(
                FindingStatus.error,
                severity=None,
                reason_code="request_failed",
                rationale="Request failed or was blocked during CORS preflight OPTIONS probe",
            )
        elif pf_a.has_malformed or pf_b.has_malformed:
            resolved_pf = cand_preflight.transition(
                FindingStatus.inconclusive,
                severity=None,
                reason_code="malformed_cors_headers",
                rationale="Multiple or conflicting CORS headers detected in preflight response",
            )
        elif pf_a.preflight_status == "permissive" and pf_b.preflight_status == "permissive":
            if pf_a.acac_bool and pf_b.acac_bool:
                resolved_pf = cand_preflight.transition(
                    FindingStatus.confirmed,
                    severity=Severity.high,
                    reason_code="preflight_permissive_with_credentials",
                    rationale="CORS preflight permits arbitrary origin with credentials, method GET, and header content-type",
                )
            else:
                resolved_pf = cand_preflight.transition(
                    FindingStatus.confirmed,
                    severity=Severity.low,
                    reason_code="preflight_permissive_no_credentials",
                    rationale="CORS preflight permits arbitrary origin without credentials, method GET, and header content-type",
                )
        elif pf_a.preflight_status == "restrictive" or pf_b.preflight_status == "restrictive":
            resolved_pf = cand_preflight.transition(
                FindingStatus.rejected,
                severity=None,
                reason_code="preflight_restrictive",
                rationale="CORS preflight restricts origin, allowed methods, or allowed headers",
            )
        else:
            resolved_pf = cand_preflight.transition(
                FindingStatus.rejected,
                severity=None,
                reason_code="preflight_missing",
                rationale="CORS preflight response missing or omits required CORS preflight headers",
            )

        findings.append(resolved_pf)

        return CheckResult(observations=observations, findings=findings)

    def _probe(self, ctx: CheckContext, origin: str) -> CorsProbeResult:
        try:
            resp = ctx.transport.request("GET", ctx.target, headers=[("Origin", origin)])
            return CorsProbeResult(origin=origin, response=resp)
        except RateLimitExceeded as exc:
            return CorsProbeResult(origin=origin, error=exc, rate_limited=True)
        except Exception as exc:
            if getattr(exc, "reason", None) == "rate_limit_exceeded":
                return CorsProbeResult(origin=origin, error=exc, rate_limited=True)
            return CorsProbeResult(origin=origin, error=exc, rate_limited=False)

    def _probe_preflight(self, ctx: CheckContext, origin: str) -> CorsPreflightProbeResult:
        headers = [
            ("Origin", origin),
            ("Access-Control-Request-Method", "GET"),
            ("Access-Control-Request-Headers", "content-type"),
        ]
        try:
            resp = ctx.transport.request("OPTIONS", ctx.target, headers=headers)
            return CorsPreflightProbeResult(origin=origin, response=resp)
        except RateLimitExceeded as exc:
            return CorsPreflightProbeResult(origin=origin, error=exc, rate_limited=True)
        except Exception as exc:
            if getattr(exc, "reason", None) == "rate_limit_exceeded":
                return CorsPreflightProbeResult(origin=origin, error=exc, rate_limited=True)
            return CorsPreflightProbeResult(origin=origin, error=exc, rate_limited=False)
