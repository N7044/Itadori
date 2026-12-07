"""HTTP method capability check via OPTIONS request.

Parses the ``Allow`` response header separately from CORS
``Access-Control-Allow-Methods`` without ever sending functional PUT or
DELETE requests.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target


class HTTPMethodsCheck:
    """Check for dangerous HTTP methods advertised by server via OPTIONS probe."""

    name = "http_methods"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "http_methods", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        if not ctx.transport:
            return CheckResult()

        root_target = Target(
            scheme=ctx.target.scheme,
            hostname=ctx.target.hostname,
            port=ctx.target.port,
            path="/",
        )

        try:
            resp = ctx.transport.request("OPTIONS", root_target)
        except Exception:
            return CheckResult()

        status = resp.status_code
        allow_headers = resp.get_all("Allow")
        acam_headers = resp.get_all("Access-Control-Allow-Methods")
        auth_headers = resp.get_all("WWW-Authenticate")

        def _parse_methods(header_values: list[str]) -> set[str]:
            methods: set[str] = set()
            for h in header_values:
                for part in h.split(","):
                    m = part.strip().upper()
                    if m:
                        methods.add(m)
            return methods

        # Parse Allow separately; CORS Access-Control-Allow-Methods describes
        # browser preflight policy, NOT server method acceptance.
        allowed_methods = _parse_methods(allow_headers)
        cors_acam_methods = _parse_methods(acam_headers)

        obs_id = f"{ctx.run_id}-obs-methods-{uuid.uuid4().hex[:8]}"
        obs = Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="http_options_methods",
            evidence={
                "status_code": status,
                "allow_header": ", ".join(allow_headers) if allow_headers else None,
                "acam_header": ", ".join(acam_headers) if acam_headers else None,
                "parsed_methods": sorted(allowed_methods),
                "cors_acam_methods": sorted(cors_acam_methods),
                "has_auth_challenge": len(auth_headers) > 0 or status in (401, 403),
            },
            body_truncated=False,
        )
        observations.append(obs)

        has_trace = "TRACE" in allowed_methods
        has_unsafe_write = bool({"PUT", "DELETE"} & allowed_methods)
        has_auth = len(auth_headers) > 0 or status in (401, 403)

        # 1. TRACE check
        if has_trace:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-trace-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="http_method_trace_allowed",
                    status=FindingStatus.confirmed,
                    severity="medium",
                    confidence=Confidence.high,
                    rationale="Target allows HTTP TRACE method, posing Cross-Site Tracing (XST) exposure.",
                    reason_code="trace_method_allowed",
                    verification_predicate="'TRACE' in allowed_methods",
                    references=["CWE-16", "OWASP-A05:2021"],
                    target_origin=ctx.target.origin,
                    stable_key="http_trace_method",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        else:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-trace-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="http_method_trace_allowed",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="HTTP TRACE method is not permitted by server.",
                    reason_code="trace_method_disabled",
                    verification_predicate="'TRACE' not in allowed_methods",
                    references=["CWE-16", "OWASP-A05:2021"],
                    target_origin=ctx.target.origin,
                    stable_key="http_trace_method",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        # 2. Unauthenticated PUT/DELETE advertised in Allow (never actively tested)
        if has_unsafe_write and not has_auth:
            unsafe_list = sorted({"PUT", "DELETE"} & allowed_methods)
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-unsafe-methods-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="http_method_unsafe_unauthenticated",
                    status=FindingStatus.candidate,
                    severity=None,
                    confidence=Confidence.low,
                    rationale=(
                        f"Target advertises unsafe HTTP method(s) {', '.join(unsafe_list)} in the Allow header "
                        "without an authentication challenge; flagged as candidate because non-mutating policy forbids active PUT/DELETE execution."
                    ),
                    reason_code="unsafe_methods_advertised_unverified",
                    verification_predicate="('PUT' in allow_methods or 'DELETE' in allow_methods) and not requires_auth",
                    references=["CWE-16", "OWASP-A05:2021"],
                    target_origin=ctx.target.origin,
                    stable_key="unsafe_write_methods",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )
        else:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-unsafe-methods-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="http_method_unsafe_unauthenticated",
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="Unsafe write methods (PUT, DELETE) are not advertised in Allow without authentication.",
                    reason_code="unsafe_methods_not_advertised",
                    verification_predicate="not ('PUT' in allow_methods or 'DELETE' in allow_methods) or requires_auth",
                    references=["CWE-16", "OWASP-A05:2021"],
                    target_origin=ctx.target.origin,
                    stable_key="unsafe_write_methods",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        return CheckResult(observations=observations, findings=findings)
