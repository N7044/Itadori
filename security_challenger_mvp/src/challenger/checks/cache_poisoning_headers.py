"""Cache poisoning unkeyed header analysis check.

Sends a pair of requests with an added unkeyed header (e.g. X-Forwarded-Host: cache-poison-marker.invalid)
to evaluate if:
1. The unkeyed header value is reflected in response headers or body content.
2. The response is cache-eligible (Cache-Control allows caching and lacks no-store/private, or CDN cache HIT).
Confirmed ONLY if BOTH reflection AND cache-eligibility are observed together.
Never attempts to poison a shared cache — single isolated request pair, evidence-only.
"""

from __future__ import annotations

import re
from typing import Any

from challenger.checks.base import CheckContext, CheckResult
from challenger.config import DEFAULT_UNKEYED_HEADERS
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

MARKER_HOST = "cache-poison-marker.invalid"


def _is_cache_eligible(resp: Any) -> tuple[bool, str]:
    """Check if response headers indicate cache-eligibility."""
    cc_headers = resp.get_all("Cache-Control") if hasattr(resp, "get_all") else []
    if not cc_headers:
        # Check raw headers
        for k, v in getattr(resp, "headers", []):
            if k.lower() == "cache-control":
                cc_headers.append(v)

    cc_str = ", ".join(cc_headers).lower()

    # If explicitly non-cacheable
    if "no-store" in cc_str or "private" in cc_str:
        return False, f"Cache-Control specifies non-cacheable ({cc_str})"

    # If explicitly cache-eligible
    if "public" in cc_str or "s-maxage" in cc_str:
        return True, f"Cache-Control specifies public caching ({cc_str})"

    # Check for max-age > 0
    max_age_match = re.search(r"max-age\s*=\s*(\d+)", cc_str)
    if max_age_match and int(max_age_match.group(1)) > 0:
        return True, f"Cache-Control max-age={max_age_match.group(1)}"

    # Check CDN caching indicators
    cdn_headers = ["cf-cache-status", "x-cache", "x-varnish", "age", "x-cache-hits"]
    for k, v in getattr(resp, "headers", []):
        if k.lower() in cdn_headers:
            return True, f"CDN cache header present: {k}={v}"

    return False, "No caching directives or CDN cache headers observed"


class CachePoisoningHeadersCheck:
    """Analyze unkeyed header reflection and cache-eligibility."""

    name = "cache_poisoning_headers"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "cache_poisoning_headers", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        if not ctx.transport:
            return CheckResult()

        headers_to_test = getattr(cfg, "unkeyed_headers", None) or DEFAULT_UNKEYED_HEADERS
        norm_origin = ctx.target.origin
        ts = ctx.current_iso_timestamp

        for hdr in headers_to_test:
            # Request 1: Probe with unkeyed header
            try:
                probe_resp = ctx.transport.request(
                    "GET",
                    ctx.target,
                    headers=[(hdr, MARKER_HOST)],
                )
            except Exception:
                continue

            # Check for reflection of MARKER_HOST in response
            reflected_in_header = False
            reflected_header_name = ""
            for k, v in getattr(probe_resp, "headers", []):
                if MARKER_HOST in v:
                    reflected_in_header = True
                    reflected_header_name = k
                    break

            body_bytes = probe_resp.body or b""
            reflected_in_body = MARKER_HOST.encode("utf-8") in body_bytes

            is_reflected = reflected_in_header or reflected_in_body
            cache_eligible, cache_reason = _is_cache_eligible(probe_resp)

            reflection_desc = ""
            if reflected_in_header:
                reflection_desc = f"header '{reflected_header_name}'"
            elif reflected_in_body:
                reflection_desc = "response body"

            # Dual condition: BOTH reflected AND cache-eligible
            if is_reflected and cache_eligible:
                # Send repeat request to observe caching behaviour
                repeat_cache_info = ""
                try:
                    repeat_resp = ctx.transport.request("GET", ctx.target)
                    repeat_cache_info = f"Repeat GET status: {repeat_resp.status_code}"
                except Exception:
                    pass

                obs = Observation(
                    id=f"{ctx.run_id}-obs-cache-poison-{hdr.replace('-', '_')}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="cache_poisoning_indicator",
                    timestamp=ts,
                    evidence={
                        "header_tested": hdr,
                        "marker_value": MARKER_HOST,
                        "reflection_location": reflection_desc,
                        "cache_eligibility": cache_reason,
                        "repeat_probe": repeat_cache_info,
                    },
                    body_truncated=False,
                )
                observations.append(obs)

                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-cache-poison-{hdr.replace('-', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.medium,
                        confidence=Confidence.high,
                        rationale=f"Unkeyed header '{hdr}' was reflected in {reflection_desc} and response is cache-eligible ({cache_reason}) (CWE-444)",
                        verification_predicate="unkeyed_header_not_reflected_in_cache == True",
                        observation_ids=[obs.id],
                        reason_code="unkeyed_header_reflected_and_cacheable",
                        timestamp=ts,
                        rule_id="cache_poisoning_unkeyed_header",
                        target_origin=norm_origin,
                        stable_key=f"cache_poison_{hdr}",
                        references=["CWE-444"],
                    )
                )
            elif is_reflected and not cache_eligible:
                # Reflected, but safe because not cache-eligible
                obs = Observation(
                    id=f"{ctx.run_id}-obs-cache-reflected-uncached-{hdr.replace('-', '_')}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="header_reflection_non_cacheable",
                    timestamp=ts,
                    evidence={
                        "header_tested": hdr,
                        "marker_value": MARKER_HOST,
                        "reflection_location": reflection_desc,
                        "cache_eligibility": cache_reason,
                    },
                    body_truncated=False,
                )
                observations.append(obs)

                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-cache-poison-not-cacheable-{hdr.replace('-', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Unkeyed header '{hdr}' was reflected in {reflection_desc}, but response is not cache-eligible ({cache_reason})",
                        verification_predicate="unkeyed_header_not_reflected_in_cache == True",
                        observation_ids=[obs.id],
                        reason_code="reflected_not_cacheable",
                        timestamp=ts,
                        rule_id="cache_poisoning_unkeyed_header",
                        target_origin=norm_origin,
                        stable_key=f"cache_poison_{hdr}",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-cache-poison-safe-{hdr.replace('-', '_')}",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Unkeyed header '{hdr}' was not reflected in response content or headers",
                        verification_predicate="unkeyed_header_not_reflected_in_cache == True",
                        observation_ids=[],
                        reason_code="header_not_reflected",
                        timestamp=ts,
                        rule_id="cache_poisoning_unkeyed_header",
                        target_origin=norm_origin,
                        stable_key=f"cache_poison_{hdr}",
                    )
                )

        return CheckResult(findings=findings, observations=observations)
