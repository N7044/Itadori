"""Subdomain Takeover check against user-supplied subdomain lists.

Verifies dangling CNAME records against known third-party provider patterns,
requiring BOTH matching CNAME AND observed provider unclaimed response text
to eliminate false positives.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import re
from typing import Any
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target

# Static table of cloud providers, CNAME regexes, and unclaimed HTTP response signatures
DANGLING_PROVIDERS: list[dict[str, Any]] = [
    {
        "provider": "GitHub Pages",
        "cname_regex": re.compile(r".*\.github\.io$", re.IGNORECASE),
        "signatures": [
            "There isn't a GitHub Pages site here",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
    },
    {
        "provider": "Heroku",
        "cname_regex": re.compile(r".*\.herokus(?:sl)?\.com$|.*\.herokuapp\.com$", re.IGNORECASE),
        "signatures": [
            "No such app",
            "Heroku | No such app",
            "<title>No such app</title>",
        ],
    },
    {
        "provider": "AWS S3",
        "cname_regex": re.compile(r".*\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$", re.IGNORECASE),
        "signatures": [
            "<Code>NoSuchBucket</Code>",
            "The specified bucket does not exist",
        ],
    },
    {
        "provider": "Microsoft Azure",
        "cname_regex": re.compile(r".*\.azurewebsites\.net$", re.IGNORECASE),
        "signatures": [
            "404 Web Site not found",
            "The web app you have attempted to reach is unavailable",
        ],
    },
]


class SubdomainTakeoverCheck:
    """Check for dangling CNAME records on user-supplied subdomains."""

    name = "subdomain_takeover"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "subdomain_takeover", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        subdomains_to_test = [s for s in (getattr(cfg, "subdomains", None) or [])]

        # Optional passive enumeration via Certificate Transparency logs.
        if getattr(cfg, "enumerate_subdomains", False) and ctx.target:
            from challenger.discovery.subenum import (
                enumerate_subdomains,
                is_enumerable_domain,
                is_shared_platform_domain,
                registrable_domain,
            )

            target_host = ctx.target.hostname or ""
            apex = registrable_domain(target_host)
            if not is_shared_platform_domain(target_host) and is_enumerable_domain(apex):
                fetch_fn = getattr(ctx, "subdomain_fetch", None)
                for name in enumerate_subdomains(apex, fetch=fetch_fn):
                    if name not in subdomains_to_test:
                        subdomains_to_test.append(name)

        if not subdomains_to_test:
            return CheckResult()

        resolver = ctx.dns_resolver
        if not resolver:
            return CheckResult()

        for sub in subdomains_to_test:
            sub_clean = sub.strip().lower()
            if not sub_clean:
                continue

            try:
                cname = resolver.resolve_cname(sub_clean)
            except Exception:
                cname = None

            matched_provider = None
            if cname:
                for entry in DANGLING_PROVIDERS:
                    if entry["cname_regex"].match(cname):
                        matched_provider = entry
                        break

            obs_id = f"{ctx.run_id}-obs-subtakeover-{uuid.uuid4().hex[:8]}"

            # If no CNAME or doesn't match known third-party service
            if not cname or not matched_provider:
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    timestamp=ctx.current_iso_timestamp,
                    kind="subdomain_cname_inspection",
                    evidence={
                        "subdomain": sub_clean,
                        "cname": cname,
                        "provider_match": None,
                    },
                    body_truncated=False,
                )
                observations.append(obs)
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-takeover-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="subdomain_takeover",
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Subdomain '{sub_clean}' does not point to a known dangling CNAME service.",
                        reason_code="not_dangling_cname",
                        verification_predicate="cname_matches_provider == False",
                        references=["CWE-284", "OWASP-A05:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"takeover_{sub_clean}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
                continue

            # CNAME matched dangling provider pattern. Now check HTTP response for unclaimed signature.
            provider_name = matched_provider["provider"]
            signatures = matched_provider["signatures"]
            unclaimed_observed = False
            http_status = None
            body_snippet = None

            if ctx.transport:
                port = ctx.target.port if (ctx.target and ctx.target.port) else 443
                probe_target = Target(
                    scheme=ctx.target.scheme if ctx.target else "https",
                    hostname=sub_clean,
                    port=port,
                    path="/",
                )
                try:
                    resp = ctx.transport.request("GET", probe_target)
                    http_status = resp.status_code
                    body_text = resp.body.decode("utf-8", errors="replace")
                    body_snippet = body_text[:200]
                    for sig in signatures:
                        if sig.lower() in body_text.lower():
                            unclaimed_observed = True
                            break
                except Exception:
                    pass

            obs = Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                timestamp=ctx.current_iso_timestamp,
                kind="subdomain_cname_inspection",
                evidence={
                    "subdomain": sub_clean,
                    "cname": cname,
                    "provider_match": provider_name,
                    "unclaimed_signature_observed": unclaimed_observed,
                    "http_status": http_status,
                    "snippet": body_snippet,
                },
                body_truncated=False,
            )
            observations.append(obs)

            if unclaimed_observed:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-takeover-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="subdomain_takeover",
                        status=FindingStatus.confirmed,
                        severity="high",
                        confidence=Confidence.high,
                        rationale=(
                            f"Subdomain '{sub_clean}' has a dangling CNAME pointing to '{cname}' "
                            f"({provider_name}) and returned an unclaimed service response."
                        ),
                        reason_code="dangling_cname_unclaimed_service",
                        verification_predicate="cname_matches_provider and unclaimed_signature_observed",
                        references=["CWE-284", "OWASP-A05:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"takeover_{sub_clean}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-takeover-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="subdomain_takeover",
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"Subdomain '{sub_clean}' points to {cname} ({provider_name}) "
                            "but the service appears claimed/active (no unclaimed signature observed)."
                        ),
                        reason_code="cname_target_claimed_or_active",
                        verification_predicate="not unclaimed_signature_observed",
                        references=["CWE-284", "OWASP-A05:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"takeover_{sub_clean}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

        return CheckResult(observations=observations, findings=findings)
