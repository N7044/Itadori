"""Passive WAF and CDN fingerprinting check.

Examines response headers from existing responses to passively detect WAF and CDN
presence without generating any new active requests or vulnerability findings.
"""

from collections.abc import Callable
from datetime import datetime, timezone
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Observation

WAF_HEADER_SIGNATURES: dict[str, list[tuple[str, str | None]]] = {
    "Cloudflare": [
        ("cf-ray", None),
        ("cf-cache-status", None),
        ("server", "cloudflare"),
    ],
    "Akamai": [
        ("x-akamai-transformed", None),
        ("akamai-grn", None),
        ("server", "akamaighost"),
    ],
    "Sucuri": [
        ("x-sucuri-id", None),
        ("x-sucuri-cache", None),
        ("server", "sucuri"),
    ],
    "Imperva / Incapsula": [
        ("x-cdn", "incapsula"),
        ("x-iinfo", None),
    ],
    "AWS CloudFront": [
        ("x-amz-cf-id", None),
        ("x-amz-cf-pop", None),
        ("via", "cloudfront"),
    ],
    "Fastly": [
        ("fastly-debug-digest", None),
        ("x-fastly-request-id", None),
        ("via", "varnish"),
    ],
    "F5 BIG-IP": [
        ("x-cnection", None),
        ("server", "big-ip"),
    ],
}


class WAFFingerprintCheck:
    """Passively detect WAF / CDN edge providers from response headers."""

    name = "waf_fingerprint"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "waf_fingerprint", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        if not ctx.response:
            return CheckResult()

        resp = ctx.response
        detected: list[str] = []
        indicators: dict[str, str] = {}

        for header_name, header_val in resp.headers:
            h_lower = header_name.lower()
            val_lower = header_val.lower()

            for waf_name, rules in WAF_HEADER_SIGNATURES.items():
                for target_h, target_sub in rules:
                    if h_lower == target_h:
                        if target_sub is None or target_sub in val_lower:
                            if waf_name not in detected:
                                detected.append(waf_name)
                            indicators[header_name] = header_val[:100]

        obs = Observation(
            id=f"{ctx.run_id}-obs-waf-{uuid.uuid4().hex[:8]}",
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="waf_cdn_fingerprint",
            evidence={
                "detected_waf_cdn": detected,
                "indicators": indicators,
                "server_header": resp.get_all("Server")[0] if resp.get_all("Server") else None,
                "via_header": resp.get_all("Via")[0] if resp.get_all("Via") else None,
                "tag": "informational",
            },
            body_truncated=False,
        )

        return CheckResult(observations=[obs], findings=[])
