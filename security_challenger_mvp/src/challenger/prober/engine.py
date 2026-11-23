"""Prober enrichment check: bounded per-origin profiling.

Sub-probes (each individually toggleable in config.checks.prober):
- favicon: fetch the site icon once, compute the correlation hash and sha256
- redirect_chain: follow redirects from the target and record every hop
- timing: baseline response time plus a small repeat-sample profile
- cdn: detect CDN/edge providers from response headers and DNS CNAME records

OPERATIONAL INVARIANTS:
- INFORMATIONAL ONLY: emits observations, NEVER findings.
- BOUNDED: at most 1 (redirect chain) + 1 (favicon) + timing_samples extra
  requests per origin; the runner schedules this check once per origin.
- All traffic goes through the pinned transport (scope, policy, rate limit).
"""

import urllib.parse
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Observation
from challenger.net.transport import Target
from challenger.prober.cdn import detect_cdn
from challenger.prober.favicon import (
    DEFAULT_ICON_PATH,
    MAX_ICON_BYTES,
    correlation_hash,
    extract_icon_href,
    sha256_hex,
)
from challenger.prober.timing import summarize_samples


class ProberEnrichmentCheck:
    """Kill-chain phase: reconnaissance (bounded active profiling, no injection)."""

    name: str = "prober_enrichment"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "prober", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()

        observations: list[Observation] = []

        def emit(kind: str, evidence: dict) -> None:
            observations.append(
                Observation(
                    id=f"{ctx.run_id}-obs-prober-{kind}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind=kind,
                    evidence=evidence,
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        target_url = f"{ctx.target.origin}{ctx.target.path}"
        if ctx.target.query:
            target_url += f"?{ctx.target.query}"

        # 1. Response-time profile (baseline sample + optional repeat samples)
        if cfg.timing:
            samples: list[float] = []
            if ctx.response is not None and ctx.response.elapsed_ms is not None:
                samples.append(ctx.response.elapsed_ms)
            sample_errors = 0
            if ctx.transport is not None:
                for _ in range(cfg.timing_samples):
                    try:
                        timed = ctx.transport.request("GET", ctx.target)
                        if timed.elapsed_ms is not None:
                            samples.append(timed.elapsed_ms)
                    except Exception:
                        sample_errors += 1
            emit(
                "timing_profile",
                {
                    "tag": "informational",
                    "target": target_url,
                    "baseline_sample_included": bool(
                        ctx.response is not None and ctx.response.elapsed_ms is not None
                    ),
                    "sample_errors": sample_errors,
                    **summarize_samples(samples),
                },
            )

        # 2. Redirect chain (follow redirects once, record every hop)
        redirect_resp = None
        if cfg.redirect_chain and ctx.transport is not None:
            try:
                redirect_resp = ctx.transport.request("GET", ctx.target, follow_redirects=True)
                hops = [{"status": status, "location": loc} for status, loc in redirect_resp.hop_chain]
                emit(
                    "redirect_chain",
                    {
                        "tag": "informational",
                        "start_url": target_url,
                        "final_url": redirect_resp.final_url,
                        "redirected": bool(hops),
                        "hop_count": len(hops),
                        "hops": hops,
                    },
                )
            except Exception as exc:
                emit(
                    "redirect_chain",
                    {
                        "tag": "informational",
                        "start_url": target_url,
                        "status": "error",
                        "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    },
                )

        # 3. Favicon correlation hash (one bounded fetch per origin)
        if cfg.favicon and ctx.transport is not None:
            icon_href: str | None = None
            if ctx.response is not None and ctx.response.body:
                content_types = " ".join(ctx.response.get_all("Content-Type")).lower()
                if not content_types or "html" in content_types:
                    icon_href = extract_icon_href(ctx.response.body[:200_000])

            if icon_href:
                resolved = urllib.parse.urljoin(target_url, icon_href)
            else:
                resolved = f"{ctx.target.origin}{DEFAULT_ICON_PATH}"

            parsed = urllib.parse.urlsplit(resolved)
            icon_port = parsed.port or 443
            same_origin = (
                (parsed.hostname or "").lower() == ctx.target.hostname
                and icon_port == ctx.target.port
            )

            if not same_origin:
                emit(
                    "favicon_hash",
                    {
                        "tag": "informational",
                        "fetched": False,
                        "reason": "declared_icon_off_origin",
                        "declared_href": icon_href,
                    },
                )
            else:
                icon_target = Target(
                    scheme="https",
                    hostname=ctx.target.hostname,
                    port=ctx.target.port,
                    path=parsed.path or DEFAULT_ICON_PATH,
                    query=parsed.query or "",
                )
                try:
                    icon_resp = ctx.transport.request("GET", icon_target)
                    body = icon_resp.body[:MAX_ICON_BYTES]
                    if icon_resp.status_code == 200 and body:
                        emit(
                            "favicon_hash",
                            {
                                "tag": "informational",
                                "fetched": True,
                                "url": f"{icon_target.origin}{icon_target.path}",
                                "declared_in_html": icon_href is not None,
                                "status_code": icon_resp.status_code,
                                "content_type": (icon_resp.get_all("Content-Type") or [None])[0],
                                "bytes": len(body),
                                "sha256": sha256_hex(body),
                                "correlation_hash": correlation_hash(body),
                            },
                        )
                    else:
                        emit(
                            "favicon_hash",
                            {
                                "tag": "informational",
                                "fetched": False,
                                "reason": "icon_not_available",
                                "url": f"{icon_target.origin}{icon_target.path}",
                                "status_code": icon_resp.status_code,
                            },
                        )
                except Exception as exc:
                    emit(
                        "favicon_hash",
                        {
                            "tag": "informational",
                            "fetched": False,
                            "reason": "fetch_error",
                            "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                        },
                    )

        # 4. CDN / edge detection (headers from baseline or redirect response + CNAME)
        if cfg.cdn:
            header_source = ctx.response or redirect_resp
            headers = header_source.headers if header_source is not None else []
            cname: str | None = None
            resolver = ctx.dns_resolver
            if resolver is not None:
                try:
                    cname = resolver.resolve_cname(ctx.target.hostname)
                except Exception:
                    cname = None
            emit(
                "cdn_detection",
                {
                    "tag": "informational",
                    "hostname": ctx.target.hostname,
                    **detect_cdn(headers, cname),
                },
            )

        # 5. TLS probe fingerprint (10 raw ClientHello probes; the destination
        #    IP comes from the same resolver the pinned transport uses, so the
        #    probe lands exactly where the vetted HTTP traffic went). Skipped
        #    when no connectivity context exists (pure offline unit contexts).
        if (
            getattr(cfg, "tls_probe", False)
            and ctx.target.scheme == "https"
            and (ctx.transport is not None or ctx.dns_resolver is not None)
        ):
            from challenger.prober.tls_probe import fingerprint_from_results, send_probes

            connect_ip: str | None = None
            resolver = ctx.dns_resolver
            if resolver is not None:
                try:
                    answers = resolver.resolve(ctx.target.hostname, ctx.target.port)
                    connect_ip = answers[0] if answers else None
                except Exception:
                    connect_ip = None
            try:
                results = send_probes(
                    ctx.target.hostname,
                    ctx.target.port,
                    timeout=3.0,
                    connect_host=connect_ip,
                )
                fp = fingerprint_from_results(results)
                emit(
                    "tls_probe_fingerprint",
                    {
                        "tag": "informational",
                        "hostname": ctx.target.hostname,
                        "port": ctx.target.port,
                        "fingerprint": fp,
                        "probes_answered": sum(1 for r in results if r != "|||"),
                        "probes_refused": sum(1 for r in results if r == "|||"),
                    },
                )
            except Exception as exc:
                emit(
                    "tls_probe_fingerprint",
                    {
                        "tag": "informational",
                        "hostname": ctx.target.hostname,
                        "port": ctx.target.port,
                        "fingerprint": None,
                        "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    },
                )

        return CheckResult(observations=observations, findings=[])
