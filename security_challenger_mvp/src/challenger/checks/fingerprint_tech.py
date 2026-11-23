from pathlib import Path
from typing import Any
import re
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Observation
from challenger.tech_dataset.dataset import (
    TechEntry,
    builtin_dataset_directory,
    load_dataset,
    match_response,
)

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+\bsrc=["']([^"']+)["']""", re.IGNORECASE)
_GENERATOR_RE = re.compile(
    r"""<meta[^>]+\bname=["']generator["'][^>]+\bcontent=["']([^"']+)["']""", re.IGNORECASE
)

# Dataset loads are cached: 100+ entries re-parsed per target would be waste.
_DATASET_CACHE: dict[tuple, tuple[list[TechEntry], list]] = {}


def _dataset_for(use_builtin: bool, paths: tuple[str, ...]):
    key = (use_builtin, paths)
    if key not in _DATASET_CACHE:
        load_from = [builtin_dataset_directory()] if use_builtin else []
        load_from.extend(Path(p) for p in paths)
        _DATASET_CACHE[key] = load_dataset(load_from)
    return _DATASET_CACHE[key]


SERVER_SIGNATURES: list[tuple[str, str]] = [
    ("cloudflare", "Cloudflare"),
    ("nginx", "Nginx"),
    ("apache", "Apache HTTP Server"),
    ("microsoft-iis", "Microsoft IIS"),
    ("caddy", "Caddy"),
    ("gunicorn", "Gunicorn (Python)"),
    ("uvicorn", "Uvicorn (Python ASGI)"),
    ("werkzeug", "Werkzeug (Python/Flask)"),
    ("litespeed", "LiteSpeed"),
    ("openresty", "OpenResty"),
    ("envoy", "Envoy Proxy"),
    ("traefik", "Traefik"),
]

POWERED_BY_SIGNATURES: list[tuple[str, str]] = [
    ("php", "PHP"),
    ("express", "Express.js (Node.js)"),
    ("asp.net", "ASP.NET"),
    ("next.js", "Next.js (React)"),
    ("servlet", "Java Servlet"),
    ("ruby", "Ruby"),
    ("python", "Python"),
]

HEADER_CLUES: list[tuple[str, str]] = [
    ("cf-ray", "Cloudflare CDN"),
    ("cf-cache-status", "Cloudflare CDN"),
    ("x-amz-cf-id", "Amazon CloudFront CDN"),
    ("x-vercel-id", "Vercel Platform"),
    ("x-github-request-id", "GitHub Pages"),
    ("x-fastly-request-id", "Fastly CDN"),
    ("x-varnish", "Varnish Cache"),
    ("x-drupal-cache", "Drupal CMS"),
    ("x-aspnet-version", "ASP.NET"),
    ("x-aspnetmvc-version", "ASP.NET MVC"),
]

COOKIE_PREFIX_SIGNATURES: list[tuple[str, str]] = [
    ("phpsessid", "PHP"),
    ("jsessionid", "Java (JVM)"),
    ("aspsessionid", "ASP.NET"),
    ("asp.net_sessionid", "ASP.NET"),
    ("csrftoken", "Django (Python)"),
    ("laravel_session", "Laravel (PHP)"),
    ("connect.sid", "Express.js (Node.js)"),
    ("rack.session", "Ruby Rack"),
]

BODY_SIGNATURES: list[tuple[str, str]] = [
    ("wp-content/", "WordPress CMS"),
    ("wp-includes/", "WordPress CMS"),
    ("_next/static/", "Next.js (React)"),
    ("/sites/default/files", "Drupal CMS"),
    ("content=\"wordpress", "WordPress CMS"),
    ("content=\"drupal", "Drupal CMS"),
    ("content=\"joomla", "Joomla CMS"),
]


class FingerprintTechCheck(Check):
    """Passive Technology Fingerprinting Check.

    OPERATIONAL INVARIANTS:
    - PASSIVE ONLY: Never sends active probes, requests, or payload injections.
    - INFORMATIONAL ONLY: Emits purely informational observations; NEVER creates findings.
    - Inspects baseline response headers (Server, X-Powered-By, Via), cookie names,
      and static response patterns.
    """

    name: str = "fingerprint_tech"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        if ctx.response is None:
            return CheckResult()

        detected_technologies: dict[str, list[str]] = {
            "web_servers": [],
            "frameworks_runtimes": [],
            "cdn_proxies": [],
            "cms": [],
        }
        all_detected: set[str] = set()

        # 1. Server header inspection
        server_headers = ctx.response.get_all("Server")
        for s in server_headers:
            s_lower = s.lower()
            for sig, label in SERVER_SIGNATURES:
                if sig in s_lower and label not in all_detected:
                    detected_technologies["web_servers"].append(f"{label} ({s.strip()})")
                    all_detected.add(label)

        # 2. X-Powered-By header inspection
        powered_by = ctx.response.get_all("X-Powered-By")
        for p in powered_by:
            p_lower = p.lower()
            for sig, label in POWERED_BY_SIGNATURES:
                if sig in p_lower and label not in all_detected:
                    detected_technologies["frameworks_runtimes"].append(f"{label} ({p.strip()})")
                    all_detected.add(label)

        # 3. Cloud / CDN / Proxy Header Clues
        resp_headers_lower = {k.lower(): v for k, v in ctx.response.headers}
        for header_key, label in HEADER_CLUES:
            if header_key in resp_headers_lower and label not in all_detected:
                if "CDN" in label or "Proxy" in label or "Cache" in label or "Platform" in label:
                    detected_technologies["cdn_proxies"].append(label)
                else:
                    detected_technologies["frameworks_runtimes"].append(label)
                all_detected.add(label)

        # 4. Cookie Names (values strictly ignored)
        set_cookies = ctx.response.get_all("Set-Cookie")
        for sc in set_cookies:
            cookie_name = sc.split("=", 1)[0].strip().lower()
            for prefix, label in COOKIE_PREFIX_SIGNATURES:
                if prefix in cookie_name and label not in all_detected:
                    detected_technologies["frameworks_runtimes"].append(f"{label} (via cookie name)")
                    all_detected.add(label)

        # 5. Safe Response Body Pattern Inspection
        if ctx.response.body and len(ctx.response.body) < 1_000_000:
            body_sample = ctx.response.body[:100_000].decode("latin-1", errors="ignore").lower()
            for pattern, label in BODY_SIGNATURES:
                if pattern in body_sample and label not in all_detected:
                    detected_technologies["cms"].append(label)
                    all_detected.add(label)

        # 6. Curated dataset layer: header/cookie/body/script/meta signals with
        #    implies-expansion. Still passive, still observation-only.
        cfg = getattr(ctx.config.checks, "fingerprint_tech", None)
        use_builtin = getattr(cfg, "use_builtin_dataset", True)
        extra_paths = tuple(getattr(cfg, "dataset_paths", None) or [])
        entries, dataset_errors = _dataset_for(use_builtin, extra_paths)

        dataset_matches: dict[str, list[str]] = {}
        if entries:
            body_text = (
                ctx.response.body[:100_000].decode("latin-1", errors="ignore")
                if ctx.response.body and len(ctx.response.body) < 1_000_000
                else ""
            )
            script_srcs = _SCRIPT_SRC_RE.findall(body_text)
            generator_match = _GENERATOR_RE.search(body_text)
            generator = generator_match.group(1) if generator_match else None
            cookie_names = [
                sc.split("=", 1)[0].strip() for sc in ctx.response.get_all("Set-Cookie")
            ]

            by_slug = {entry.slug: entry for entry in entries}
            matched_entries: list[TechEntry] = []
            for entry in entries:
                signals = match_response(
                    entry,
                    headers=list(ctx.response.headers),
                    cookies=cookie_names,
                    body_text=body_text,
                    script_srcs=script_srcs,
                    generator=generator,
                )
                if not signals:
                    continue
                matched_entries.append(entry)
                dataset_matches[entry.slug] = signals
                if entry.name not in all_detected:
                    detected_technologies.setdefault(entry.category, []).append(entry.name)
                    all_detected.add(entry.name)

            # Implies expansion: matched tech implies its platform stack.
            for entry in matched_entries:
                for implied_slug in entry.implies:
                    implied = by_slug.get(implied_slug)
                    if implied is None or implied.name in all_detected:
                        continue
                    label = f"{implied.name} (implied by {entry.name})"
                    detected_technologies.setdefault(implied.category, []).append(label)
                    all_detected.add(implied.name)

        # Build clean summary list
        tech_list = sorted(list(all_detected))

        obs = Observation(
            id=f"{ctx.run_id}-obs-tech-{uuid.uuid4().hex[:6]}",
            run_id=ctx.run_id,
            check=self.name,
            kind="technology_fingerprint",
            evidence={
                "tag": "informational",
                "detected_technologies": tech_list,
                "categories": {k: v for k, v in detected_technologies.items() if v},
                "server_header": server_headers[0] if server_headers else None,
                "powered_by_header": powered_by[0] if powered_by else None,
                "dataset_entries_loaded": len(entries),
                "dataset_load_errors": len(dataset_errors),
                "dataset_matches": dataset_matches,
            },
            timestamp=ctx.current_iso_timestamp,
        )

        # CRITICAL INVARIANT: Never promote to findings; return observation only
        return CheckResult(observations=[obs], findings=[])
