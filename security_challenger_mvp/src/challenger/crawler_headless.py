"""Headless browser crawler mode (opt-in): renders pages in real Chromium so
client-side-rendered links, forms, and XHR API endpoints become visible —
the attack surface that static HTML parsing cannot see on SPAs.

ARCHITECTURAL NOTES (read before enabling):
- Unlike the standard crawler, headless traffic does NOT pass through
  PinnedTransport: a real browser performs its own TLS/DNS. Scope is instead
  enforced at the browser layer — every request the page makes (documents,
  scripts, XHR, subresources) passes through a route interceptor that aborts
  any out-of-scope host. Rate limiting is applied between page loads.
- Certificate validation is intentionally disabled in the browser context:
  TLS trust is assessed by the tls_certificate check; the renderer only
  needs page content (and must render lab fixtures with test CAs).
- Requires the 'headless' extra (playwright). Browsers are resolved from
  PLAYWRIGHT_BROWSERS_PATH when set, else D:\\Apps\\ms-playwright when that
  directory exists, else the playwright default.
"""

from collections import deque
import os
import re
import time
from typing import Any
import urllib.parse

from challenger.config import AppConfig, normalize_hostname
from challenger.crawler import (
    CrawledPage,
    CrawlResult,
    HTMLLinkExtractor,
    is_in_scope_and_same_origin,
    record_crawler_warning,
)
from challenger.discovery.attack import AttackSurface
from challenger.discovery.forms import FormExtractor
from challenger.net.transport import Target

_FALLBACK_BROWSER_ROOT = r"D:\Apps\ms-playwright"


class HeadlessCrawlerError(Exception):
    """Raised when headless mode is requested but cannot run."""


def _perform_browser_login(
    page: Any,
    context: Any,
    auth: Any,
    seed_host: str,
    allowed_hosts: set[str],
    same_host_only: bool,
) -> dict:
    """Interactive form login in the browser context.

    Fills the configured fields, submits, and judges success by the configured
    success indicator (or by any session cookie appearing). Returns a
    safe-to-store evidence dict: outcomes and cookie NAMES, never values.
    """
    evidence: dict[str, Any] = {"mode": "browser", "login_url": auth.login_url}
    if not is_browser_request_allowed(auth.login_url, seed_host, allowed_hosts, same_host_only):
        evidence.update(success=False, detail="login URL rejected by scope gate")
        return evidence
    try:
        page.goto(auth.login_url, wait_until="domcontentloaded")
        page.fill(f"input[name='{auth.username_field}']", auth.username)
        page.fill(f"input[name='{auth.password_field}']", auth.password)
        try:
            page.click("button[type='submit']", timeout=2000)
        except Exception:
            page.press(f"input[name='{auth.password_field}']", "Enter")
        try:
            page.wait_for_load_state("networkidle", timeout=5000)
        except Exception:
            pass
    except Exception as exc:
        evidence.update(success=False, detail=f"browser login failed: {type(exc).__name__}")
        return evidence

    cookie_names = sorted({c.get("name", "") for c in context.cookies() if c.get("name")})
    if auth.success_regex is not None:
        haystacks = [page.url, page.content()]
        success = any(re.search(auth.success_regex, h) for h in haystacks)
        detail = "success indicator matched" if success else "success indicator not found"
    else:
        success = bool(cookie_names)
        detail = (
            f"session cookies present ({len(cookie_names)})"
            if success
            else "no session cookies after login submit"
        )
    evidence.update(
        success=success,
        detail=detail,
        cookie_names=cookie_names,
        cookies_obtained=len(cookie_names),
        final_url=page.url,
    )
    return evidence


def _prepare_browser_environment() -> None:
    """Resolve the browser install root (env var wins, D-drive fallback next)."""
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        return
    if os.path.isdir(_FALLBACK_BROWSER_ROOT):
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = _FALLBACK_BROWSER_ROOT


def is_browser_request_allowed(
    url: str,
    seed_host: str,
    allowed_hosts: set[str],
    same_host_only: bool,
) -> bool:
    """Scope predicate for the browser route interceptor.

    Hostless URLs (data:, blob:, about:) are allowed — they make no network
    request. Anything with a host must be in configured scope, and when
    same_host_only is set it must be the seed host exactly.
    """
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if not host:
        return True
    if host not in allowed_hosts:
        return False
    if same_host_only and host != seed_host:
        return False
    return True


def crawl_headless(
    seed_url: str,
    config: AppConfig,
    *,
    max_pages: int = 20,
    max_depth: int = 2,
    same_host_only: bool = True,
    collect_forms: bool = True,
    resolver: Any = None,
    auth: Any = None,
) -> CrawlResult:
    """Render-driven crawl. Same bounds and scope semantics as crawl().

    resolver: optional pinned-transport resolver. When provided, the browser
    is launched with --host-resolver-rules mapping the seed host to the
    resolved IP, so lab/test setups (FakeResolver) work and production runs
    resolve the same destination the pinned transport would have used.

    auth: optional AuthConfig — the browser performs an interactive form
    login (fill + submit) before crawling; the session cookies live in the
    browser context, so every rendered page and XHR is authenticated.
    """
    _prepare_browser_environment()
    try:
        from playwright.sync_api import sync_playwright
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
    except ImportError as exc:
        raise HeadlessCrawlerError(
            "headless crawler mode requires the 'headless' extra: "
            "uv pip install '.[headless]' && python -m playwright install chromium"
        ) from exc

    parsed = urllib.parse.urlsplit(seed_url)
    seed_host = normalize_hostname(parsed.hostname or "")
    seed_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    seed_target = Target(
        scheme=parsed.scheme or "https",
        hostname=seed_host,
        port=seed_port,
        path=parsed.path or "/",
        query=parsed.query or "",
    )
    clean_seed_url = urllib.parse.urlunsplit(
        (seed_target.scheme, seed_host if seed_port in (80, 443) else f"{seed_host}:{seed_port}",
         seed_target.path, seed_target.query, "")
    )
    allowed_hosts = {h.lower() for h in config.scope.allowed_hosts}
    min_interval = 1.0 / max(config.limits.requests_per_second, 0.1)
    nav_timeout_ms = int(config.limits.timeout_seconds * 1000)

    attack_surface = AttackSurface()
    pages: list[CrawledPage] = []
    warnings: list[dict[str, str]] = []
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(clean_seed_url, 0)])
    last_load = 0.0

    with sync_playwright() as pw:
        launch_args: list[str] = []
        if resolver is not None:
            map_rules: list[str] = []
            for host in sorted({seed_host, *allowed_hosts}):
                if not host:
                    continue
                try:
                    answers = resolver.resolve(host, seed_port)
                    if answers:
                        map_rules.append(f"MAP {host} {answers[0]}")
                except Exception:
                    continue
            if map_rules:
                launch_args.append(f"--host-resolver-rules={', '.join(map_rules)}")
        launch_kwargs: dict[str, Any] = {"headless": True}
        if launch_args:
            launch_kwargs["args"] = launch_args
        browser = pw.chromium.launch(**launch_kwargs)
        context = None
        try:
            context = browser.new_context(ignore_https_errors=True)
            context.set_default_timeout(nav_timeout_ms)
            scope_state: dict[str, Any] = {"seed_host": seed_host, "seed_adopted": False}

            def _route_handler(route):
                url = route.request.url
                req_host = (urllib.parse.urlsplit(url).hostname or "").lower()
                # Allow in-scope redirects from the initial seed navigation (e.g. apex -> www)
                # and update the tracked canonical seed host before subsequent pages load.
                if (
                    not scope_state["seed_adopted"]
                    and route.request.is_navigation_request()
                    and route.request.redirected_from is not None
                    and req_host in allowed_hosts
                ):
                    scope_state["seed_host"] = req_host
                if is_browser_request_allowed(
                    url, scope_state["seed_host"], allowed_hosts, same_host_only
                ):
                    route.continue_()
                else:
                    route.abort()

            page = context.new_page()
            page.route("**/*", _route_handler)
            xhr_requests: list[tuple[str, str, list[str], str | None, dict[str, Any]]] = []

            def _record_xhr(req: Any) -> None:
                if req.resource_type not in ("xhr", "fetch"):
                    return
                param_names: list[str] = []
                body_defaults: dict[str, Any] = {}
                content_type: str | None = None
                try:
                    raw_ct = ""
                    if hasattr(req, "headers") and isinstance(req.headers, dict):
                        raw_ct = str(req.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                    content_type = raw_ct or None
                    post_data = req.post_data
                    if post_data:
                        stripped = post_data.strip()
                        if stripped.startswith("{"):
                            import json as _json
                            parsed_json = _json.loads(stripped)
                            if isinstance(parsed_json, dict):
                                param_names = [str(k) for k in parsed_json.keys()]
                                for k, v in parsed_json.items():
                                    if isinstance(v, (str, int, float, bool)) and v != "":
                                        body_defaults[str(k)] = v
                                if not content_type:
                                    content_type = "application/json"
                        elif "=" in stripped:
                            pairs = urllib.parse.parse_qsl(stripped, keep_blank_values=True)
                            param_names = [k for k, _ in pairs if k]
                            for k, v in pairs:
                                if k and v and k not in body_defaults:
                                    body_defaults[k] = v
                            if not content_type:
                                content_type = "application/x-www-form-urlencoded"
                except Exception:
                    param_names = []
                    body_defaults = {}
                xhr_requests.append(
                    (req.url, (req.method or "GET").upper(), param_names, content_type, body_defaults)
                )

            page.on("request", _record_xhr)

            # Interactive form login before crawling. The session lives in the
            # browser context (cookies/storage), so all later pages and XHRs
            # are authenticated. Failure records honest evidence and the crawl
            # proceeds anonymous.
            auth_evidence: dict | None = None
            if auth is not None and getattr(auth, "enabled", False):
                auth_evidence = _perform_browser_login(
                    page, context, auth, scope_state["seed_host"], allowed_hosts, same_host_only
                )

            while queue and len(pages) < max_pages:
                current_url, depth = queue.popleft()
                if current_url in visited:
                    continue
                visited.add(current_url)

                # Rate limit between page loads
                wait = min_interval - (time.monotonic() - last_load)
                if wait > 0:
                    time.sleep(wait)

                is_seed_step = len(pages) == 0
                error_msg: str | None = None
                try:
                    page.goto(current_url, wait_until="domcontentloaded")
                    # Let client-side rendering settle; networkidle is a
                    # best-effort bonus, not a requirement.
                    try:
                        page.wait_for_load_state("networkidle", timeout=3000)
                    except PlaywrightTimeout:
                        pass
                    html_text = page.content()
                    final_url = page.url
                except Exception as exc:
                    html_text = ""
                    final_url = current_url
                    error_msg = f"{type(exc).__name__}: {str(exc)[:200]}"
                    record_crawler_warning(warnings, current_url, exc, "headless_goto")
                last_load = time.monotonic()

                page_record_url = current_url
                if is_seed_step and final_url and error_msg is None:
                    ok, adopted = is_in_scope_and_same_origin(
                        final_url, seed_target, config, same_host_only=False
                    )
                    if ok and adopted is not None and (
                        adopted.hostname,
                        adopted.port,
                        adopted.path,
                    ) != (seed_target.hostname, seed_target.port, seed_target.path):
                        seed_target = adopted
                        seed_host = adopted.hostname
                        scope_state["seed_host"] = adopted.hostname
                        clean_seed_url = urllib.parse.urlunsplit(
                            (
                                seed_target.scheme,
                                seed_target.hostname
                                if seed_target.port in (80, 443)
                                else f"{seed_target.hostname}:{seed_target.port}",
                                seed_target.path,
                                seed_target.query,
                                "",
                            )
                        )
                        page_record_url = clean_seed_url
                        visited.add(clean_seed_url)
                if is_seed_step:
                    scope_state["seed_adopted"] = True

                # Map the browser URL back onto a Target for scope-aware parsing.
                final_parts = urllib.parse.urlsplit(final_url)
                try:
                    final_norm_host = normalize_hostname(final_parts.hostname or seed_target.hostname)
                except ValueError:
                    final_norm_host = seed_target.hostname
                page_target = Target(
                    scheme=final_parts.scheme or seed_target.scheme,
                    hostname=final_norm_host,
                    port=final_parts.port or seed_target.port,
                    path=final_parts.path or "/",
                    query=final_parts.query or "",
                )
                pages.append(
                    CrawledPage(url=page_record_url, target=page_target, depth=depth, response=None, error=error_msg)
                )
                attack_surface.add_url(page_record_url)
                if not html_text:
                    continue

                if collect_forms:
                    try:
                        form_ex = FormExtractor(final_url, final_url)
                        form_ex.feed(html_text)
                        form_ex.close()
                        for form in form_ex.forms:
                            attack_surface.add_form(form)
                    except Exception as exc:
                        record_crawler_warning(warnings, final_url, exc, "headless_forms")

                if depth < max_depth:
                    try:
                        extractor = HTMLLinkExtractor(final_url)
                        extractor.feed(html_text)
                        for candidate in extractor.links:
                            if candidate in visited:
                                continue
                            attack_surface.add_url(candidate)
                            ok, next_target = is_in_scope_and_same_origin(
                                candidate, seed_target, config, same_host_only=same_host_only
                            )
                            if ok and next_target is not None:
                                if len(visited) + len(queue) < max_pages * 5:
                                    queue.append((candidate, depth + 1))
                    except Exception as exc:
                        record_crawler_warning(warnings, final_url, exc, "headless_link_extract")

            # XHR/fetch endpoints the app called while rendering (SPA surface).
            for endpoint, req_method, req_params, req_ct, req_defaults in xhr_requests:
                ok, _ = is_in_scope_and_same_origin(
                    endpoint, seed_target, config, same_host_only=same_host_only
                )
                if ok:
                    if endpoint not in attack_surface.js_endpoints:
                        attack_surface.js_endpoints.append(endpoint)
                    attack_surface.add_url(endpoint)
                    is_body = req_method in ("POST", "PUT", "PATCH", "DELETE")
                    attack_surface.add_endpoint(
                        endpoint,
                        method=req_method,
                        content_type=req_ct,
                        body_params=req_params if is_body else None,
                        query_params=None if is_body else req_params,
                        body_defaults=req_defaults if is_body else None,
                        source="headless",
                    )
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass
            try:
                browser.close()
            except Exception:
                pass

    return CrawlResult(
        seed_url=clean_seed_url,
        pages=pages,
        discovered_urls=[p.url for p in pages],
        attack_surface=attack_surface,
        auth_evidence=auth_evidence,
        warnings=warnings,
    )
