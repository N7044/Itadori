from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
import logging
import random
import re
import time
from typing import Any
import urllib.parse

_logger = logging.getLogger(__name__)


def record_crawler_warning(
    warnings: list[dict[str, str]],
    url: str,
    exc: Exception,
    stage: str,
) -> None:
    """Log a crawler exception and record structured URL + error class metadata."""
    err_cls = type(exc).__name__
    _logger.warning("Crawler %s failed for %s (%s): %s", stage, url, err_cls, exc)
    warnings.append(
        {
            "url": url,
            "error_class": err_cls,
            "stage": stage,
            "message": f"{url} ({err_cls}): {exc}",
        }
    )

from challenger.config import AppConfig, CrawlerConfig, normalize_hostname
from challenger.discovery.attack import AttackSurface
from challenger.discovery.forms import FormExtractor
from challenger.discovery.jsminer import extract_js_endpoint_details, extract_js_endpoints
from challenger.discovery.knownfiles import parse_robots_txt, parse_sitemap_xml
from challenger.discovery.simhash import SimilarityFilter
from challenger.discovery.urlshape import URLShapeNormalizer
from challenger.net.policy import PolicyError, check_target
from challenger.net.transport import NetworkResponse, PinnedTransport, Target

_THROTTLE_STATUSES = (429, 503)


class HTMLLinkExtractor(HTMLParser):
    """Safe stdlib HTML parser extracting <a href> targets and <script src> assets."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: list[str] = []
        self.script_srcs: list[str] = []

    def _resolve(self, val: str) -> str | None:
        val = val.strip()
        # Skip empty, javascript:, mailto:, data:, or anchor-only references
        if not val or val.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
            return None
        try:
            resolved = urllib.parse.urljoin(self.base_url, val)
            parsed = urllib.parse.urlsplit(resolved)
            # Strip fragments and keep clean URL
            return urllib.parse.urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")
            )
        except Exception:
            return None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag == "a":
            for attr_name, attr_val in attrs:
                if attr_name.lower() == "href" and attr_val:
                    clean = self._resolve(attr_val)
                    if clean:
                        self.links.append(clean)
        elif tag == "script":
            for attr_name, attr_val in attrs:
                if attr_name.lower() == "src" and attr_val:
                    clean = self._resolve(attr_val)
                    if clean:
                        self.script_srcs.append(clean)


@dataclass
class CrawledPage:
    url: str
    target: Target
    depth: int
    response: NetworkResponse | None = None
    error: str | None = None


@dataclass
class CrawledJSBundle:
    url: str
    target: Target
    response: NetworkResponse


@dataclass
class CrawlResult:
    seed_url: str
    pages: list[CrawledPage]
    discovered_urls: list[str]
    attack_surface: AttackSurface = field(default_factory=AttackSurface)
    # Safe-to-store login summary when an authenticated session was
    # bootstrapped before crawling (see discovery/auth.py). Never contains
    # credentials or cookie values.
    auth_evidence: dict | None = None
    auth_session: Any = field(default=None, repr=False)
    js_bundles: list[CrawledJSBundle] = field(default_factory=list)
    warnings: list[dict[str, str]] = field(default_factory=list)


def is_in_scope_and_same_origin(
    url: str,
    seed_target: Target,
    config: AppConfig,
    *,
    same_host_only: bool = True,
) -> tuple[bool, Target | None]:
    """Verify candidate URL matches scheme, hostname, port, and scope policy before any socket request."""
    try:
        parsed = urllib.parse.urlsplit(url)
        # Scheme must match seed and allowed schemes
        if parsed.scheme != seed_target.scheme:
            return False, None
        if parsed.scheme not in config.scope.allowed_schemes:
            return False, None

        if not parsed.hostname:
            return False, None
        if parsed.username or parsed.password or "@" in parsed.netloc:
            return False, None

        norm_host = normalize_hostname(parsed.hostname)

        # Same-host constraint
        if same_host_only and norm_host != seed_target.hostname:
            return False, None

        # Scope allowed_hosts check
        if norm_host not in config.scope.allowed_hosts:
            return False, None

        target_port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # Same-origin constraint (port must match seed port)
        if target_port != seed_target.port:
            return False, None

        # Allowed ports by scheme
        allowed_ports = config.scope.allowed_ports_by_scheme.get(parsed.scheme, [])
        if target_port not in allowed_ports:
            return False, None

        target = Target(
            scheme=parsed.scheme,
            hostname=norm_host,
            port=target_port,
            path=parsed.path or "/",
            query=parsed.query or "",
        )
        check_target(target, config)
        return True, target
    except Exception:
        return False, None


def _compile_patterns(patterns: list[str] | None) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for pattern in patterns or []:
        try:
            compiled.append(re.compile(pattern))
        except re.error:
            continue
    return compiled


def _matches_any(patterns: list[re.Pattern[str]], url: str) -> bool:
    return any(p.search(url) for p in patterns)


def _path_extension(url: str) -> str:
    path = urllib.parse.urlsplit(url).path
    last_segment = path.rsplit("/", 1)[-1]
    if "." not in last_segment:
        return ""
    return last_segment.rsplit(".", 1)[-1].lower()


def crawl(
    seed_url: str,
    transport: PinnedTransport,
    *,
    max_pages: int = 20,
    max_depth: int = 2,
    same_host_only: bool = True,
    seed_response: NetworkResponse | None = None,
    strategy: str = "breadth-first",
    scope_patterns: list[str] | None = None,
    out_scope_patterns: list[str] | None = None,
    extension_filter: list[str] | None = None,
    filter_similar: bool = False,
    promotion_threshold: int = 10,
    content_similarity: bool = False,
    known_files: bool = False,
    js_mining: bool = False,
    collect_forms: bool = True,
    headless: bool = False,
    auth: Any = None,
    throttle_retries: int = 2,
    throttle_backoff: float = 0.5,
    max_js_bytes: int = 524_288,
) -> CrawlResult:
    """Bounded, scope-enforced crawler with aggressive discovery features.

    Never fetches out-of-scope or cross-origin URLs. All requests go through
    the pinned transport. Optional layers: URL-shape dedup (filter_similar),
    near-duplicate page filtering (content_similarity), robots/sitemap seeding
    (known_files), JS bundle endpoint mining (js_mining), form/param attack
    surface collection (collect_forms), and 429/503 backoff with jitter.

    auth: optional AuthConfig — performs a form login first and threads the
    resulting session cookie through every crawl request. Login failures are
    recorded in CrawlResult.auth_evidence and the crawl proceeds anonymous.

    headless=True runs BOTH static and browser-rendered engines and merges
    their discovered URLs, pages, forms, and endpoints. If headless fails, a
    structured warning is recorded and static coverage is preserved.
    """
    config = transport.config

    # Authenticated session bootstrap (static mode): login first, then every
    # crawl request carries session cookies and/or bearer headers.
    extra_headers: dict[str, str] | None = None
    auth_evidence: dict | None = None
    auth_session: Any = None
    if auth is not None and getattr(auth, "enabled", False):
        from challenger.discovery.auth import perform_login

        session = perform_login(transport, auth)
        auth_session = session
        auth_evidence = session.evidence()
        if session.success:
            req_hdrs = session.request_headers()
            if req_hdrs:
                extra_headers = req_hdrs
    parsed = urllib.parse.urlsplit(seed_url)
    norm_host = normalize_hostname(parsed.hostname or "")
    seed_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    seed_target = Target(
        scheme=parsed.scheme or "https",
        hostname=norm_host,
        port=seed_port,
        path=parsed.path or "/",
        query=parsed.query or "",
    )

    clean_seed_url = urllib.parse.urlunsplit(
        (seed_target.scheme, f"{seed_target.hostname}:{seed_target.port}" if seed_target.port not in (80, 443) else seed_target.hostname, seed_target.path, seed_target.query, "")
    )

    in_scope_res = _compile_patterns(scope_patterns)
    effective_out_patterns = list(out_scope_patterns or [])
    if auth is not None and getattr(auth, "enabled", False):
        effective_out_patterns.append(r"/(?:logout|signout|log_out|sign_out)(?:$|[/?#])")
    out_scope_res = _compile_patterns(effective_out_patterns)
    ext_filter = {e.lower().lstrip(".") for e in (extension_filter or [])}
    shape_normalizer = URLShapeNormalizer(promotion_threshold) if filter_similar else None
    sim_filter = SimilarityFilter() if content_similarity else None
    attack_surface = AttackSurface()

    # Follow site-level redirects at the seed (e.g. www -> apex). If the seed
    # redirects, adopt the final URL as the real crawl base so same-origin
    # gating and link resolution work against the site that actually answers.
    if seed_response is None:
        try:
            probe = transport.request("GET", seed_target, headers=extra_headers, follow_redirects=True)
        except Exception:
            probe = None
    else:
        probe = seed_response
    if probe is not None and probe.final_url:
        final_parts = urllib.parse.urlsplit(probe.final_url)
        final_host = final_parts.hostname or ""
        try:
            final_host_norm = normalize_hostname(final_host)
        except ValueError:
            final_host_norm = ""
        final_port = final_parts.port or (443 if final_parts.scheme == "https" else 80)
        if final_host_norm and (final_host_norm, final_port, final_parts.path or "/") != (
            seed_target.hostname,
            seed_target.port,
            seed_target.path,
        ):
            ok, adopted = is_in_scope_and_same_origin(
                probe.final_url, seed_target, config, same_host_only=False
            )
            if ok and adopted is not None:
                seed_target = adopted
                clean_seed_url = urllib.parse.urlunsplit(
                    (
                        seed_target.scheme,
                        seed_target.hostname if seed_target.port in (80, 443) else f"{seed_target.hostname}:{seed_target.port}",
                        seed_target.path,
                        seed_target.query,
                        "",
                    )
                )
                seed_response = probe

    visited_urls: set[str] = set()
    preserved_urls: set[str] = {clean_seed_url}
    pages: list[CrawledPage] = []
    js_bundles: list[CrawledJSBundle] = []
    seen_js_urls: set[str] = set()
    queue: deque[tuple[str, Target, int]] = deque([(clean_seed_url, seed_target, 0)])
    js_fetches = 0
    js_budget = max_pages * 3

    def candidate_allowed(url: str) -> bool:
        """Regex/extension gates applied before the origin/scope policy check."""
        if in_scope_res and not _matches_any(in_scope_res, url):
            return False
        if out_scope_res and _matches_any(out_scope_res, url):
            return False
        if ext_filter and _path_extension(url) in ext_filter:
            return False
        return True

    warnings: list[dict[str, str]] = []

    def fetch_with_backoff(target: Target) -> NetworkResponse:
        for attempt in range(throttle_retries + 1):
            resp = transport.request("GET", target, headers=extra_headers, follow_redirects=True)
            if resp.status_code not in _THROTTLE_STATUSES or attempt >= throttle_retries:
                return resp
            time.sleep(throttle_backoff * (2 ** attempt) + random.uniform(0, throttle_backoff))
        return resp  # unreachable; satisfies type checkers

    def seed_known_files() -> None:
        if not known_files:
            return
        for known_path in ("/robots.txt", "/sitemap.xml"):
            known_url = urllib.parse.urlunsplit(
                (seed_target.scheme, seed_target.hostname if seed_target.port in (80, 443) else f"{seed_target.hostname}:{seed_target.port}", known_path, "", "")
            )
            ok, target = is_in_scope_and_same_origin(known_url, seed_target, config, same_host_only=same_host_only)
            if not ok or target is None:
                continue
            try:
                resp = transport.request("GET", target, headers=extra_headers)
            except Exception as exc:
                record_crawler_warning(warnings, known_url, exc, "known_files")
                continue
            if resp.status_code != 200:
                continue
            text = resp.body.decode("utf-8", errors="replace")
            if known_path == "/robots.txt":
                robots = parse_robots_txt(text)
                for path in robots.paths:
                    candidate = urllib.parse.urljoin(clean_seed_url, path)
                    preserved_urls.add(candidate)
                    attack_surface.add_url(candidate)
                    if candidate in visited_urls or not candidate_allowed(candidate):
                        continue
                    valid, next_target = is_in_scope_and_same_origin(candidate, seed_target, config, same_host_only=same_host_only)
                    if valid and next_target is not None:
                        queue.append((candidate, next_target, 1))
                for sitemap_url in robots.sitemaps[:3]:
                    _consume_sitemap(sitemap_url)
            else:
                for url in parse_sitemap_xml(text):
                    _seed_discovered(url, depth=1)

    def _consume_sitemap(sitemap_url: str) -> None:
        ok, target = is_in_scope_and_same_origin(sitemap_url, seed_target, config, same_host_only=same_host_only)
        if not ok or target is None:
            return
        try:
            resp = transport.request("GET", target, headers=extra_headers)
        except Exception as exc:
            record_crawler_warning(warnings, sitemap_url, exc, "sitemap")
            return
        if resp.status_code != 200:
            return
        for url in parse_sitemap_xml(resp.body.decode("utf-8", errors="replace")):
            _seed_discovered(url, depth=1)

    def _seed_discovered(url: str, depth: int) -> None:
        preserved_urls.add(url)
        attack_surface.add_url(url)
        if url in visited_urls or not candidate_allowed(url):
            return
        valid, target = is_in_scope_and_same_origin(url, seed_target, config, same_host_only=same_host_only)
        if valid and target is not None and len(visited_urls) + len(queue) < max_pages * 5:
            queue.append((url, target, depth))

    seed_known_files()

    while queue and len(pages) < max_pages:
        current_url, current_target, depth = queue.popleft() if strategy != "depth-first" else queue.pop()

        if current_url in visited_urls:
            continue

        # URL-shape dedup: skip endpoints whose shape was already crawled
        if shape_normalizer is not None and current_url != clean_seed_url:
            if not shape_normalizer.is_new(current_url):
                visited_urls.add(current_url)
                continue

        visited_urls.add(current_url)

        # Enforce scope check before any request
        try:
            check_target(current_target, config)
        except PolicyError as exc:
            pages.append(
                CrawledPage(
                    url=current_url,
                    target=current_target,
                    depth=depth,
                    response=None,
                    error=f"Policy block: {exc.reason}",
                )
            )
            continue

        resp: NetworkResponse | None = None
        error_msg: str | None = None

        if current_url == clean_seed_url and seed_response is not None:
            resp = seed_response
        else:
            try:
                resp = fetch_with_backoff(current_target)
            except Exception as exc:
                error_msg = str(exc)
                record_crawler_warning(warnings, current_url, exc, "fetch")

        html_text = ""
        page_base = current_url
        if resp is not None and 200 <= resp.status_code < 300:
            ct_list = resp.get_all("Content-Type")
            content_type = ct_list[0].lower() if ct_list else ""
            if "text/html" in content_type:
                try:
                    html_text = resp.body.decode("utf-8", errors="replace")
                except Exception as exc:
                    html_text = ""
                    record_crawler_warning(warnings, current_url, exc, "decode")
                if html_text:
                    # Parse against the post-redirect URL so relative links
                    # resolve onto the origin that actually served the page.
                    page_base = resp.final_url or current_url
                    # Register SimHash before adding; skip non-preserved near-duplicates
                    # so catch-all pages do not enter pages/discovered_urls/attack_surface.
                    if sim_filter is not None:
                        is_dup = sim_filter.is_duplicate(html_text)
                        if is_dup and current_url not in preserved_urls:
                            continue

        page_entry = CrawledPage(
            url=current_url,
            target=current_target,
            depth=depth,
            response=resp,
            error=error_msg,
        )
        pages.append(page_entry)
        attack_surface.add_url(current_url)

        # Parse HTML pages: forms, links, script assets
        if html_text:
            if collect_forms:
                try:
                    form_ex = FormExtractor(page_base, page_base)
                    form_ex.feed(html_text)
                    form_ex.close()
                    for form in form_ex.forms:
                        attack_surface.add_form(form)
                except Exception as exc:
                    record_crawler_warning(warnings, page_base, exc, "forms")

            if depth < max_depth:
                try:
                    extractor = HTMLLinkExtractor(page_base)
                    extractor.feed(html_text)
                    for candidate_link in extractor.links:
                        if candidate_link in visited_urls or not candidate_allowed(candidate_link):
                            continue
                        if sim_filter is None:
                            attack_surface.add_url(candidate_link)
                        is_valid, next_target = is_in_scope_and_same_origin(
                            candidate_link,
                            seed_target,
                            config,
                            same_host_only=same_host_only,
                        )
                        if is_valid and next_target is not None:
                            # Check queue limit to avoid unbounded memory growth
                            if len(visited_urls) + len(queue) < max_pages * 5:
                                queue.append((candidate_link, next_target, depth + 1))

                    # JS bundle mining: fetch same-origin script assets and mine endpoints
                    if js_mining:
                        for script_url in extractor.script_srcs:
                            if js_fetches >= js_budget:
                                break
                            if script_url in seen_js_urls:
                                continue
                            ok, script_target = is_in_scope_and_same_origin(
                                script_url, seed_target, config, same_host_only=same_host_only
                            )
                            if not ok or script_target is None:
                                continue
                            seen_js_urls.add(script_url)
                            js_fetches += 1
                            try:
                                js_resp = transport.request("GET", script_target, headers=extra_headers)
                            except Exception as exc:
                                record_crawler_warning(warnings, script_url, exc, "js_fetch")
                                continue
                            if js_resp.status_code != 200:
                                continue
                            cap = max(1, int(max_js_bytes))
                            capped_body = js_resp.body[:cap]
                            was_truncated = js_resp.body_truncated or len(js_resp.body) > cap
                            js_bundles.append(
                                CrawledJSBundle(
                                    url=script_url,
                                    target=script_target,
                                    response=NetworkResponse(
                                        status_code=js_resp.status_code,
                                        headers=js_resp.headers,
                                        body=capped_body,
                                        final_url=js_resp.final_url or script_url,
                                        body_truncated=was_truncated,
                                        elapsed_ms=js_resp.elapsed_ms,
                                    ),
                                )
                            )
                            js_text = capped_body.decode("utf-8", errors="replace")
                            in_scope_details = []
                            for detail in extract_js_endpoint_details(js_text, script_url):
                                ok_ep, _ = is_in_scope_and_same_origin(
                                    detail["url"], seed_target, config, same_host_only=same_host_only
                                )
                                if ok_ep:
                                    in_scope_details.append(detail)
                            if in_scope_details:
                                attack_surface.add_js_endpoint_details(in_scope_details, source="js-mining")
                            for endpoint in extract_js_endpoints(js_text, script_url):
                                ok_ep, ep_target = is_in_scope_and_same_origin(
                                    endpoint, seed_target, config, same_host_only=same_host_only
                                )
                                if not ok_ep or ep_target is None:
                                    continue  # never surface or follow off-origin URLs
                                if endpoint not in attack_surface.js_endpoints:
                                    attack_surface.js_endpoints.append(endpoint)
                                attack_surface.add_url(endpoint)
                                if endpoint not in visited_urls and candidate_allowed(endpoint):
                                    if len(visited_urls) + len(queue) < max_pages * 5:
                                        queue.append((endpoint, ep_target, depth + 1))
                except Exception as exc:
                    record_crawler_warning(warnings, page_base, exc, "link_extract")

    discovered_urls = [p.url for p in pages]
    static_result = CrawlResult(
        seed_url=clean_seed_url,
        pages=pages,
        discovered_urls=discovered_urls,
        attack_surface=attack_surface,
        auth_evidence=auth_evidence,
        auth_session=auth_session,
        js_bundles=js_bundles,
        warnings=warnings,
    )
    if not headless:
        return static_result

    from challenger import crawler_headless as _crawler_headless

    try:
        headless_result = _crawler_headless.crawl_headless(
            clean_seed_url,
            config,
            max_pages=max_pages,
            max_depth=max_depth,
            same_host_only=same_host_only,
            collect_forms=collect_forms,
            resolver=getattr(transport, "resolver", None),
            auth=auth,
        )
    except Exception as exc:
        record_crawler_warning(static_result.warnings, clean_seed_url, exc, "headless")
        return static_result

    return _merge_crawl_results(static_result, headless_result)


def _merge_crawl_results(static_res: CrawlResult, headless_res: CrawlResult) -> CrawlResult:
    """Union static and headless discovery without dropping coverage or metadata."""
    pages_by_url: dict[str, CrawledPage] = {}
    ordered_urls: list[str] = []

    for page in static_res.pages:
        pages_by_url[page.url] = page
        if page.url not in ordered_urls:
            ordered_urls.append(page.url)
    for page in headless_res.pages:
        existing = pages_by_url.get(page.url)
        if existing is None:
            pages_by_url[page.url] = page
            ordered_urls.append(page.url)
        elif existing.response is None and existing.error is not None and page.error is None:
            pages_by_url[page.url] = page

    merged_urls: list[str] = []
    seen_urls: set[str] = set()
    for url in (*ordered_urls, *static_res.discovered_urls, *headless_res.discovered_urls):
        if url and url not in seen_urls:
            seen_urls.add(url)
            merged_urls.append(url)

    merged_surface = AttackSurface()
    seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()
    for surface in (static_res.attack_surface, headless_res.attack_surface):
        for form in surface.forms:
            key = (form.action, form.method, tuple(form.field_names()))
            if key not in seen_forms:
                seen_forms.add(key)
                merged_surface.add_form(form)
        for base, param_names in surface.query_params.items():
            bucket = merged_surface.query_params.setdefault(base, [])
            for name in param_names:
                if name not in bucket:
                    bucket.append(name)
        for js_ep in surface.js_endpoints:
            if js_ep not in merged_surface.js_endpoints:
                merged_surface.js_endpoints.append(js_ep)
            merged_surface.add_url(js_ep)
        for ep in surface.endpoints:
            merged_surface.add_endpoint(
                ep.url,
                method=ep.method,
                content_type=getattr(ep, "content_type", None),
                query_params=getattr(ep, "query_params", None),
                body_params=getattr(ep, "body_params", None),
                path_params=getattr(ep, "path_params", None),
                body_defaults=getattr(ep, "body_defaults", None),
                query_defaults=getattr(ep, "query_defaults", None),
                source=ep.source,
                auth_required=getattr(ep, "auth_required", None),
            )

    merged_bundles: list[CrawledJSBundle] = []
    seen_bundles: set[str] = set()
    for bundle in (*static_res.js_bundles, *headless_res.js_bundles):
        if bundle.url not in seen_bundles:
            seen_bundles.add(bundle.url)
            merged_bundles.append(bundle)

    merged_warnings: list[dict[str, str]] = []
    seen_warnings: set[tuple[str, str, str, str]] = set()
    for w in (*static_res.warnings, *headless_res.warnings):
        w_key = (
            str(w.get("url") or ""),
            str(w.get("error_class") or ""),
            str(w.get("stage") or ""),
            str(w.get("message") or ""),
        )
        if w_key not in seen_warnings:
            seen_warnings.add(w_key)
            merged_warnings.append(w)

    auth_evidence = static_res.auth_evidence
    if headless_res.auth_evidence is not None:
        if auth_evidence is None or (
            headless_res.auth_evidence.get("success") and not auth_evidence.get("success")
        ):
            auth_evidence = headless_res.auth_evidence

    auth_session = static_res.auth_session
    if headless_res.auth_session is not None:
        if auth_session is None or (
            getattr(headless_res.auth_session, "success", False)
            and not getattr(auth_session, "success", False)
        ):
            auth_session = headless_res.auth_session

    return CrawlResult(
        seed_url=static_res.seed_url or headless_res.seed_url,
        pages=[pages_by_url[u] for u in ordered_urls],
        discovered_urls=merged_urls,
        attack_surface=merged_surface,
        auth_evidence=auth_evidence,
        auth_session=auth_session,
        js_bundles=merged_bundles,
        warnings=merged_warnings,
    )
