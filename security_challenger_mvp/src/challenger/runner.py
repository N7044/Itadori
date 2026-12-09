from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json
import threading
import urllib.parse
import uuid

from challenger.checks.base import CheckContext
from challenger.checks.cookies import CookiesCheck
from challenger.checks.cors import CorsCheck
from challenger.checks.headers import HeadersCheck
from challenger.checks.open_redirect import OpenRedirectCheck
from challenger.checks.tls_cert import TLSCertCheck
from challenger.config import AppConfig, normalize_hostname
from challenger.exitcodes import AuthorizationError
from challenger.fingerprint import fingerprint as finding_fingerprint
from challenger.killchain import (
    OUT_OF_SCOPE_PHASES,
    empty_phase_summary,
    is_phase_allowed,
    phase_for_check,
    phase_sort_key,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.policy import PolicyError
from challenger.net.transport import PinnedTransport, Target
from challenger.report import MANDATORY_LIMITATIONS, PolicyBlock, ScanReport

# Checks whose result depends only on the origin (host/port), never on which
# crawled path triggered them. Running them once per origin avoids repeating
# identical probes for every URL the crawler discovered on the same host.
_ORIGIN_SCOPED_CHECKS = frozenset({
    "dns_email_security",
    "sensitive_paths",
    "rule_engine",
    "waf_fingerprint",
    "subdomain_takeover",
    "dependency_audit",
    "request_smuggling",
    "race_condition",
    "cache_deception",
    "reset_poisoning",
    "multi_account_idor",
    "cloud_config",
    "llm_security",
    "port_scan",
    "graphql_introspection",
    "grpc_security",
})

# Timing-based rules whose "confirmed" verdicts can be load artifacts when
# targets are scanned in parallel. After the thread pool drains, these are
# re-run serially and must reproduce to keep their confirmed status.
_TIMING_REVERIFY_RULES = frozenset({"cmdi_time_based", "sqli_time_based", "request_smuggling_desync"})
_TIMING_REVERIFY_CHECKS = frozenset({"cmdi", "sqli", "request_smuggling"})


def _full_url(t: Target) -> str:
    netloc = t.hostname if t.port in (80, 443) else f"{t.hostname}:{t.port}"
    return urllib.parse.urlunsplit((t.scheme, netloc, t.path or "/", t.query or "", ""))


def _origin_probe_path(config: AppConfig, chk_name: str) -> str:
    """Return the explicitly configured path for an origin-scoped check, else '/'."""
    if chk_name == "multi_account_idor":
        cfg = getattr(config.checks, "multi_account_idor", None)
        p = getattr(cfg, "path", None)
        if isinstance(p, str) and p.strip():
            return "/" + p.strip().lstrip("/")
    elif chk_name == "race_condition":
        cfg = getattr(config.checks, "race_condition", None)
        p = getattr(cfg, "path", None)
        if isinstance(p, str) and p.strip():
            return "/" + p.strip().lstrip("/")
    elif chk_name == "iast_correlation":
        cfg = getattr(config.checks, "iast_correlation", None)
        paths = getattr(cfg, "probe_paths", None) or []
        if paths and isinstance(paths[0], str) and paths[0].strip():
            return "/" + paths[0].strip().lstrip("/")
    return "/"


def _resolve_probed_url(base_target: Target, evidence: dict[str, Any] | None, fallback_url: str) -> str:
    """Resolve the URL actually probed from observation evidence, falling back to origin/configured URL."""
    if not isinstance(evidence, dict):
        return fallback_url
    for key in ("url", "final_url", "path", "matched_path", "target", "endpoint"):
        val = evidence.get(key)
        if not isinstance(val, str):
            continue
        raw = val.strip()
        if not raw or raw.startswith("("):
            continue
        if raw.startswith(("http://", "https://")):
            return raw
        parsed = urllib.parse.urlsplit("/" + raw.lstrip("/"))
        probed = Target(
            scheme=base_target.scheme,
            hostname=base_target.hostname,
            port=base_target.port,
            path=parsed.path or "/",
            query=parsed.query or "",
        )
        return _full_url(probed)
    return fallback_url


def _stamp_origin_attribution(
    base_target: Target,
    fallback_url: str,
    obs_list: list[Observation],
    find_list: list[Finding],
) -> None:
    """Record the actually probed URL on origin-scoped observations and findings."""
    obs_urls: dict[str, str] = {}
    for obs in obs_list:
        probed_url = _resolve_probed_url(base_target, obs.evidence, fallback_url)
        if isinstance(obs.evidence, dict):
            obs.evidence.setdefault("probed_url", probed_url)
        if obs.target_url is None:
            obs.target_url = probed_url
        obs_urls[obs.id] = probed_url
    for finding in find_list:
        if finding.target_url is None:
            linked = next((obs_urls[oid] for oid in finding.observation_ids if oid in obs_urls), None)
            finding.target_url = linked or fallback_url


def _origin_key(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "https").lower()
    raw_host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, raw_host, port


def _endpoints_for_origin(surface: Any, origin_url: str) -> tuple[Any, ...]:
    target_key = _origin_key(origin_url)
    return tuple(
        ep for ep in (getattr(surface, "endpoints", None) or [])
        if _origin_key(ep.url) == target_key
    )


def _ingest_openapi_docs(
    openapi_docs: list[tuple[str, str]],
    surface: Any,
    seen_urls: set[str],
) -> None:
    for doc_url, doc_text in openapi_docs:
        if doc_url in seen_urls:
            continue
        seen_urls.add(doc_url)
        surface.add_openapi_spec(doc_text, doc_url)


def _resolve_auth_context(
    config: AppConfig,
    finding: Finding,
    active_origins: set[str] | None = None,
) -> str:
    """Determine auth_context for a finding centrally without overwriting check values."""
    if finding.auth_context is not None:
        return finding.auth_context
    if finding.check == "multi_account_idor":
        rc = finding.reason_code or ""
        if rc in ("cross_account_object_access", "cross_account_access_denied", "ambiguous_cross_account_response"):
            return "cross_account"
        if rc == "ownership_baseline_failed":
            return "authenticated"
        return "unauthenticated"
    if active_origins and (finding.target_origin or "").rstrip("/") in active_origins:
        return "authenticated"
    chk_cfg = getattr(config.checks, finding.check, None)
    if chk_cfg is not None:
        for attr in ("account_a_headers", "account_b_headers", "auth_headers", "session_headers"):
            hdrs = getattr(chk_cfg, attr, None)
            if isinstance(hdrs, dict) and hdrs:
                return "authenticated"
    return "unauthenticated"


def _origin_url_string(raw_url: str) -> str:
    scheme, host, port = _origin_key(raw_url)
    return f"{scheme}://{host}" if port in (80, 443) else f"{scheme}://{host}:{port}"


def _scrub_report_secrets(
    observations: list[Observation],
    findings: list[Finding],
    policy_blocks: list[PolicyBlock],
    crawl_warnings: list[dict[str, str]],
    secrets: set[str],
) -> None:
    """In-place scrub of all active session secrets before persistence or report rendering."""
    if not secrets:
        return
    from challenger.secrets.redact import redact_structure, redact_text_preserve_length

    for obs in observations:
        if isinstance(obs.evidence, dict):
            obs.evidence = redact_structure(obs.evidence, secrets)
        if obs.target_url:
            obs.target_url = redact_text_preserve_length(obs.target_url, secrets)

    for idx, f in enumerate(findings):
        updates: dict[str, Any] = {}
        if f.rationale:
            new_r = redact_text_preserve_length(f.rationale, secrets)
            if new_r != f.rationale:
                updates["rationale"] = new_r
        if f.verification_predicate:
            new_vp = redact_text_preserve_length(f.verification_predicate, secrets)
            if new_vp != f.verification_predicate:
                updates["verification_predicate"] = new_vp
        if f.target_url:
            new_u = redact_text_preserve_length(f.target_url, secrets)
            if new_u != f.target_url:
                updates["target_url"] = new_u
        if f.stable_key:
            new_sk = redact_text_preserve_length(f.stable_key, secrets)
            if new_sk != f.stable_key:
                updates["stable_key"] = new_sk
        if updates:
            findings[idx] = f.model_copy(update=updates)

    for idx, pb in enumerate(policy_blocks):
        policy_blocks[idx] = PolicyBlock(
            target=redact_text_preserve_length(pb.target, secrets),
            reason=pb.reason,
            message=redact_text_preserve_length(pb.message, secrets),
        )

    for idx, warn in enumerate(crawl_warnings):
        crawl_warnings[idx] = redact_structure(warn, secrets)


def run_scan(
    config: AppConfig,
    *,
    transport: PinnedTransport,
    clock: Callable[[], datetime] | None = None,
    run_id: str | None = None,
    progress_cb: Callable[[dict], None] | None = None,
) -> ScanReport:
    """Execute assessment scan against configured targets using PinnedTransport."""
    # Gate 1: Authorization acknowledgment
    if not config.authorization.acknowledged:
        raise AuthorizationError(
            "Scan authorization not acknowledged. Set authorization.acknowledged=true to confirm authorization."
        )

    get_time = clock or (lambda: datetime.now(timezone.utc))
    started_at = get_time().isoformat()
    scan_id = run_id or f"run-{uuid.uuid4().hex[:12]}"

    observations: list[Observation] = []
    findings: list[Finding] = []
    policy_blocks: list[PolicyBlock] = []
    targets_scanned: list[str] = []
    inspected_tls_origins: set[tuple[str, str, int]] = set()
    enriched_origins: set[tuple[str, str, int]] = set()
    origin_scoped_done: set[tuple[tuple[str, str, int], str]] = set()
    from challenger.discovery.attack import AttackSurface
    from challenger.net.soft404 import Soft404Cache
    scan_attack_surface = AttackSurface()
    openapi_docs: list[tuple[str, str]] = []
    soft_404_cache = Soft404Cache()
    # Guards the check-then-set claims on the origin-scoped sets above when
    # targets are scanned concurrently (limits.max_concurrent_targets > 1).
    claim_lock = threading.Lock()

    # Kill-chain execution state. Phases are centralized in challenger.killchain so
    # orchestration, findings, storage, and reports all use the same mapping.
    max_phase = config.kill_chain.max_phase
    kill_chain_phases = empty_phase_summary()
    execution_order: list[str] = []

    def record_check_run(check_name: str) -> None:
        phase = phase_for_check(check_name).value
        if check_name not in kill_chain_phases[phase]["checks_run"]:
            kill_chain_phases[phase]["checks_run"].append(check_name)
        if check_name not in execution_order:
            execution_order.append(check_name)

    def record_check_skip(check_name: str) -> None:
        phase = phase_for_check(check_name).value
        if check_name not in kill_chain_phases[phase]["checks_skipped"]:
            kill_chain_phases[phase]["checks_skipped"].append(check_name)

    # Record unsupported check flags (all checks are now implemented)
    unsupported_checks: list[str] = []

    # Expand targets via bounded crawler + bootstrap authenticated sessions
    from challenger.discovery.auth import OriginSessionRegistry, SessionAwareTransport, perform_login

    session_registry = OriginSessionRegistry()
    effective_auth = (
        config.auth
        if (getattr(config, "auth", None) is not None and getattr(config.auth, "enabled", False))
        else getattr(getattr(config, "crawler", None), "auth", None)
    )
    if effective_auth is not None and getattr(effective_auth, "enabled", False):
        session_registry.add_secret_literals(effective_auth.password)
        for ev in (getattr(effective_auth, "extra_fields", None) or {}).values():
            session_registry.add_secret_literals(str(ev) if ev is not None else None)
        for sec_cfg in (getattr(effective_auth, "secondary_accounts", None) or {}).values():
            session_registry.add_secret_literals(getattr(sec_cfg, "password", None))

    targets_to_scan: list[str] = list(config.targets)
    crawled_js_bundles: list[Any] = []
    seen_crawled_js_urls: set[str] = set()
    crawl_warnings: list[dict[str, str]] = []
    primary_crawl_logged_in = False
    if getattr(config, "crawler", None) and config.crawler.enabled:
        from challenger.crawler import crawl, record_crawler_warning
        max_js_bytes = min(2_097_152, getattr(config.limits, "max_response_bytes", 2_097_152) or 2_097_152)
        for seed in config.targets:
            seed_auth = (
                effective_auth
                if (
                    effective_auth is not None
                    and getattr(effective_auth, "enabled", False)
                    and _origin_key(seed) == _origin_key(effective_auth.login_url)
                )
                else None
            )
            try:
                crawl_res = crawl(
                    seed,
                    transport,
                    max_pages=config.crawler.max_pages,
                    max_depth=config.crawler.max_depth,
                    same_host_only=config.crawler.same_host_only,
                    strategy=config.crawler.strategy,
                    scope_patterns=config.crawler.scope_patterns,
                    out_scope_patterns=config.crawler.out_scope_patterns,
                    extension_filter=config.crawler.extension_filter,
                    filter_similar=config.crawler.filter_similar,
                    promotion_threshold=config.crawler.promotion_threshold,
                    content_similarity=config.crawler.content_similarity,
                    known_files=config.crawler.known_files,
                    js_mining=config.crawler.js_mining,
                    collect_forms=config.crawler.collect_forms,
                    headless=config.crawler.headless,
                    auth=seed_auth,
                    max_js_bytes=max_js_bytes,
                )
                crawl_sess = getattr(crawl_res, "auth_session", None)
                if crawl_sess is not None:
                    primary_crawl_logged_in = True
                    sess_origin = getattr(crawl_sess, "origin", "") or _origin_url_string(
                        getattr(effective_auth, "login_url", "") or seed
                    )
                    session_registry.register(sess_origin, crawl_sess, identity="account_a")
                if crawl_res.auth_evidence:
                    observations.append(
                        Observation(
                            id=f"{scan_id}-obs-auth-login-{len(observations)}",
                            run_id=scan_id,
                            check="crawler",
                            kind="auth_login_summary",
                            timestamp=get_time().isoformat(),
                            evidence={
                                "seed_url": crawl_res.seed_url,
                                **crawl_res.auth_evidence,
                            },
                        )
                    )
                for discovered_url in crawl_res.discovered_urls:
                    if discovered_url not in targets_to_scan:
                        targets_to_scan.append(discovered_url)
                # GET forms become param-bearing probe targets (xss/sqli read
                # query params from the target URL, so they pick these up).
                for form_url in crawl_res.attack_surface.get_form_targets():
                    if form_url not in targets_to_scan:
                        targets_to_scan.append(form_url)
                for js_url in crawl_res.attack_surface.js_endpoints:
                    if js_url not in targets_to_scan:
                        targets_to_scan.append(js_url)
                for js_bundle in getattr(crawl_res, "js_bundles", []) or []:
                    if js_bundle.url not in seen_crawled_js_urls:
                        seen_crawled_js_urls.add(js_bundle.url)
                        crawled_js_bundles.append(js_bundle)
                for ep in getattr(crawl_res.attack_surface, "endpoints", []) or []:
                    scan_attack_surface.add_endpoint(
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
                for crawled_page in getattr(crawl_res, "pages", []) or []:
                    p_url = getattr(crawled_page, "url", "") or ""
                    p_resp = getattr(crawled_page, "response", None)
                    if p_resp is not None and p_resp.status_code in (401, 403) and p_url:
                        base_p = p_url.split("?", 1)[0].split("#", 1)[0]
                        for existing_ep in scan_attack_surface.endpoints:
                            if existing_ep.url == base_p:
                                existing_ep.auth_required = True
                    if (
                        p_resp is not None
                        and p_resp.status_code == 200
                        and p_resp.body
                        and p_url.lower().split("?", 1)[0].endswith(
                            ("swagger.json", "openapi.json", "api-docs", "openapi.yaml", "swagger.yaml")
                        )
                    ):
                        openapi_docs.append((p_url, p_resp.body.decode("utf-8", errors="replace")))
                for cw in getattr(crawl_res, "warnings", None) or []:
                    crawl_warnings.append(cw)
                surface_summary = crawl_res.attack_surface.summary()
                if any(surface_summary.values()):
                    observations.append(
                        Observation(
                            id=f"{scan_id}-obs-attack-surface-{len(observations)}",
                            run_id=scan_id,
                            check="crawler",
                            kind="attack_surface_summary",
                            timestamp=get_time().isoformat(),
                            evidence={
                                "seed_url": crawl_res.seed_url,
                                **surface_summary,
                                "get_form_targets": crawl_res.attack_surface.get_form_targets(),
                                "endpoints": [
                                    e.to_dict()
                                    for e in (getattr(crawl_res.attack_surface, "endpoints", []) or [])
                                ],
                            },
                        )
                    )
            except Exception as exc:
                record_crawler_warning(crawl_warnings, seed, exc, "crawl")

    # Bootstrap primary (if crawler disabled / didn't run login) + secondary accounts (account_b)
    if effective_auth is not None and getattr(effective_auth, "enabled", False):
        if not primary_crawl_logged_in:
            session_a = perform_login(transport, effective_auth)
            origin_a = session_a.origin or _origin_url_string(effective_auth.login_url)
            session_registry.register(origin_a, session_a, identity="account_a")
            observations.append(
                Observation(
                    id=f"{scan_id}-obs-auth-a-{len(observations)}",
                    run_id=scan_id,
                    check="auth",
                    kind="auth_login",
                    timestamp=get_time().isoformat(),
                    evidence={"identity": "account_a", **session_a.evidence()},
                )
            )
            if not session_a.success:
                crawl_warnings.append(
                    {
                        "url": effective_auth.login_url,
                        "error_class": "AuthLoginFailed",
                        "stage": "auth_account_a",
                        "message": f"{effective_auth.login_url} (AuthLoginFailed): account_a login failed: {session_a.detail}",
                    }
                )

        for ident_name, ident_cfg in sorted(
            (getattr(effective_auth, "secondary_accounts", None) or {}).items()
        ):
            if not getattr(ident_cfg, "enabled", False):
                continue
            session_sec = perform_login(transport, ident_cfg)
            origin_sec = session_sec.origin or _origin_url_string(ident_cfg.login_url)
            session_registry.register(origin_sec, session_sec, identity=ident_name)
            observations.append(
                Observation(
                    id=f"{scan_id}-obs-auth-{ident_name}-{len(observations)}",
                    run_id=scan_id,
                    check="auth",
                    kind="auth_login",
                    timestamp=get_time().isoformat(),
                    evidence={"identity": ident_name, **session_sec.evidence()},
                )
            )
            if not session_sec.success:
                crawl_warnings.append(
                    {
                        "url": ident_cfg.login_url,
                        "error_class": "AuthLoginFailed",
                        "stage": f"auth_{ident_name}",
                        "message": f"{ident_cfg.login_url} (AuthLoginFailed): {ident_name} login failed: {session_sec.detail}",
                    }
                )

    active_origins = session_registry.active_origins()
    active_transport = SessionAwareTransport(transport, session_registry) if active_origins else transport

    if crawl_warnings:
        observations.append(
            Observation(
                id=f"{scan_id}-obs-crawler-warnings-{len(observations)}",
                run_id=scan_id,
                check="crawler",
                kind="crawler_warning",
                timestamp=get_time().isoformat(),
                evidence={"warnings": crawl_warnings},
            )
        )

    # Parse OpenAPI specs discovered during crawl BEFORE checks execute so
    # EndpointSpecs are immediately visible in CheckContext.endpoints (0 probes).
    seen_openapi_urls: set[str] = set()
    _ingest_openapi_docs(openapi_docs, scan_attack_surface, seen_openapi_urls)

    # ---- progress emission (opt-in) --------------------------------------
    # Structured observability for the dashboard/UI: event dicts emitted as
    # work completes. SECURITY/ROBUSTNESS INVARIANT: a failing callback must
    # never break a scan — every emission is guarded.
    progress_lock = threading.RLock()
    progress_counters = {"targets_done": 0}

    def _emit(event: dict) -> None:
        if progress_cb is None:
            return
        try:
            with progress_lock:
                progress_cb(event)
        except Exception:
            pass

    _emit({"event": "start", "run_id": scan_id,
           "targets": len(targets_to_scan)})

    def _claim(claim_set: set, key) -> bool:
        """Atomically claim origin-scoped work: first caller wins, others skip.
        No-op contention-wise when scanning serially."""
        with claim_lock:
            if key in claim_set:
                return False
            claim_set.add(key)
            return True

    def _scan_one_target(tidx: int, raw_url: str) -> dict[str, Any]:
        """Run all enabled checks for one target.

        Self-contained: shared state is either thread-safe (transport + rate
        limiter) or claimed atomically via _claim. Results come back per
        target and are merged in target order, so a parallel run produces
        the same findings as the serial scan.
        """
        local_observations: list[Observation] = []
        local_findings: list[Finding] = []
        local_policy_blocks: list[PolicyBlock] = []
        local_checks_run: list[str] = []
        local_checks_skipped: list[str] = []

        def _outcome() -> dict[str, Any]:
            # Central target_url stamping: every finding/observation carries
            # the full probed URL, not just the origin, so triage and
            # re-verification never have to re-derive "which page was this".
            for _f in local_findings:
                if _f.target_url is None:
                    _f.target_url = raw_url
                if _f.auth_context is None:
                    _f.auth_context = _resolve_auth_context(config, _f, active_origins=active_origins)
            for _o in local_observations:
                if _o.target_url is None:
                    _o.target_url = raw_url
            with progress_lock:
                progress_counters["targets_done"] += 1
                done_n = progress_counters["targets_done"]
            _emit({"event": "target_done", "target": raw_url,
                   "done": done_n, "total": len(targets_to_scan)})
            return {
                "raw_url": raw_url,
                "observations": local_observations,
                "findings": local_findings,
                "policy_blocks": local_policy_blocks,
                "checks_run": local_checks_run,
                "checks_skipped": local_checks_skipped,
            }

        parsed = urllib.parse.urlsplit(raw_url)
        norm_host = normalize_hostname(parsed.hostname or "")
        target = Target(
            scheme="https",
            hostname=norm_host,
            port=parsed.port or 443,
            path=parsed.path or "/",
            query=parsed.query or "",
        )
        origin_key = (target.scheme, target.hostname, target.port)

        try:
            response = active_transport.request("GET", target)
        except PolicyError as exc:
            # Policy block: record block entry, not a vulnerability finding
            local_policy_blocks.append(
                PolicyBlock(
                    target=raw_url,
                    reason=exc.reason,
                    message=f"Target connection blocked by security policy: {exc.reason}",
                )
            )
            return _outcome()
        except Exception:
            # Request failed (e.g. invalid cert, connection refused)
            # Record error findings for enabled HTTP checks allowed by the kill-chain gate.
            _err_pairs = [
                ("headers", config.checks.headers.enabled),
                ("cookies", config.checks.cookies.enabled),
                ("cors", config.checks.cors.enabled),
                ("open_redirect", config.checks.open_redirect.enabled),
                ("ssrf", getattr(config.checks, "ssrf", None) and config.checks.ssrf.enabled),
                ("xss", getattr(config.checks, "xss", None) and config.checks.xss.enabled),
                ("sqli", getattr(config.checks, "sqli", None) and config.checks.sqli.enabled),
                ("sensitive_paths", getattr(config.checks, "sensitive_paths", None) and config.checks.sensitive_paths.enabled),
                ("http_methods", getattr(config.checks, "http_methods", None) and config.checks.http_methods.enabled),
                ("js_dependency_scan", getattr(config.checks, "js_dependency_scan", None) and config.checks.js_dependency_scan.enabled),
            ]
            _err_planned = sum(
                1 for chk_name, is_enabled in _err_pairs
                if is_enabled and is_phase_allowed(chk_name, max_phase)
            ) + (1 if (config.checks.tls_certificate.enabled
                       and is_phase_allowed("tls_certificate", max_phase)) else 0)
            _emit({"event": "target_start", "target": raw_url, "index": tidx,
                   "total": len(targets_to_scan), "planned": _err_planned})
            _err_seq = 0
            for chk_name, is_enabled in [
                (chk_name, is_enabled) for chk_name, is_enabled in _err_pairs
            ]:
                if not is_enabled:
                    continue
                if not is_phase_allowed(chk_name, max_phase):
                    local_checks_skipped.append(chk_name)
                    continue
                local_checks_run.append(chk_name)
                local_findings.append(
                    Finding(
                        id=f"{scan_id}-{norm_host}-{target.port}-{chk_name}-request-failed",
                        run_id=scan_id,
                        check=chk_name,
                        status=FindingStatus.error,
                        severity=None,
                        confidence=Confidence.high,
                        rationale="Target request failed due to network, TLS, or connection error",
                        verification_predicate="request_successful == True",
                        observation_ids=[],
                        reason_code="request_failed",
                        timestamp=get_time().isoformat(),
                        rule_id="request_failed",
                        target_origin=target.origin,
                        stable_key=chk_name,
                    )
                )
                _err_seq += 1
                _emit({"event": "check", "target": raw_url, "check": chk_name,
                       "phase": phase_for_check(chk_name).value,
                       "status": "error", "seq": _err_seq,
                       "planned": _err_planned})

            # The TLS check must STILL run for that origin independent of the GET result
            if config.checks.tls_certificate.enabled and _claim(inspected_tls_origins, origin_key):
                if not is_phase_allowed("tls_certificate", max_phase):
                    local_checks_skipped.append("tls_certificate")
                    return _outcome()
                local_checks_run.append("tls_certificate")
                tls_origin_target = Target(
                    scheme=target.scheme,
                    hostname=target.hostname,
                    port=target.port,
                    path="/",
                    query="",
                )
                tls_origin_url = _full_url(tls_origin_target)
                tls_ctx = CheckContext(
                    run_id=scan_id,
                    target=tls_origin_target,
                    response=None,
                    config=config,
                    transport=transport,
                    soft_404_cache=soft_404_cache,
                    now=get_time,
                )
                try:
                    tls_res = TLSCertCheck().run(tls_ctx)
                    _stamp_origin_attribution(
                        tls_origin_target, tls_origin_url, tls_res.observations, tls_res.findings
                    )
                    local_observations.extend(tls_res.observations)
                    local_findings.extend(tls_res.findings)
                    _tls_status = "done"
                except Exception:
                    _tls_status = "error"
                    local_findings.append(
                        Finding(
                            id=f"{scan_id}-tls_certificate-check-error",
                            run_id=scan_id,
                            check="tls_certificate",
                            status=FindingStatus.error,
                            severity=None,
                            confidence=Confidence.high,
                            rationale="Check 'tls_certificate' encountered an unexpected internal error during execution",
                            verification_predicate="check_completed == True",
                            observation_ids=[],
                            reason_code="check_internal_error",
                            timestamp=get_time().isoformat(),
                            rule_id="check_internal_error",
                            target_origin=target.origin,
                            target_url=tls_origin_url,
                            stable_key="tls_certificate",
                        )
                    )
                _err_seq += 1
                _emit({"event": "check", "target": raw_url,
                       "check": "tls_certificate",
                       "phase": phase_for_check("tls_certificate").value,
                       "status": _tls_status, "seq": _err_seq,
                       "planned": _err_planned})
            return _outcome()

        # Initial GET succeeded - build check context
        ctx = CheckContext(
            run_id=scan_id,
            target=target,
            response=response,
            config=config,
            transport=active_transport,
            soft_404_cache=soft_404_cache,
            discovered_urls=tuple(targets_to_scan),
            openapi_docs=openapi_docs,
            endpoints=_endpoints_for_origin(scan_attack_surface, target.origin),
            sessions=session_registry,
            now=get_time,
        )

        # Run per-target enabled checks in kill-chain phase order.
        candidate_checks: list[tuple[str, Any]] = []
        if config.checks.headers.enabled:
            candidate_checks.append(("headers", HeadersCheck()))
        if config.checks.cookies.enabled:
            candidate_checks.append(("cookies", CookiesCheck()))
        if config.checks.cors.enabled:
            candidate_checks.append(("cors", CorsCheck()))
        if config.checks.open_redirect.enabled:
            candidate_checks.append(("open_redirect", OpenRedirectCheck()))
        if getattr(config.checks, "ssrf", None) and config.checks.ssrf.enabled:
            from challenger.checks.ssrf import SSRFCheck
            candidate_checks.append(("ssrf", SSRFCheck()))
        if getattr(config.checks, "xss", None) and config.checks.xss.enabled:
            from challenger.checks.xss_reflected import XSSReflectedCheck
            candidate_checks.append(("xss", XSSReflectedCheck()))
        if getattr(config.checks, "sqli", None) and config.checks.sqli.enabled:
            from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
            candidate_checks.append(("sqli", SQLiErrorBasedCheck()))
        # Wave: active injection-confirmation checks
        if getattr(config.checks, "ssti", None) and config.checks.ssti.enabled:
            from challenger.checks.ssti import SSTICheck
            candidate_checks.append(("ssti", SSTICheck()))
        if getattr(config.checks, "lfi", None) and config.checks.lfi.enabled:
            from challenger.checks.lfi import LFICheck
            candidate_checks.append(("lfi", LFICheck()))
        if getattr(config.checks, "crlf_injection", None) and config.checks.crlf_injection.enabled:
            from challenger.checks.crlf_injection import CRLFInjectionCheck
            candidate_checks.append(("crlf_injection", CRLFInjectionCheck()))
        if getattr(config.checks, "jwt_security", None) and config.checks.jwt_security.enabled:
            from challenger.checks.jwt_security import JWTSecurityCheck
            candidate_checks.append(("jwt_security", JWTSecurityCheck()))
        if getattr(config.checks, "nosqli", None) and config.checks.nosqli.enabled:
            from challenger.checks.nosqli import NoSQLiCheck
            candidate_checks.append(("nosqli", NoSQLiCheck()))
        if getattr(config.checks, "host_header_injection", None) and config.checks.host_header_injection.enabled:
            from challenger.checks.host_header_injection import HostHeaderInjectionCheck
            candidate_checks.append(("host_header_injection", HostHeaderInjectionCheck()))
        if getattr(config.checks, "xxe", None) and config.checks.xxe.enabled:
            from challenger.checks.xxe import XXECheck
            candidate_checks.append(("xxe", XXECheck()))
        if getattr(config.checks, "cmdi", None) and config.checks.cmdi.enabled:
            from challenger.checks.cmdi import CommandInjectionCheck
            candidate_checks.append(("cmdi", CommandInjectionCheck()))
        if getattr(config.checks, "xpath_injection", None) and config.checks.xpath_injection.enabled:
            from challenger.checks.xpath_injection import XPathInjectionCheck
            candidate_checks.append(("xpath_injection", XPathInjectionCheck()))
        if getattr(config.checks, "csrf", None) and config.checks.csrf.enabled:
            from challenger.checks.csrf import CSRFCheck
            candidate_checks.append(("csrf", CSRFCheck()))
        if getattr(config.checks, "idor", None) and config.checks.idor.enabled:
            from challenger.checks.idor import IDORCheck
            candidate_checks.append(("idor", IDORCheck()))
        if getattr(config.checks, "session_security", None) and config.checks.session_security.enabled:
            from challenger.checks.session_security import SessionSecurityCheck
            candidate_checks.append(("session_security", SessionSecurityCheck()))
        if getattr(config.checks, "websocket_injection", None) and config.checks.websocket_injection.enabled:
            from challenger.checks.websocket_injection import WebSocketInjectionCheck
            candidate_checks.append(("websocket_injection", WebSocketInjectionCheck()))
        if getattr(config.checks, "grpc_security", None) and config.checks.grpc_security.enabled:
            from challenger.checks.grpc_security import GRPCSecurityCheck
            candidate_checks.append(("grpc_security", GRPCSecurityCheck()))
        if getattr(config.checks, "iast_correlation", None) and config.checks.iast_correlation.enabled:
            from challenger.checks.iast_correlation import IASTCorrelationCheck
            candidate_checks.append(("iast_correlation", IASTCorrelationCheck()))
        if getattr(config.checks, "fingerprint_tech", None) and config.checks.fingerprint_tech.enabled:
            from challenger.checks.fingerprint_tech import FingerprintTechCheck
            candidate_checks.append(("fingerprint_tech", FingerprintTechCheck()))
        if getattr(config.checks, "sensitive_paths", None) and config.checks.sensitive_paths.enabled:
            from challenger.checks.sensitive_paths import SensitivePathsCheck
            candidate_checks.append(("sensitive_paths", SensitivePathsCheck()))
        if getattr(config.checks, "http_methods", None) and config.checks.http_methods.enabled:
            from challenger.checks.http_methods import HTTPMethodsCheck
            candidate_checks.append(("http_methods", HTTPMethodsCheck()))
        if getattr(config.checks, "waf_fingerprint", None) and config.checks.waf_fingerprint.enabled:
            from challenger.checks.waf_fingerprint import WAFFingerprintCheck
            candidate_checks.append(("waf_fingerprint", WAFFingerprintCheck()))
        if getattr(config.checks, "js_dependency_scan", None) and config.checks.js_dependency_scan.enabled:
            from challenger.checks.js_dependency_scan import JSDependencyScanCheck
            candidate_checks.append(("js_dependency_scan", JSDependencyScanCheck()))
        if getattr(config.checks, "dns_email_security", None) and config.checks.dns_email_security.enabled:
            from challenger.checks.dns_email_security import DNSEmailSecurityCheck
            candidate_checks.append(("dns_email_security", DNSEmailSecurityCheck()))
        if getattr(config.checks, "subdomain_takeover", None) and config.checks.subdomain_takeover.enabled:
            from challenger.checks.subdomain_takeover import SubdomainTakeoverCheck
            candidate_checks.append(("subdomain_takeover", SubdomainTakeoverCheck()))
        if getattr(config.checks, "dependency_audit", None) and config.checks.dependency_audit.enabled:
            from challenger.checks.dependency_audit import DependencyAuditCheck
            candidate_checks.append(("dependency_audit", DependencyAuditCheck()))
        if getattr(config.checks, "request_smuggling", None) and config.checks.request_smuggling.enabled:
            from challenger.checks.request_smuggling import RequestSmugglingCheck
            candidate_checks.append(("request_smuggling", RequestSmugglingCheck()))
        if getattr(config.checks, "race_condition", None) and config.checks.race_condition.enabled:
            from challenger.checks.race_condition import RaceConditionCheck
            candidate_checks.append(("race_condition", RaceConditionCheck()))
        if getattr(config.checks, "cache_deception", None) and config.checks.cache_deception.enabled:
            from challenger.checks.cache_deception import CacheDeceptionCheck
            candidate_checks.append(("cache_deception", CacheDeceptionCheck()))
        if getattr(config.checks, "reset_poisoning", None) and config.checks.reset_poisoning.enabled:
            from challenger.checks.reset_poisoning import ResetPoisoningCheck
            candidate_checks.append(("reset_poisoning", ResetPoisoningCheck()))
        if getattr(config.checks, "dom_xss", None) and config.checks.dom_xss.enabled:
            from challenger.checks.dom_xss import DOMXSSCheck
            candidate_checks.append(("dom_xss", DOMXSSCheck()))
        if getattr(config.checks, "multi_account_idor", None) and config.checks.multi_account_idor.enabled:
            from challenger.checks.multi_account_idor import MultiAccountIDORCheck
            candidate_checks.append(("multi_account_idor", MultiAccountIDORCheck()))
        if getattr(config.checks, "cloud_config", None) and config.checks.cloud_config.enabled:
            from challenger.checks.cloud_config import CloudConfigCheck
            candidate_checks.append(("cloud_config", CloudConfigCheck()))
        if getattr(config.checks, "llm_security", None) and config.checks.llm_security.enabled:
            from challenger.checks.llm_security import LLMSecurityCheck
            candidate_checks.append(("llm_security", LLMSecurityCheck()))
        if getattr(config.checks, "port_scan", None) and config.checks.port_scan.enabled:
            from challenger.checks.port_scan import PortScanCheck
            candidate_checks.append(("port_scan", PortScanCheck()))
        if getattr(config.checks, "jwt_analysis", None) and config.checks.jwt_analysis.enabled:
            from challenger.checks.jwt_analysis import JWTAnalysisCheck
            candidate_checks.append(("jwt_analysis", JWTAnalysisCheck()))
        if getattr(config.checks, "graphql_introspection", None) and config.checks.graphql_introspection.enabled:
            from challenger.checks.graphql_introspection import GraphQLIntrospectionCheck
            candidate_checks.append(("graphql_introspection", GraphQLIntrospectionCheck()))
        if getattr(config.checks, "cache_poisoning_headers", None) and config.checks.cache_poisoning_headers.enabled:
            from challenger.checks.cache_poisoning_headers import CachePoisoningHeadersCheck
            candidate_checks.append(("cache_poisoning_headers", CachePoisoningHeadersCheck()))
        if getattr(config.checks, "rule_engine", None) and config.checks.rule_engine.enabled:
            from challenger.rules.engine import RuleEngineCheck
            candidate_checks.append(("rule_engine", RuleEngineCheck()))
        if getattr(config.checks, "secrets", None) and config.checks.secrets.enabled:
            from challenger.secrets.engine import SecretsScanCheck
            candidate_checks.append(("secrets_scan", SecretsScanCheck()))
        if getattr(config.checks, "prober", None) and config.checks.prober.enabled:
            if origin_key not in enriched_origins:
                from challenger.prober.engine import ProberEnrichmentCheck
                candidate_checks.append(("prober_enrichment", ProberEnrichmentCheck()))
        if config.checks.tls_certificate.enabled and origin_key not in inspected_tls_origins:
            candidate_checks.append(("tls_certificate", TLSCertCheck()))

        if getattr(config.checks, "plugins", None) and config.checks.plugins.enabled_plugins:
            from challenger.checks.plugin import load_plugins
            for plugin in load_plugins(config.checks.plugins):
                candidate_checks.append((getattr(plugin, "name", "plugin"), plugin))

        candidate_checks.sort(key=lambda item: phase_sort_key(item[0]))
        target_checks: list[tuple[str, Any]] = []
        for chk_name, chk in candidate_checks:
            if is_phase_allowed(chk_name, max_phase):
                target_checks.append((chk_name, chk))
            else:
                local_checks_skipped.append(chk_name)

        _emit({"event": "target_start", "target": raw_url, "index": tidx,
               "total": len(targets_to_scan), "planned": len(target_checks)})
        _seq = 0
        for chk_name, chk in target_checks:
            _status = "done"
            if chk_name == "tls_certificate":
                if not _claim(inspected_tls_origins, origin_key):
                    _seq += 1
                    _emit({"event": "check", "target": raw_url,
                           "check": chk_name,
                           "phase": phase_for_check(chk_name).value,
                           "status": "skipped_origin", "seq": _seq,
                           "planned": len(target_checks)})
                    continue
            if chk_name == "prober_enrichment":
                if not _claim(enriched_origins, origin_key):
                    _seq += 1
                    _emit({"event": "check", "target": raw_url,
                           "check": chk_name,
                           "phase": phase_for_check(chk_name).value,
                           "status": "skipped_origin", "seq": _seq,
                           "planned": len(target_checks)})
                    continue
            if chk_name in _ORIGIN_SCOPED_CHECKS:
                # Outcome depends only on the origin, never on which crawled
                # path was visited — probing again per URL repeats identical
                # requests and emits duplicate findings. First thread to claim
                # the (origin, check) pair runs it; the rest skip.
                if not _claim(origin_scoped_done, (origin_key, chk_name)):
                    _seq += 1
                    _emit({"event": "check", "target": raw_url,
                           "check": chk_name,
                           "phase": phase_for_check(chk_name).value,
                           "status": "skipped_origin", "seq": _seq,
                           "planned": len(target_checks)})
                    continue
            local_checks_run.append(chk_name)
            is_origin_scoped = chk_name in _ORIGIN_SCOPED_CHECKS or chk_name in {
                "tls_certificate",
                "prober_enrichment",
            }
            if is_origin_scoped:
                probe_path = _origin_probe_path(config, chk_name)
                origin_target = Target(
                    scheme=target.scheme,
                    hostname=target.hostname,
                    port=target.port,
                    path=probe_path,
                    query="",
                )
                origin_url = _full_url(origin_target)
                origin_resp = response
                if (
                    chk_name in {"waf_fingerprint", "prober_enrichment", "dependency_audit", "cloud_config"}
                    and (target.path != probe_path or target.query)
                ):
                    try:
                        origin_resp = active_transport.request("GET", origin_target)
                    except Exception:
                        origin_resp = response
                run_ctx = CheckContext(
                    run_id=scan_id,
                    target=origin_target,
                    response=origin_resp,
                    config=config,
                    transport=active_transport,
                    soft_404_cache=soft_404_cache,
                    discovered_urls=tuple(targets_to_scan),
                    openapi_docs=openapi_docs,
                    endpoints=_endpoints_for_origin(scan_attack_surface, target.origin),
                    sessions=session_registry,
                    now=get_time,
                )
            else:
                origin_target = target
                origin_url = raw_url
                run_ctx = ctx
            try:
                check_res = chk.run(run_ctx)
                if is_origin_scoped:
                    _stamp_origin_attribution(
                        origin_target, origin_url, check_res.observations, check_res.findings
                    )
                local_observations.extend(check_res.observations)
                local_findings.extend(check_res.findings)
            except Exception:
                _status = "error"
                local_findings.append(
                    Finding(
                        id=f"{scan_id}-{chk_name}-check-error",
                        run_id=scan_id,
                        check=chk_name,
                        status=FindingStatus.error,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Check '{chk_name}' encountered an unexpected internal error during execution",
                        verification_predicate="check_completed == True",
                        observation_ids=[],
                        reason_code="check_internal_error",
                        timestamp=get_time().isoformat(),
                        rule_id="check_internal_error",
                        target_origin=target.origin,
                        target_url=origin_url if is_origin_scoped else None,
                        stable_key=chk_name,
                    )
                )
            _seq += 1
            _emit({"event": "check", "target": raw_url, "check": chk_name,
                   "phase": phase_for_check(chk_name).value,
                   "status": _status, "seq": _seq,
                   "planned": len(target_checks)})

        return _outcome()

    def _rerun_timing_check(f: Finding) -> bool:
        """Serially re-run the owning check for one timing-confirmed finding.

        Called only after the worker pool has drained, so the re-run is
        effectively concurrency-1: no competing targets, no shared-bucket
        contention. Returns True only when the same stable_key confirms again.
        """
        if not f.target_url:
            return True  # cannot locate the endpoint; do not silently downgrade
        try:
            parsed = urllib.parse.urlsplit(f.target_url)
            host = normalize_hostname(parsed.hostname or "")
            target = Target(
                scheme=parsed.scheme or "https",
                hostname=host,
                port=parsed.port or 443,
                path=parsed.path or "/",
                query=parsed.query or "",
            )
            response = (
                None
                if f.check == "request_smuggling"
                else transport.request("GET", target)
            )
        except Exception:
            return False  # target unhealthy during re-verify: cannot stand
        ctx = CheckContext(
            run_id=scan_id,
            target=target,
            response=response,
            config=config,
            transport=transport,
            resolver=getattr(transport, "resolver", None),
            soft_404_cache=soft_404_cache,
            now=get_time,
        )
        try:
            if f.check == "cmdi":
                from challenger.checks.cmdi import CommandInjectionCheck
                res = CommandInjectionCheck().run(ctx)
            elif f.check == "sqli":
                from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
                res = SQLiErrorBasedCheck().run(ctx)
            elif f.check == "request_smuggling":
                from challenger.checks.request_smuggling import RequestSmugglingCheck
                res = RequestSmugglingCheck().run(ctx)
            else:
                return True
        except Exception:
            return False
        if f.check == "request_smuggling":
            return any(
                rf.status == FindingStatus.candidate
                and rf.rule_id == f.rule_id
                and rf.stable_key == f.stable_key
                and rf.reason_code == "desync_timing_differential"
                for rf in res.findings
            )
        return any(
            rf.status == FindingStatus.confirmed
            and rf.rule_id == f.rule_id
            and rf.stable_key == f.stable_key
            for rf in res.findings
        )

    def _reverify_timing_confirmations(items: list[Finding]) -> list[Finding]:
        """Serial timing re-verification pass after pool completion.

        - Downgrades parallel-run cmdi/sqli timing confirmations that do not
          reproduce at concurrency 1 (load noise).
        - Promotes request_smuggling timing candidates ONLY if serial
          re-verification reproduces the desync differential cleanly; otherwise
          downgrades them to rejected.
        - Caps serial re-runs per (check, rule_id) at 8 distinct targets so
          rate-limiter/CDN contention across large crawls cannot hang the scan.
        """
        vcfg = getattr(config, "verification", None)
        if not getattr(vcfg, "timing_reverify_enabled", False):
            return items
        _max_reverify_per_rule = 8
        eligible_keys: set[tuple] = set()
        for f in items:
            is_smuggling = (
                f.check == "request_smuggling"
                and f.status == FindingStatus.candidate
                and f.rule_id in _TIMING_REVERIFY_RULES
                and f.reason_code == "desync_timing_differential"
            )
            is_parallel_timing = (
                max_workers > 1
                and f.status == FindingStatus.confirmed
                and f.rule_id in _TIMING_REVERIFY_RULES
                and f.check in _TIMING_REVERIFY_CHECKS
            )
            if is_smuggling or is_parallel_timing:
                eligible_keys.add((f.check, f.rule_id, f.stable_key, f.target_url))
        if eligible_keys:
            _emit({"event": "stage", "stage": "timing_reverify", "candidates": len(eligible_keys)})

        result: list[Finding] = []
        cache: dict[tuple, bool | None] = {}
        attempts_by_rule: dict[tuple[str, str], int] = {}
        reproduced_by_rule: dict[tuple[str, str], bool] = {}

        def _check_reproduced(f: Finding) -> bool | None:
            key = (f.check, f.rule_id, f.stable_key, f.target_url)
            if key in cache:
                return cache[key]
            rule_pair = (f.check, str(f.rule_id or ""))
            attempts = attempts_by_rule.get(rule_pair, 0)
            if attempts < _max_reverify_per_rule:
                attempts_by_rule[rule_pair] = attempts + 1
                _emit({"event": "stage", "stage": "timing_reverify_probe", "check": f.check, "target": f.target_url})
                ok = _rerun_timing_check(f)
                cache[key] = ok
                if ok:
                    reproduced_by_rule[rule_pair] = True
                return ok
            # Budget exhausted for this (check, rule_id): if every prior probe failed,
            # treat remaining triggers on this scan as load noise; otherwise mark inconclusive.
            if not reproduced_by_rule.get(rule_pair, False):
                cache[key] = False
                return False
            cache[key] = None
            return None

        for f in items:
            if (
                f.check == "request_smuggling"
                and f.status == FindingStatus.candidate
                and f.rule_id in _TIMING_REVERIFY_RULES
                and f.reason_code == "desync_timing_differential"
            ):
                reproduced = _check_reproduced(f)
                if reproduced is True:
                    f = f.transition(
                        FindingStatus.confirmed,
                        severity="high",
                        confidence=Confidence.high,
                        rationale=(
                            f.rationale
                            + " CONFIRMED by serial timing re-verification: "
                            "the differential reproduced consistently at concurrency 1."
                        ),
                        reason_code="desync_timing_differential",
                        timestamp=get_time().isoformat(),
                    )
                elif reproduced is False:
                    f = f.transition(
                        FindingStatus.rejected,
                        severity=None,
                        rationale=(
                            f.rationale
                            + " DOWNGRADED by timing re-verification: the serial "
                            "re-run (concurrency 1) did not reproduce the delay, "
                            "so the differential was not reproducible."
                        ),
                        reason_code=f"{f.reason_code or 'timing'}_reverify_failed",
                        timestamp=get_time().isoformat(),
                    )
            elif (
                max_workers > 1
                and f.status == FindingStatus.confirmed
                and f.rule_id in _TIMING_REVERIFY_RULES
                and f.check in _TIMING_REVERIFY_CHECKS
            ):
                reproduced = _check_reproduced(f)
                if reproduced is False:
                    f = f.transition(
                        FindingStatus.rejected,
                        severity=None,
                        rationale=(
                            f.rationale
                            + " DOWNGRADED by timing re-verification: the serial "
                            "re-run (concurrency 1) did not reproduce the delay, "
                            "so the parallel-run differential was load noise."
                        ),
                        reason_code=f"{f.reason_code or 'timing'}_reverify_failed",
                        timestamp=get_time().isoformat(),
                    )
                elif reproduced is None:
                    f = f.transition(
                        FindingStatus.inconclusive,
                        severity=None,
                        rationale=(
                            f.rationale
                            + " Marked INCONCLUSIVE: serial timing re-verification cap reached."
                        ),
                        reason_code="timing_reverify_budget_exceeded",
                        timestamp=get_time().isoformat(),
                    )
                else:
                    f = f.model_copy(
                        update={
                            "rationale": (
                                f.rationale
                                + " CONFIRMED by serial timing re-verification: "
                                "reproduced consistently at concurrency 1."
                            )
                        }
                    )
            result.append(f)
        return result

    max_workers = max(1, min(int(getattr(config.limits, "max_concurrent_targets", 1) or 1), 64))
    if max_workers <= 1 or len(targets_to_scan) <= 1:
        outcomes = [_scan_one_target(i, u) for i, u in enumerate(targets_to_scan)]
    else:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="challenger") as pool:
            futures = [pool.submit(_scan_one_target, i, u) for i, u in enumerate(targets_to_scan)]
            # result() in submission order: the first failing target raises
            # here, exactly as the serial loop would abort on it.
            outcomes = [f.result() for f in futures]

    # Merge per-target results in target order, replaying kill-chain
    # bookkeeping so phase accounting matches the serial scan.
    # Disambiguate colliding observation IDs when evidence differs across
    # targets so SQLite primary-key persistence never fails.
    seen_obs_evidence: dict[str, str] = {}
    used_obs_ids: set[str] = set()

    def _merge_batch(obs_items: list[Observation], find_items: list[Finding], suffix_base: int) -> None:
        obs_remap: dict[str, str] = {}
        for o in obs_items:
            ev_sig = json.dumps(o.evidence, sort_keys=True, default=str)
            if o.id in used_obs_ids and seen_obs_evidence.get(o.id) != ev_sig:
                orig_id = o.id
                suffix_n = suffix_base
                candidate_id = f"{orig_id}~{suffix_n}"
                while candidate_id in used_obs_ids:
                    suffix_n += 1
                    candidate_id = f"{orig_id}~{suffix_n}"
                o.id = candidate_id
                obs_remap[orig_id] = candidate_id
            used_obs_ids.add(o.id)
            seen_obs_evidence.setdefault(o.id, ev_sig)
            observations.append(o)

        for f in find_items:
            if obs_remap and f.observation_ids:
                f.observation_ids = [obs_remap.get(oid, oid) for oid in f.observation_ids]
            findings.append(f)

    for tidx, outcome in enumerate(outcomes):
        targets_scanned.append(outcome["raw_url"])
        _merge_batch(outcome["observations"], outcome["findings"], tidx)

        policy_blocks.extend(outcome["policy_blocks"])
        for _chk_name in outcome["checks_run"]:
            record_check_run(_chk_name)
        for _chk_name in outcome["checks_skipped"]:
            record_check_skip(_chk_name)

    # Run passive JS bundle inspection (secrets_scan + js_dependency_scan) on
    # same-origin crawled JS bodies WITHOUT adding .js URLs to targets_to_scan.
    if crawled_js_bundles:
        _emit({"event": "stage", "stage": "post_pool_js_scan", "bundles": len(crawled_js_bundles)})
        js_bundle_checks: list[tuple[str, Any]] = []
        if getattr(config.checks, "secrets", None) and config.checks.secrets.enabled:
            from challenger.secrets.engine import SecretsScanCheck
            js_bundle_checks.append(("secrets_scan", SecretsScanCheck()))
        if getattr(config.checks, "js_dependency_scan", None) and config.checks.js_dependency_scan.enabled:
            from challenger.checks.js_dependency_scan import JSDependencyScanCheck
            js_bundle_checks.append(("js_dependency_scan", JSDependencyScanCheck()))

        for chk_name, chk in js_bundle_checks:
            if not is_phase_allowed(chk_name, max_phase):
                record_check_skip(chk_name)
                continue
            record_check_run(chk_name)
            for bidx, bundle in enumerate(crawled_js_bundles):
                bctx = CheckContext(
                    run_id=scan_id,
                    target=bundle.target,
                    response=bundle.response,
                    config=config,
                    transport=None,
                    resolver=getattr(transport, "resolver", None),
                    soft_404_cache=soft_404_cache,
                    now=get_time,
                )
                try:
                    bres = chk.run(bctx)
                except Exception:
                    continue
                for o in bres.observations:
                    if o.target_url is None:
                        o.target_url = bundle.url
                for f in bres.findings:
                    if f.target_url is None:
                        f.target_url = bundle.url
                    if f.auth_context is None:
                        f.auth_context = _resolve_auth_context(config, f, active_origins=active_origins)
                _merge_batch(bres.observations, bres.findings, len(outcomes) + bidx)

    # Serial re-verification of parallel-run timing confirmations (runs after
    # the pool drained = concurrency 1). Non-reproducing differentials are
    # downgraded to rejected before dedupe/reporting.
    findings = _reverify_timing_confirmations(findings)
    _emit({"event": "stage", "stage": "finalizing_report", "findings_pre_dedupe": len(findings)})

    finished_at = get_time().isoformat()

    # Dedupe repeated findings. When the crawler expands many URLs onto one
    # origin, per-target checks re-report the same logical issue once per URL
    # (the dicompute scan produced ~95 copies of each finding). Collapse by
    # semantic identity — fingerprint (check|rule|origin|reason|stable_key)
    # plus status — so one logical issue appears exactly once. Confirmed
    # findings additionally key on evidence locators (probed URL/path) so
    # genuinely distinct affected endpoints stay separate records. Divergent
    # outcomes (confirmed vs rejected) are never merged.
    obs_by_id = {o.id: o for o in observations}
    _LOCATOR_KEYS = ("url", "final_url", "path", "target", "file", "location")

    def _finding_dedupe_key(f: Finding) -> tuple:
        base = (finding_fingerprint(f), f.status.value)
        if f.status is not FindingStatus.confirmed:
            return base
        locators: set[str] = set()
        for oid in f.observation_ids:
            obs = obs_by_id.get(oid)
            if obs is None:
                continue
            for k, v in obs.evidence.items():
                if k in _LOCATOR_KEYS and isinstance(v, str):
                    locators.add(f"{k}={v}")
        return base + (tuple(sorted(locators)),)

    pre_dedupe_findings = findings
    seen_keys: set[tuple] = set()
    findings = []
    for f in pre_dedupe_findings:
        key = _finding_dedupe_key(f)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        findings.append(f)

    # Ensure surviving findings have globally unique IDs across multi-target
    # runs (e.g. same rule_id with divergent status or different locators).
    used_finding_ids: set[str] = set()
    for fidx, f in enumerate(findings):
        if f.id in used_finding_ids:
            orig_fid = f.id
            suffix_n = fidx
            candidate_fid = f"{orig_fid}~{suffix_n}"
            while candidate_fid in used_finding_ids:
                suffix_n += 1
                candidate_fid = f"{orig_fid}~{suffix_n}"
            f.id = candidate_fid
        used_finding_ids.add(f.id)

    # Drop observations that exclusively backed dropped duplicate findings;
    # observations referenced by surviving findings or by no finding at all
    # (standalone summaries) are kept. Byte-identical observations are then
    # collapsed as before.
    surviving_obs_ids = {oid for f in findings for oid in f.observation_ids}
    dropped_only_obs_ids = {
        oid for f in pre_dedupe_findings for oid in f.observation_ids
    } - surviving_obs_ids

    seen_obs: set[tuple] = set()
    seen_unique_obs_ids: set[str] = set()
    unique_observations: list[Observation] = []
    for o in observations:
        if o.id in dropped_only_obs_ids:
            continue
        key = (o.id, json.dumps(o.evidence, sort_keys=True, default=str))
        if key in seen_obs or o.id in seen_unique_obs_ids:
            continue
        seen_obs.add(key)
        seen_unique_obs_ids.add(o.id)
        unique_observations.append(o)
    observations = unique_observations

    # Task J2: Generate local clickjacking PoC artifact if frame_protection is confirmed missing
    has_frame_vuln = any(
        f.rule_id == "frame_protection" and f.status == FindingStatus.confirmed
        for f in findings
    )
    if has_frame_vuln and targets_scanned:
        try:
            from challenger.checks.clickjacking_poc import generate_clickjacking_poc
            storage_dir = Path(config.storage.directory)
            poc_path = generate_clickjacking_poc(targets_scanned[0], storage_dir, scan_id)
            poc_obs_id = f"{scan_id}-obs-clickjacking-poc"
            observations.append(
                Observation(
                    id=poc_obs_id,
                    run_id=scan_id,
                    check="headers",
                    kind="clickjacking_poc_generated",
                    timestamp=get_time().isoformat(),
                    evidence={
                        "target_url": targets_scanned[0],
                        "poc_file": poc_path.name,
                        "poc_absolute_path": str(poc_path.resolve()),
                        "note": "Local static HTML demonstration artifact generated. Never hosted or served.",
                    },
                    body_truncated=False,
                    target_url=targets_scanned[0],
                )
            )
            for f in findings:
                if f.rule_id == "frame_protection" and f.status == FindingStatus.confirmed:
                    if poc_obs_id not in f.observation_ids:
                        f.observation_ids.append(poc_obs_id)
        except Exception:
            pass

    # Collect audit events from transport
    audit_events = list(transport.audit_log.events)

    status_values = ("confirmed", "candidate", "rejected", "inconclusive", "error")
    for phase_data in kill_chain_phases.values():
        phase_data["findings"] = {status: 0 for status in status_values}
    for finding in findings:
        phase_value = (
            finding.kill_chain_phase.value
            if finding.kill_chain_phase is not None
            else phase_for_check(finding.check).value
        )
        status_value = finding.status.value if isinstance(finding.status, FindingStatus) else str(finding.status)
        if phase_value in kill_chain_phases and status_value in kill_chain_phases[phase_value]["findings"]:
            kill_chain_phases[phase_value]["findings"][status_value] += 1

    kill_chain_summary = {
        "max_phase": max_phase.value,
        "out_of_scope_phases": list(OUT_OF_SCOPE_PHASES),
        "execution_order": execution_order,
        "phases": kill_chain_phases,
    }

    # Build safe config summary (NO secrets, NO tokens)
    executed_checks = sorted(execution_order)
    skipped_checks = sorted(
        {
            chk_name
            for phase_data in kill_chain_phases.values()
            for chk_name in phase_data.get("checks_skipped", [])
        }
    )
    from challenger.check_coverage import build_check_coverage

    check_coverage = build_check_coverage(
        config,
        executed_checks=executed_checks,
        skipped_checks=skipped_checks,
        findings=findings,
        observations=observations,
        targets_scanned=targets_scanned,
    )
    # Cross-process rate-ceiling health: a limiter that silently stopped
    # working must be as visible as partial check coverage or crawler warnings.
    rate_limiter = getattr(transport, "rate_limiter", None)
    rate_ceiling_health: dict | None = None
    if rate_limiter is not None and hasattr(rate_limiter, "shared_health"):
        try:
            rate_ceiling_health = rate_limiter.shared_health()
        except Exception:
            rate_ceiling_health = None
    if rate_ceiling_health and rate_ceiling_health.get("degraded"):
        crawl_warnings.append(
            {
                "url": rate_ceiling_health.get("db_path") or "rate_limits.sqlite3",
                "error_class": "RateCeilingDegraded",
                "stage": "rate_limit",
                "message": (
                    "Cross-process rate ceiling DEGRADED to per-process limiting "
                    f"after {rate_ceiling_health.get('failure_count')} SQLite failure(s): "
                    f"{rate_ceiling_health.get('last_error')}. Combined req/s across "
                    "concurrent Itadori processes was NOT enforced for part of this scan."
                ),
            }
        )

    config_summary = {
        "storage_directory": str(config.storage.directory),
        "timeout_seconds": config.limits.timeout_seconds,
        "max_response_bytes": config.limits.max_response_bytes,
        "requests_per_second": config.limits.requests_per_second,
        "allowed_hosts": list(config.scope.allowed_hosts),
        "severity_threshold": config.reporting.severity_threshold,
        "kill_chain_max_phase": max_phase.value,
        "enabled_checks": executed_checks,
        "checks_enabled": len(executed_checks),
        "check_coverage": check_coverage,
        "warnings": crawl_warnings,
    }
    if rate_ceiling_health is not None:
        config_summary["rate_ceiling"] = rate_ceiling_health

    trust_source = "custom" if transport.ssl_context_factory else "system"

    # Attack-path chaining: combine confirmed findings into demonstrated
    # multi-step kill-chain narratives. Never breaks the scan on failure.
    try:
        from challenger.analysis.chains import build_attack_chains

        kill_chain_summary["attack_chains"] = build_attack_chains(
            findings, observations
        )
    except Exception:
        kill_chain_summary.setdefault("attack_chains", [])

    # Parse any remaining OpenAPI/Swagger documents discovered during active
    # scans (e.g. sensitive_paths) without making any extra requests.
    _ingest_openapi_docs(openapi_docs, scan_attack_surface, seen_openapi_urls)

    # Final safety pass: strip all active session credentials/passwords before persistence/rendering.
    _scrub_report_secrets(
        observations,
        findings,
        policy_blocks,
        crawl_warnings,
        session_registry.active_secrets(),
    )

    attack_surface_payload = {
        "endpoints": [e.to_dict() for e in scan_attack_surface.endpoints],
        "summary": scan_attack_surface.summary(),
    }

    report = ScanReport(
        run_id=scan_id,
        started_at=started_at,
        finished_at=finished_at,
        tool_version="0.1.0",
        trust_source=trust_source,
        targets_scanned=targets_scanned,
        observations=observations,
        findings=findings,
        unsupported_checks=unsupported_checks,
        policy_blocks=policy_blocks,
        audit_events=audit_events,
        limitations=list(MANDATORY_LIMITATIONS),
        config_summary=config_summary,
        kill_chain=kill_chain_summary,
        attack_surface=attack_surface_payload,
    )

    # Threat-intel enrichment (opt-in). Never breaks the scan: failures are
    # recorded as report notes/limitations instead.
    intel_cfg = getattr(config, "intel", None)
    if intel_cfg is not None and intel_cfg.enabled:
        try:
            import os

            from challenger.intel.enrich import Enricher, promote_tech_exposures_to_findings

            enricher = Enricher(
                cache_dir=Path(intel_cfg.cache_dir),
                cache_ttl_hours=intel_cfg.cache_ttl_hours,
                offline=intel_cfg.offline,
                api_key=os.environ.get(intel_cfg.nvd_api_key_env) or None,
                max_results_per_query=intel_cfg.max_results_per_query,
                request_interval_seconds=intel_cfg.request_interval_seconds,
            )
            intel_report = enricher.run(report)
            report.enrichment = intel_report.model_dump()
            candidate_findings = promote_tech_exposures_to_findings(report, intel_report)
            if candidate_findings:
                report.findings.extend(candidate_findings)
                recon_counts = (
                    report.kill_chain.get("phases", {})
                    .get("reconnaissance", {})
                    .get("findings")
                )
                if isinstance(recon_counts, dict):
                    recon_counts["candidate"] = recon_counts.get("candidate", 0) + len(candidate_findings)
        except Exception as exc:
            report.limitations.append(
                f"Threat-intel enrichment failed: {type(exc).__name__}"
            )

    _emit({"event": "finished", "run_id": scan_id,
           "findings": len(report.findings), "finished_at": finished_at})
    return report
