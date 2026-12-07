"""Attack-path chaining: combine confirmed findings into demonstrated kill chains.

Single findings understate risk. A reflected XSS is "medium"; that same XSS
plus a weak session id is "attacker reads your users' accounts." This module
walks the scan's CONFIRMED findings and fires chain rules — named multi-step
attack narratives where every step is backed by a real finding id from this
run, never by speculation.

A chain only fires when ALL its required ingredients are confirmed findings;
partial matches are dropped silently (no noise). Chains attach to the
report's kill_chain section as data — report renderers and consumers can
display the narrative with its evidence trail.
"""

from __future__ import annotations

from typing import Any

from challenger.models import Finding, FindingStatus, Observation

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


_API_DOC_RULES = frozenset({
    "openapi-json-exposure",
    "swagger-json-exposure",
    "openapi-yaml-exposure",
    "swagger-ui-exposure",
    "redoc-ui-exposure",
})
_API_DOC_PATHS = ("swagger.json", "openapi.json", "api-docs", "openapi.yaml", "swagger.yaml")

_ADMIN_PANEL_RULES = frozenset({
    "admin-login-panel",
    "grafana-panel",
    "kibana-panel",
    "jenkins-panel",
    "phpmyadmin-panel",
    "adminer-panel",
    "prometheus-ui-panel",
    "werkzeug-console-exposure",
})

_DIRECTORY_LISTING_RULES = frozenset({
    "directory-listing-ftp-uploads",
    "directory-listing-webroot",
    "directory_listing_exposed",
})

_BACKUP_RULES = frozenset({
    "zip-backup-exposure",
    "gzip-tarball-backup-exposure",
    "sqlite-db-exposure",
    "sql-dump-exposure",
    "php-config-backup-exposure",
    "wp-config-backup-exposure",
})
_BACKUP_EXTS = (".bak", ".old", ".orig", ".sql", ".zip", ".tar", ".gz", ".tgz")

_UNAUTH_SENSITIVE_RULES = frozenset({
    "object_public_without_auth",
    "actuator-endpoint-exposure",
    "spring-actuator-mappings",
    "spring-actuator-beans",
    "spring-actuator-configprops",
    "spring-actuator-threaddump",
    "spring-actuator-heapdump",
    "spring-actuator-prometheus",
    "prometheus-metrics-exposure",
    "go-expvar-vars",
    "go-pprof-exposure",
    "phpinfo-exposure",
    "server-status-exposure",
    "werkzeug-console-exposure",
    "django-debug-exposure",
    "aspnet-trace-elmah-exposure",
    "symfony-profiler-exposure",
    "graphiql-ide-exposure",
    "graphql-playground-exposure",
    "sensitive_path_exposed",
    "idor_bola",
    "sqli_error_based",
    "sqli_boolean_differential",
    "xss_reflected",
    "xss_stored",
    "ssrf_callback",
    "cloud_metadata_ssrf",
    "lfi",
    "ssti",
    "cmdi",
    "nosqli",
})


def _confirmed(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.status == FindingStatus.confirmed]


def _by_rule(findings: list[Finding], rule_ids: tuple[str, ...]) -> list[Finding]:
    return [f for f in findings if f.rule_id in rule_ids]


def _by_check(findings: list[Finding], checks: tuple[str, ...]) -> list[Finding]:
    return [f for f in findings if f.check in checks]


def _same_origin_pair(
    left: list[Finding], right: list[Finding]
) -> tuple[list[Finding], list[Finding]] | None:
    """False-chain guard: pair distinct confirmed findings sharing an origin."""
    matched_left: list[Finding] = []
    matched_right: list[Finding] = []
    for a in left:
        for b in right:
            if a.id == b.id:
                continue
            loc_a = a.target_url or a.stable_key or a.id
            loc_b = b.target_url or b.stable_key or b.id
            if loc_a == loc_b and a.rule_id == b.rule_id:
                continue
            if a.target_origin and b.target_origin and a.target_origin != b.target_origin:
                continue
            if a not in matched_left:
                matched_left.append(a)
            if b not in matched_right:
                matched_right.append(b)
    if matched_left and matched_right:
        return matched_left, matched_right
    return None


def _is_api_doc_finding(f: Finding) -> bool:
    if (f.rule_id or "") in _API_DOC_RULES:
        return True
    if f.check == "sensitive_paths":
        path_hint = (f.target_url or f.stable_key or "").split("?", 1)[0].lower().rstrip("/")
        return path_hint.endswith(_API_DOC_PATHS)
    return False


def _is_unauth_sensitive_endpoint(f: Finding) -> bool:
    if _is_api_doc_finding(f):
        return False
    # False-chain guard: authenticated-only or cross-account findings are not unauthenticated endpoints
    if f.auth_context not in (None, "unauthenticated"):
        return False
    if (f.rule_id or "") in _UNAUTH_SENSITIVE_RULES:
        return True
    sev = (f.severity.value if hasattr(f.severity, "value") else (f.severity or "")).lower()
    return sev in ("high", "critical")


def _is_js_bundle_secret(f: Finding, obs_by_id: dict[str, Observation]) -> bool:
    if f.check != "secrets_scan" and f.rule_id != "secret_detected":
        return False
    # False-chain guard: if URL/observation path is recorded, it must be a JS file (.js), not .env/.conf
    path_hint = (f.target_url or "").split("?", 1)[0].lower()
    if not path_hint:
        for oid in f.observation_ids:
            obs = obs_by_id.get(oid)
            if obs is not None and obs.target_url:
                path_hint = obs.target_url.split("?", 1)[0].lower()
                break
    if path_hint:
        return path_hint.endswith(".js") or ".js" in path_hint.rsplit("/", 1)[-1]
    return True


def _is_backup_finding(f: Finding) -> bool:
    if (f.rule_id or "") in _BACKUP_RULES:
        return True
    if f.check == "sensitive_paths" and f.rule_id == "sensitive_path_exposed":
        path_hint = (f.target_url or f.stable_key or "").split("?", 1)[0].lower().rstrip("/")
        return path_hint.endswith(_BACKUP_EXTS)
    return False


class _Chain:
    def __init__(
        self,
        chain_id: str,
        name: str,
        narrative: str,
        ingredients: dict[str, list[Finding]],
        min_severity: str,
    ) -> None:
        self.chain_id = chain_id
        self.name = name
        self.narrative = narrative
        self.ingredients = ingredients
        self.min_severity = min_severity

    def as_dict(self) -> dict[str, Any]:
        steps = []
        for label, findings in self.ingredients.items():
            steps.append(
                {
                    "step": label,
                    "finding_ids": [f.id for f in findings],
                    "rule_ids": sorted({f.rule_id for f in findings}),
                }
            )
        severities = [
            (f.severity.value if hasattr(f.severity, "value") else f.severity)
            for fs in self.ingredients.values()
            for f in fs
            if f.severity
        ]
        severity = self.min_severity
        for sev in severities:
            if sev in _SEVERITY_ORDER and (
                _SEVERITY_ORDER.index(sev) > _SEVERITY_ORDER.index(severity)
            ):
                severity = sev
        return {
            "chain_id": self.chain_id,
            "name": self.name,
            "severity": severity,
            "narrative": self.narrative,
            "steps": steps,
            "step_count": len(steps),
        }


def build_attack_chains(
    findings: list[Finding],
    observations: list[Observation] | None = None,
) -> list[dict[str, Any]]:
    """Derive demonstrated attack chains from confirmed findings."""
    conf = _confirmed(findings)
    chains: list[_Chain] = []

    xss = _by_rule(conf, ("xss_reflected", "xss_stored")) + _by_check(conf, ("dom_xss",))
    weak_session = _by_rule(conf, ("session_security_weak_id",))
    idor = _by_rule(conf, ("idor_bola", "bola_cross_account"))
    info_leak = _by_rule(
        conf,
        (
            "exposed_dependency_manifest",
            "sensitive_paths_exposure",
            "secret_detected",
            "jwt_information_disclosure",
        ),
    ) + _by_check(conf, ("secrets_scan", "sensitive_paths"))
    ssrf = _by_rule(conf, ("ssrf_callback",))
    cloudmeta = _by_rule(conf, ("cloud_metadata_ssrf",))
    smuggling = _by_rule(conf, ("request_smuggling_desync",))
    cache_poison = _by_check(conf, ("cache_poisoning_headers", "cache_deception"))
    takeover = _by_check(conf, ("subdomain_takeover",))
    open_redirect = _by_check(conf, ("open_redirect",))
    reset_poison = _by_rule(conf, ("reset_poisoning_host_header",))
    jwt_weak = _by_check(conf, ("jwt_security",))
    csrf = _by_check(conf, ("csrf",))

    if xss and weak_session:
        chains.append(_Chain(
            "session_hijack_via_xss",
            "Session Hijacking via XSS + Weak Session IDs",
            "Inject script through the confirmed XSS sink to read the victim's "
            "session identifier; the weak/predictable session id generation "
            "makes stolen or forged sessions trivially usable — full account "
            "impersonation of any user who loads the page.",
            {"xss_execution": xss, "weak_session_ids": weak_session},
            "high",
        ))

    if idor and info_leak:
        chains.append(_Chain(
            "account_takeover_via_idor",
            "Mass Account Access via Information Leak + BOLA",
            "The information exposure supplies valid identifiers (object ids, "
            "dependency/internal structure); the broken object-level "
            "authorization lets the attacker replay those identifiers to read "
            "or modify OTHER users' objects — scaled account access, not a "
            "single record.",
            {"identifier_leak": info_leak, "bola": idor},
            "high",
        ))

    if cloudmeta or (ssrf and cloudmeta):
        ingredients: dict[str, list[Finding]] = {"metadata_ssrf": cloudmeta}
        if ssrf:
            ingredients["ssrf_entry"] = ssrf
        chains.append(_Chain(
            "cloud_takeover_via_ssrf",
            "Cloud Account Compromise via SSRF to Metadata",
            "Server-side request forgery reaches the cloud metadata service; "
            "from there, IAM security credentials are one request deeper. "
            "This is the documented path from 'a URL parameter' to 'keys to "
            "the cloud account'.",
            ingredients,
            "critical",
        ))

    if smuggling and cache_poison:
        chains.append(_Chain(
            "mass_poisoning_via_desync",
            "Mass User Poisoning via Request Smuggling + Cache Weakness",
            "The front/back-end framing disagreement lets an attacker smuggle "
            "a request past the proxy; the cache weakness stores the attacker's "
            "response and serves it to every subsequent visitor — one request "
            "poisons the entire user base.",
            {"desync": smuggling, "cache_weakness": cache_poison},
            "high",
        ))

    if takeover and (xss or open_redirect):
        amplifiers = xss or open_redirect
        chains.append(_Chain(
            "trusted_domain_abuse_via_takeover",
            "Trusted-Domain Abuse via Subdomain Takeover",
            "The dangling subdomain can be claimed by an attacker, serving "
            "content under the organization's trusted domain; combined with "
            "the confirmed client-side weakness, phishing and malware "
            "delivery inherit the domain's reputation and cookies.",
            {"dangling_subdomain": takeover, "client_side_weakness": amplifiers},
            "high",
        ))

    if reset_poison and (weak_session or jwt_weak or csrf):
        amplifiers = weak_session or jwt_weak or csrf
        chains.append(_Chain(
            "account_takeover_via_reset_poisoning",
            "Account Takeover via Password-Reset Poisoning",
            "Reset links are generated from an attacker-controlled host "
            "header; the accompanying authentication weakness turns the "
            "leaked reset token into a durable account takeover rather than "
            "a one-time login.",
            {"reset_poisoning": reset_poison, "auth_weakness": amplifiers},
            "high",
        ))

    obs_by_id = {o.id: o for o in (observations or [])}

    # Chain 7: Exposed API documentation + unauthenticated sensitive endpoint
    # False-chain guard: both must be confirmed on the same origin, distinct
    # endpoints (API doc cannot self-chain), and sensitive endpoint must have
    # unauthenticated access (auth_context None or 'unauthenticated').
    api_docs = [f for f in conf if _is_api_doc_finding(f)]
    unauth_endpoints = [f for f in conf if _is_unauth_sensitive_endpoint(f)]
    api_pair = _same_origin_pair(api_docs, unauth_endpoints)
    if api_pair:
        chains.append(_Chain(
            "api_docs_to_unauthenticated_endpoint",
            "Exposed API Documentation + Unauthenticated Sensitive Endpoint",
            "Public OpenAPI/Swagger documentation reveals full route schemas and "
            "parameters; paired with a confirmed unauthenticated sensitive endpoint "
            "on the same origin, an attacker can directly invoke privileged or "
            "diagnostic operations without credentials.",
            {"exposed_api_docs": api_pair[0], "unauthenticated_endpoint": api_pair[1]},
            "high",
        ))

    # Chain 8: JS-bundle secret + exposed admin panel
    # False-chain guard: secret must be confirmed in a .js bundle (excludes .env
    # or rejected/candidate matches) and admin panel must be confirmed on same origin.
    js_secrets = [f for f in conf if _is_js_bundle_secret(f, obs_by_id)]
    admin_panels = [f for f in conf if (f.rule_id or "") in _ADMIN_PANEL_RULES]
    admin_pair = _same_origin_pair(js_secrets, admin_panels)
    if admin_pair:
        chains.append(_Chain(
            "js_secret_to_admin_panel",
            "JS-Bundle Secret + Exposed Admin Panel",
            "A verified credential/key leaked in a client-side JavaScript bundle "
            "combined with an exposed administrative or console panel on the same "
            "origin provides both an attacker-readable secret and an entry point.",
            {"js_bundle_secret": admin_pair[0], "exposed_admin_panel": admin_pair[1]},
            "high",
        ))

    # Chain 9: Directory listing + exposed backup file
    # False-chain guard: both the directory listing and the backup/archive/dump
    # file must be independently confirmed on the same origin (catch-all SPA
    # rejections yield zero chains).
    dir_listings = [
        f
        for f in conf
        if (f.rule_id or "") in _DIRECTORY_LISTING_RULES
        or f.reason_code == "directory_listing_exposed"
    ]
    backups = [f for f in conf if _is_backup_finding(f)]
    backup_pair = _same_origin_pair(dir_listings, backups)
    if backup_pair:
        chains.append(_Chain(
            "directory_listing_to_backup_exposure",
            "Directory Listing + Exposed Backup File",
            "An open directory listing exposes internal filenames without "
            "guessing; combined with a confirmed exposed backup archive or SQL/"
            "config dump on the same origin, an attacker can enumerate and download "
            "sensitive backups directly.",
            {"directory_listing": backup_pair[0], "exposed_backup": backup_pair[1]},
            "high",
        ))

    return [c.as_dict() for c in chains]
