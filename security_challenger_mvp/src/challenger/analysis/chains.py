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


def _confirmed(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.status == FindingStatus.confirmed]


def _by_rule(findings: list[Finding], rule_ids: tuple[str, ...]) -> list[Finding]:
    return [f for f in findings if f.rule_id in rule_ids]


def _by_check(findings: list[Finding], checks: tuple[str, ...]) -> list[Finding]:
    return [f for f in findings if f.check in checks]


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
            f.severity for fs in self.ingredients.values() for f in fs if f.severity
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

    return [c.as_dict() for c in chains]
