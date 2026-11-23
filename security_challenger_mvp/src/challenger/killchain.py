"""Kill-chain phase model for scan orchestration.

The scanner intentionally supports only the phases needed for authorized proof-driven
assessment: reconnaissance, weaponization (payload/probe preparation), delivery, and
exploitation confirmation. Later real-world intrusion phases are explicitly out of
scope and are recorded as hard-stop boundaries in reports.
"""

from enum import Enum
from typing import Any


class KillChainPhase(str, Enum):
    reconnaissance = "reconnaissance"
    weaponization = "weaponization"
    delivery = "delivery"
    exploitation_confirmation = "exploitation_confirmation"


PHASE_ORDER: tuple[KillChainPhase, ...] = (
    KillChainPhase.reconnaissance,
    KillChainPhase.weaponization,
    KillChainPhase.delivery,
    KillChainPhase.exploitation_confirmation,
)

OUT_OF_SCOPE_PHASES: tuple[str, ...] = (
    "installation",
    "command_and_control",
    "actions_on_objectives",
)

# Check-name -> phase mapping. The mapping is deliberately centralized so runner,
# models, reports, and storage all agree on the same kill-chain story.
CHECK_PHASES: dict[str, KillChainPhase] = {
    # Reconnaissance: target/surface learning, no exploit confirmation.
    "fingerprint_tech": KillChainPhase.reconnaissance,
    "waf_fingerprint": KillChainPhase.reconnaissance,
    "js_dependency_scan": KillChainPhase.reconnaissance,
    "dns_email_security": KillChainPhase.reconnaissance,
    "subdomain_takeover": KillChainPhase.reconnaissance,
    "dependency_audit": KillChainPhase.reconnaissance,
    "tls_certificate": KillChainPhase.reconnaissance,
    "port_scan": KillChainPhase.reconnaissance,
    "sensitive_paths": KillChainPhase.reconnaissance,
    "http_methods": KillChainPhase.reconnaissance,
    "jwt_analysis": KillChainPhase.reconnaissance,
    "crawler": KillChainPhase.reconnaissance,
    "secrets_scan": KillChainPhase.reconnaissance,
    "prober_enrichment": KillChainPhase.reconnaissance,
    # Delivery: bounded probes that test configuration and reflection behavior.
    "headers": KillChainPhase.delivery,
    "cookies": KillChainPhase.delivery,
    "cors": KillChainPhase.delivery,
    "open_redirect": KillChainPhase.delivery,
    "graphql_introspection": KillChainPhase.delivery,
    "cache_poisoning_headers": KillChainPhase.delivery,
    "cache_deception": KillChainPhase.delivery,
    "reset_poisoning": KillChainPhase.delivery,
    "transport": KillChainPhase.delivery,
    "runner": KillChainPhase.delivery,
    "rule_engine": KillChainPhase.delivery,
    "host_header_injection": KillChainPhase.delivery,
    "csrf": KillChainPhase.delivery,
    "session_security": KillChainPhase.delivery,
    "grpc_security": KillChainPhase.delivery,
    # Exploitation confirmation: controlled proof that a weakness is real.
    "xss": KillChainPhase.exploitation_confirmation,
    "sqli": KillChainPhase.exploitation_confirmation,
    "ssrf": KillChainPhase.exploitation_confirmation,
    "ssti": KillChainPhase.exploitation_confirmation,
    "lfi": KillChainPhase.exploitation_confirmation,
    "crlf_injection": KillChainPhase.exploitation_confirmation,
    "jwt_security": KillChainPhase.exploitation_confirmation,
    "nosqli": KillChainPhase.exploitation_confirmation,
    "xxe": KillChainPhase.exploitation_confirmation,
    "cmdi": KillChainPhase.exploitation_confirmation,
    "xpath_injection": KillChainPhase.exploitation_confirmation,
    "idor": KillChainPhase.exploitation_confirmation,
    "multi_account_idor": KillChainPhase.exploitation_confirmation,
    "cloud_config": KillChainPhase.exploitation_confirmation,
    "llm_security": KillChainPhase.exploitation_confirmation,
    "websocket_injection": KillChainPhase.exploitation_confirmation,
    "iast_correlation": KillChainPhase.exploitation_confirmation,
    "request_smuggling": KillChainPhase.exploitation_confirmation,
    "race_condition": KillChainPhase.exploitation_confirmation,
    "dom_xss": KillChainPhase.exploitation_confirmation,
}


def phase_for_check(check_name: str) -> KillChainPhase:
    """Return the kill-chain phase for a check.

    Unknown/custom plugin checks default to delivery: they are active enough that
    they must not be silently treated as passive reconnaissance, but they are not
    automatically trusted as exploitation proof either.
    """

    return CHECK_PHASES.get(check_name, KillChainPhase.delivery)


def phase_index(phase: KillChainPhase) -> int:
    return PHASE_ORDER.index(phase)


def phase_sort_key(check_name: str) -> tuple[int, str]:
    phase = phase_for_check(check_name)
    return (phase_index(phase), check_name)


def is_phase_allowed(check_name: str, max_phase: KillChainPhase) -> bool:
    return phase_index(phase_for_check(check_name)) <= phase_index(max_phase)


def parse_kill_chain_phase(value: str) -> KillChainPhase:
    normalized = value.strip().lower().replace("-", "_")
    try:
        return KillChainPhase(normalized)
    except ValueError as exc:
        supported = ", ".join(p.value for p in PHASE_ORDER)
        raise ValueError(f"Unsupported kill chain phase '{value}'. Supported phases: {supported}") from exc


def empty_phase_summary() -> dict[str, dict[str, Any]]:
    return {
        phase.value: {"checks_run": [], "checks_skipped": []}
        for phase in PHASE_ORDER
    }
