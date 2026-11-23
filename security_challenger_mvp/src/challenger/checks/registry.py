"""Central lazy registry mapping check names to their implementing classes.

The CLI ``verify`` command (fix re-verification) dispatches through this
registry so ANY check that produced a finding can be re-run by name, instead
of a hardcoded per-check branch list. Imports are lazy so CLI startup stays
fast and optional heavy dependencies are only loaded when the check is
actually requested.
"""

from importlib import import_module
from typing import Any

# check name -> (module path, class name, ChecksConfig attribute name)
_REGISTRY: dict[str, tuple[str, str, str]] = {
    # Reconnaissance
    "fingerprint_tech": ("challenger.checks.fingerprint_tech", "FingerprintTechCheck", "fingerprint_tech"),
    "waf_fingerprint": ("challenger.checks.waf_fingerprint", "WAFFingerprintCheck", "waf_fingerprint"),
    "js_dependency_scan": ("challenger.checks.js_dependency_scan", "JSDependencyScanCheck", "js_dependency_scan"),
    "dns_email_security": ("challenger.checks.dns_email_security", "DNSEmailSecurityCheck", "dns_email_security"),
    "subdomain_takeover": ("challenger.checks.subdomain_takeover", "SubdomainTakeoverCheck", "subdomain_takeover"),
    "tls_certificate": ("challenger.checks.tls_cert", "TLSCertCheck", "tls_certificate"),
    "sensitive_paths": ("challenger.checks.sensitive_paths", "SensitivePathsCheck", "sensitive_paths"),
    "http_methods": ("challenger.checks.http_methods", "HTTPMethodsCheck", "http_methods"),
    "jwt_analysis": ("challenger.checks.jwt_analysis", "JWTAnalysisCheck", "jwt_analysis"),
    "secrets_scan": ("challenger.secrets.engine", "SecretsScanCheck", "secrets"),
    "prober_enrichment": ("challenger.prober.engine", "ProberEnrichmentCheck", "prober"),
    "dependency_audit": ("challenger.checks.dependency_audit", "DependencyAuditCheck", "dependency_audit"),
    "port_scan": ("challenger.checks.port_scan", "PortScanCheck", "port_scan"),
    "cloud_config": ("challenger.checks.cloud_config", "CloudConfigCheck", "cloud_config"),
    # Delivery
    "headers": ("challenger.checks.headers", "HeadersCheck", "headers"),
    "cookies": ("challenger.checks.cookies", "CookiesCheck", "cookies"),
    "cors": ("challenger.checks.cors", "CorsCheck", "cors"),
    "open_redirect": ("challenger.checks.open_redirect", "OpenRedirectCheck", "open_redirect"),
    "graphql_introspection": ("challenger.checks.graphql_introspection", "GraphQLIntrospectionCheck", "graphql_introspection"),
    "cache_poisoning_headers": ("challenger.checks.cache_poisoning_headers", "CachePoisoningHeadersCheck", "cache_poisoning_headers"),
    "rule_engine": ("challenger.rules.engine", "RuleEngineCheck", "rule_engine"),
    "host_header_injection": ("challenger.checks.host_header_injection", "HostHeaderInjectionCheck", "host_header_injection"),
    "csrf": ("challenger.checks.csrf", "CSRFCheck", "csrf"),
    "session_security": ("challenger.checks.session_security", "SessionSecurityCheck", "session_security"),
    # Exploitation confirmation
    "xss": ("challenger.checks.xss_reflected", "XSSReflectedCheck", "xss"),
    "sqli": ("challenger.checks.sqli_error_based", "SQLiErrorBasedCheck", "sqli"),
    "ssrf": ("challenger.checks.ssrf", "SSRFCheck", "ssrf"),
    "ssti": ("challenger.checks.ssti", "SSTICheck", "ssti"),
    "lfi": ("challenger.checks.lfi", "LFICheck", "lfi"),
    "crlf_injection": ("challenger.checks.crlf_injection", "CRLFInjectionCheck", "crlf_injection"),
    "jwt_security": ("challenger.checks.jwt_security", "JWTSecurityCheck", "jwt_security"),
    "nosqli": ("challenger.checks.nosqli", "NoSQLiCheck", "nosqli"),
    "xxe": ("challenger.checks.xxe", "XXECheck", "xxe"),
    "cmdi": ("challenger.checks.cmdi", "CommandInjectionCheck", "cmdi"),
    "xpath_injection": ("challenger.checks.xpath_injection", "XPathInjectionCheck", "xpath_injection"),
    "idor": ("challenger.checks.idor", "IDORCheck", "idor"),
    "websocket_injection": ("challenger.checks.websocket_injection", "WebSocketInjectionCheck", "websocket_injection"),
    "grpc_security": ("challenger.checks.grpc_security", "GRPCSecurityCheck", "grpc_security"),
    "iast_correlation": ("challenger.checks.iast_correlation", "IASTCorrelationCheck", "iast_correlation"),
    "request_smuggling": ("challenger.checks.request_smuggling", "RequestSmugglingCheck", "request_smuggling"),
    "race_condition": ("challenger.checks.race_condition", "RaceConditionCheck", "race_condition"),
    "cache_deception": ("challenger.checks.cache_deception", "CacheDeceptionCheck", "cache_deception"),
    "reset_poisoning": ("challenger.checks.reset_poisoning", "ResetPoisoningCheck", "reset_poisoning"),
    "dom_xss": ("challenger.checks.dom_xss", "DOMXSSCheck", "dom_xss"),
    "multi_account_idor": ("challenger.checks.multi_account_idor", "MultiAccountIDORCheck", "multi_account_idor"),
    "llm_security": ("challenger.checks.llm_security", "LLMSecurityCheck", "llm_security"),
}


def available_checks() -> list[str]:
    """Return the sorted list of check names the registry can dispatch."""
    return sorted(_REGISTRY)


def load_check_class(name: str) -> type | None:
    """Lazily import and return the check class for ``name``, or None."""
    entry = _REGISTRY.get(name)
    if entry is None:
        return None
    module_path, class_name, _ = entry
    module = import_module(module_path)
    return getattr(module, class_name)


def config_attr_for(name: str) -> str | None:
    """Return the ChecksConfig attribute that gates ``name``, or None."""
    entry = _REGISTRY.get(name)
    if entry is None:
        return None
    return entry[2]
