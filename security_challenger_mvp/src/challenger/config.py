
import os
from pathlib import Path
import re
from typing import Any, Literal
import urllib.parse

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from challenger.killchain import KillChainPhase

Severity = Literal["informational", "low", "medium", "high", "critical"]
Scheme = Literal["http", "https"]


def normalize_hostname(value: str) -> str:
    value = value.strip()
    if not value or "://" in value or "/" in value or ":" in value:
        raise ValueError("Expected a DNS hostname, not a URL, IP literal, or zone ID")
    value = value.rstrip(".").lower()
    if not value:
        raise ValueError("Hostname cannot be empty")
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid IDN hostname") from exc
    labels = value.split(".")
    if len(value) > 253 or any(not label or len(label) > 63 for label in labels):
        raise ValueError("Invalid hostname")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthorizationConfig(StrictModel):
    acknowledged: bool = False


class ScopeConfig(StrictModel):
    allowed_hosts: list[str] = Field(min_length=1)
    allowed_schemes: list[Scheme] = ["https"]
    allowed_ports_by_scheme: dict[Scheme, list[int]] = Field(
        default_factory=lambda: {"https": [443], "http": [80]}
    )

    @field_validator("allowed_hosts")
    @classmethod
    def normalize_hosts(cls, values: list[str]) -> list[str]:
        result = [normalize_hostname(v) for v in values]
        if len(result) != len(set(result)):
            raise ValueError("Duplicate hosts after normalization")
        return result

    @model_validator(mode="after")
    def validate_ports(self):
        for scheme in self.allowed_schemes:
            if not self.allowed_ports_by_scheme.get(scheme):
                raise ValueError(f"No ports configured for {scheme}")
        for scheme, ports in self.allowed_ports_by_scheme.items():
            if not ports or any(p < 1 or p > 65535 for p in ports):
                raise ValueError(f"Invalid port for {scheme}")
        return self


class LabConfig(StrictModel):
    enabled: bool = False
    allow_loopback: bool = False
    allowed_hosts: list[str] = []
    allowed_ports_by_scheme: dict[Scheme, list[int]] = Field(
        default_factory=lambda: {"https": [8443], "http": [8080]}
    )

    @field_validator("allowed_hosts")
    @classmethod
    def normalize_hosts(cls, values: list[str]) -> list[str]:
        result = [normalize_hostname(v) for v in values]
        if len(result) != len(set(result)):
            raise ValueError("Duplicate lab hosts after normalization")
        return result

    @model_validator(mode="after")
    def validate_lab(self):
        if self.allow_loopback and not self.enabled:
            raise ValueError("allow_loopback requires lab.enabled=true")
        if self.allow_loopback and not self.allowed_hosts:
            raise ValueError("Loopback lab mode requires explicit lab.allowed_hosts")
        for scheme, ports in self.allowed_ports_by_scheme.items():
            if not ports or any(p < 1 or p > 65535 for p in ports):
                raise ValueError(f"Invalid lab port for {scheme}")
        return self


class LimitsConfig(StrictModel):
    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    connect_timeout_seconds: float = Field(default=5.0, gt=0, le=120)
    max_response_bytes: int = Field(default=1_048_576, gt=0, le=50_000_000)
    max_header_bytes: int = Field(default=65_536, gt=0, le=1_000_000)
    max_redirects: int = Field(default=5, ge=0, le=10)
    requests_per_second: float = Field(default=2.0, gt=0, le=100)
    burst: int = Field(default=3, ge=1, le=100)
    # Combined cross-process req/s ceiling per registrable target host/port,
    # coordinated via SQLite (rate_limits.sqlite3) in the storage directory.
    # Best-effort: SQLite failures degrade to per-process limiting with a
    # visible warning (config_summary.rate_ceiling), never silently.
    # Intentionally disabled in lab mode when storage.database is the default
    # ./data/scans.sqlite3 (localhost fixtures; see PinnedTransport).
    global_requests_per_second: float | None = Field(default=16.0, gt=0, le=100)
    # How many targets may be scanned concurrently. 1 = serial (original
    # behavior). The per-endpoint rate limiter remains the real governor.
    max_concurrent_targets: int = Field(default=1, ge=1, le=64)


class HeaderCheckConfig(StrictModel):
    enabled: bool = True
    accepted_absent: list[str] = []

    @field_validator("accepted_absent")
    @classmethod
    def normalize_header_names(cls, values: list[str]) -> list[str]:
        result = [v.strip().lower() for v in values]
        if any(not v or "\r" in v or "\n" in v for v in result):
            raise ValueError("Invalid accepted_absent header name")
        return result


class ToggleCheckConfig(StrictModel):
    enabled: bool = True


class OpenRedirectCheckConfig(StrictModel):
    enabled: bool = False
    parameters: list[str] = ["next", "url", "redirect", "return", "returnUrl"]


class SSRFCheckConfig(StrictModel):
    enabled: bool = False
    parameters: list[str] = Field(
        default_factory=lambda: ["webhook_url", "image_url", "callback", "url"]
    )
    timeout_seconds: float = 2.0
    callback_host: str = "127.0.0.1"
    # Public OAST mode: when set, probes carry a callback URL on this
    # operator-hosted listener (see `python -m challenger.oob`) and the
    # loopback restriction no longer applies — blind SSRF against remote
    # targets becomes testable. Unset preserves loopback-only behavior.
    oob_public_base_url: str | None = None
    oob_api_key: str | None = None

    @field_validator("callback_host")
    @classmethod
    def validate_callback_host(cls, v: str) -> str:
        if v not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("SSRF callback listener must strictly bind to loopback (127.0.0.1)")
        return v


class XSSCheckConfig(StrictModel):
    enabled: bool = False
    parameters: list[str] = Field(default_factory=list)
    stored_check_enabled: bool = False
    stored_form_endpoint: str | None = None
    stored_readback_url: str | None = None
    stored_param: str = "content"


class SQLiCheckConfig(StrictModel):
    enabled: bool = False
    parameters: list[str] = Field(default_factory=list)
    timing_probe_enabled: bool = False
    boolean_pair_enabled: bool = False
    timing_delay_seconds: float = 2.0

    @field_validator("timing_delay_seconds")
    @classmethod
    def cap_timing_delay(cls, v: float) -> float:
        # Politeness bound: delay payloads must stay short.
        if not (0.5 <= v <= 5.0):
            raise ValueError("timing_delay_seconds must be between 0.5 and 5.0")
        return v


class ParamProbeCheckConfig(StrictModel):
    """Shared config for active parameter-probing injection checks.

    All such checks are DISABLED by default and additionally require
    authorization.acknowledged at run time.
    """

    enabled: bool = False
    parameters: list[str] = Field(default_factory=list)


class IDORConfig(ParamProbeCheckConfig):
    """Numeric object-reference IDOR check with optional credentialed differential."""

    auth_headers: dict[str, str] = Field(default_factory=dict)


class PluginsConfig(StrictModel):
    directory: Path = Path("./plugins")
    enabled_plugins: list[str] = Field(default_factory=list)


class RuleEngineConfig(StrictModel):
    """Native data-driven rule engine (YAML rules, matchers, extractors)."""

    enabled: bool = False
    rule_paths: list[str] = Field(default_factory=list)
    use_builtin: bool = True
    max_rule_requests: int = Field(default=10, ge=1, le=100)
    max_total_requests: int | None = Field(default=None, ge=1, le=5000)
    strict: bool = False
    # Seconds to wait for an out-of-band callback when a rule uses the
    # {{CallbackURL}} marker (blind-vulnerability confirmation).
    oob_wait_seconds: float = Field(default=2.0, ge=0.0, le=30.0)


class SecretsConfig(StrictModel):
    """Native secrets engine: passive secret detection over fetched content."""

    enabled: bool = False
    rule_paths: list[str] = Field(default_factory=list)
    use_builtin: bool = True
    strict: bool = False


class ProberConfig(StrictModel):
    """Native prober enrichment: favicon correlation hash, redirect chains,
    response-time profiling, and CDN/edge detection. Runs once per origin."""

    enabled: bool = False
    favicon: bool = True
    redirect_chain: bool = True
    timing: bool = True
    cdn: bool = True
    tls_probe: bool = True
    timing_samples: int = Field(default=2, ge=0, le=5)


DEFAULT_SENSITIVE_PATHS: list[str] = [
    ".git/config",
    ".git/HEAD",
    ".git/",
    ".env",
    ".env.bak",
    ".DS_Store",
    "wp-config.php.bak",
    ".well-known/security.txt",
    ".htpasswd",
    "config.json.bak",
    "docker-compose.yml",
    ".aws/credentials",
    "metrics",
    "actuator",
    "actuator/env",
    "swagger.json",
    "openapi.json",
    "api-docs",
    "server-status",
    "backup.sql",
    "db.sql",
    "backup.zip",
]


class FingerprintTechConfig(StrictModel):
    """Passive technology fingerprinting. The curated dataset layer adds
    header/cookie/body/script/meta signals on top of the built-in heuristics."""

    enabled: bool = True
    use_builtin_dataset: bool = True
    dataset_paths: list[str] = Field(default_factory=list)


class SensitivePathsConfig(StrictModel):
    enabled: bool = False
    paths: list[str] = Field(default_factory=lambda: list(DEFAULT_SENSITIVE_PATHS))


class HTTPMethodsConfig(StrictModel):
    enabled: bool = False


class WAFFingerprintConfig(StrictModel):
    enabled: bool = True


class JSDependencyScanConfig(StrictModel):
    enabled: bool = False


class DNSEmailSecurityConfig(StrictModel):
    enabled: bool = False


class SubdomainTakeoverConfig(StrictModel):
    enabled: bool = False
    subdomains: list[str] = Field(default_factory=list)
    # Passive Certificate Transparency enumeration (crt.sh). Off by default:
    # when on, discovered subdomains are merged with the explicit list above.
    enumerate_subdomains: bool = False


class DependencyAuditConfig(StrictModel):
    """Software composition analysis from package manifests."""

    enabled: bool = False
    # Operator-supplied local manifest files (requirements.txt,
    # package-lock.json, go.mod) to inventory.
    manifest_paths: list[str] = Field(default_factory=list)
    # Probe the target origin for publicly exposed manifests.
    probe_remote: bool = False
    max_dependencies: int = Field(default=200, ge=1, le=5000)


class JWTAnalysisConfig(StrictModel):
    enabled: bool = False


DEFAULT_GRAPHQL_PATHS: list[str] = [
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/v2/graphql",
    "/gql",
    "/api/gql",
    "/query",
    "/graphiql",
]


class GraphQLIntrospectionConfig(StrictModel):
    enabled: bool = False
    paths: list[str] = Field(default_factory=lambda: list(DEFAULT_GRAPHQL_PATHS))


DEFAULT_UNKEYED_HEADERS: list[str] = ["X-Forwarded-Host"]


class CachePoisoningConfig(StrictModel):
    enabled: bool = False
    unkeyed_headers: list[str] = Field(default_factory=lambda: list(DEFAULT_UNKEYED_HEADERS))


class CacheDeceptionConfig(StrictModel):
    """Web cache deception: origin path-confusion + shared-cache storage."""

    enabled: bool = False
    private_paths: list[str] = Field(
        default_factory=lambda: ["/account", "/profile", "/dashboard", "/settings"]
    )
    static_suffix: str = ".css"
    auth_headers: dict[str, str] = Field(default_factory=dict)


class ResetPoisoningConfig(StrictModel):
    """Password-reset poisoning via Host-header abuse of link generation."""

    enabled: bool = False
    reset_paths: list[str] = Field(
        default_factory=lambda: ["/reset", "/forgot-password", "/password/reset", "/auth/forgot"]
    )
    username_field: str = "email"
    username_value: str = "test@example.com"


class DOMXSSConfig(StrictModel):
    """Browser-verified DOM XSS: payloads executed in real headless Chromium."""

    enabled: bool = False
    parameters: list[str] = Field(default_factory=list)  # empty = use query keys
    probe_hash: bool = True  # also probe the URL fragment (location.hash DOM sources)


class MultiAccountIDORConfig(StrictModel):
    """Cross-account BOLA proof with two credential sets."""

    enabled: bool = False
    path: str | None = None  # URL path of an object owned by account A
    account_a_headers: dict[str, str] = Field(default_factory=dict)
    account_b_headers: dict[str, str] = Field(default_factory=dict)


class CloudConfigConfig(StrictModel):
    """Cloud exposure: bucket enumeration + cloud-metadata SSRF."""

    enabled: bool = False
    enumerate_buckets: bool = False
    bucket_prefixes: list[str] = Field(default_factory=list)
    max_buckets: int = Field(default=24, ge=1, le=200)
    probe_metadata: bool = False
    metadata_params: list[str] = Field(default_factory=list)  # empty = query keys


class LLMSecurityConfig(StrictModel):
    """LLM/AI-feature security testing via prompt-injection canaries."""

    enabled: bool = False
    endpoints: list[str] = Field(default_factory=list)  # empty = common AI paths
    canary_probe: bool = True    # injected-instruction canary
    leakage_probe: bool = True   # system-prompt disclosure probe


class PortScanConfig(StrictModel):
    """TCP port/service scanning on the target host."""

    enabled: bool = False
    ports: list[int] = Field(default_factory=list)  # empty = built-in common set
    max_ports: int = Field(default=64, ge=1, le=1000)
    connect_timeout_seconds: float = Field(default=1.5, ge=0.2, le=10.0)


class SessionSecurityConfig(StrictModel):
    """Session cookie analysis. Passive by default; sample_count > 0 enables
    extra sampling requests for sequential-id detection."""

    enabled: bool = False
    sample_count: int = Field(default=0, ge=0, le=10)


class WebSocketConfig(StrictModel):
    """WebSocket injection probing. Disabled by default."""

    enabled: bool = False
    endpoints: list[str] = Field(default_factory=list)  # explicit ws://wss:// URLs
    read_timeout_seconds: float = Field(default=2.0, ge=0.5, le=15.0)


class RequestSmugglingConfig(StrictModel):
    """HTTP request smuggling (desync) detection via timing-based hang probes."""

    enabled: bool = False
    timeout_seconds: float = Field(default=6.0, ge=1.0, le=30.0)
    delay_threshold_seconds: float = Field(default=3.0, ge=0.5, le=30.0)
    repetitions: int = Field(default=2, ge=2, le=5)


class GRPCSecurityConfig(StrictModel):
    """gRPC server-reflection probing over native HTTP/2. Disabled by default."""

    enabled: bool = False
    timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)


class IASTCorrelationConfig(StrictModel):
    """Gray-box IAST correlation via the in-app agent. Disabled by default."""

    enabled: bool = False
    agent_path: str = "/.challenger-iast"
    api_key_env: str = "CHALLENGER_IAST_KEY"
    probe_paths: list[str] = Field(default_factory=lambda: ["/"])


class RaceConditionConfig(StrictModel):
    """TOCTOU race testing via last-byte synchronized parallel requests."""

    enabled: bool = False
    path: str | None = None  # state-changing endpoint to probe
    method: str = "POST"
    body: str | None = None
    requests: int = Field(default=5, ge=2, le=20)
    expect_single_success: bool = False  # one-time action semantics
    timeout_seconds: float = Field(default=6.0, ge=1.0, le=30.0)


class ChecksConfig(StrictModel):
    allow_state_changing_probes: bool = False
    headers: HeaderCheckConfig = Field(default_factory=HeaderCheckConfig)
    cookies: ToggleCheckConfig = Field(default_factory=ToggleCheckConfig)
    cors: ToggleCheckConfig = Field(default_factory=ToggleCheckConfig)
    tls_certificate: ToggleCheckConfig = Field(default_factory=ToggleCheckConfig)
    open_redirect: OpenRedirectCheckConfig = Field(
        default_factory=OpenRedirectCheckConfig
    )
    ssrf: SSRFCheckConfig = Field(default_factory=SSRFCheckConfig)
    xss: XSSCheckConfig = Field(default_factory=XSSCheckConfig)
    sqli: SQLiCheckConfig = Field(default_factory=SQLiCheckConfig)
    fingerprint_tech: FingerprintTechConfig = Field(default_factory=FingerprintTechConfig)
    sensitive_paths: SensitivePathsConfig = Field(default_factory=SensitivePathsConfig)
    http_methods: HTTPMethodsConfig = Field(default_factory=HTTPMethodsConfig)
    waf_fingerprint: WAFFingerprintConfig = Field(default_factory=WAFFingerprintConfig)
    js_dependency_scan: JSDependencyScanConfig = Field(default_factory=JSDependencyScanConfig)
    dns_email_security: DNSEmailSecurityConfig = Field(default_factory=DNSEmailSecurityConfig)
    subdomain_takeover: SubdomainTakeoverConfig = Field(default_factory=SubdomainTakeoverConfig)
    dependency_audit: DependencyAuditConfig = Field(default_factory=DependencyAuditConfig)
    jwt_analysis: JWTAnalysisConfig = Field(default_factory=JWTAnalysisConfig)
    graphql_introspection: GraphQLIntrospectionConfig = Field(default_factory=GraphQLIntrospectionConfig)
    cache_poisoning_headers: CachePoisoningConfig = Field(default_factory=CachePoisoningConfig)
    cache_deception: CacheDeceptionConfig = Field(default_factory=CacheDeceptionConfig)
    reset_poisoning: ResetPoisoningConfig = Field(default_factory=ResetPoisoningConfig)
    plugins: PluginsConfig = Field(default_factory=PluginsConfig)
    rule_engine: RuleEngineConfig = Field(default_factory=RuleEngineConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    prober: ProberConfig = Field(default_factory=ProberConfig)
    # Wave: active injection-confirmation checks (all disabled by default,
    # all require authorization.acknowledged at run time)
    ssti: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    lfi: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    crlf_injection: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    jwt_security: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    nosqli: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    host_header_injection: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    xxe: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    cmdi: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    xpath_injection: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    csrf: ParamProbeCheckConfig = Field(default_factory=ParamProbeCheckConfig)
    idor: IDORConfig = Field(default_factory=IDORConfig)
    multi_account_idor: MultiAccountIDORConfig = Field(default_factory=MultiAccountIDORConfig)
    cloud_config: CloudConfigConfig = Field(default_factory=CloudConfigConfig)
    llm_security: LLMSecurityConfig = Field(default_factory=LLMSecurityConfig)
    port_scan: PortScanConfig = Field(default_factory=PortScanConfig)
    session_security: SessionSecurityConfig = Field(default_factory=SessionSecurityConfig)
    websocket_injection: WebSocketConfig = Field(default_factory=WebSocketConfig)
    request_smuggling: RequestSmugglingConfig = Field(default_factory=RequestSmugglingConfig)
    race_condition: RaceConditionConfig = Field(default_factory=RaceConditionConfig)
    dom_xss: DOMXSSConfig = Field(default_factory=DOMXSSConfig)
    grpc_security: GRPCSecurityConfig = Field(default_factory=GRPCSecurityConfig)
    iast_correlation: IASTCorrelationConfig = Field(default_factory=IASTCorrelationConfig)

    @field_validator(
        "ssti", "lfi", "crlf_injection", "jwt_security", "nosqli",
        "host_header_injection", "xxe", "cmdi", "xpath_injection", "csrf",
        mode="before",
    )
    @classmethod
    def coerce_param_probe_checks(cls, v: object) -> object:
        if isinstance(v, bool):
            return ParamProbeCheckConfig(enabled=v)
        if isinstance(v, ToggleCheckConfig):
            return ParamProbeCheckConfig(enabled=v.enabled)
        return v

    @field_validator("idor", mode="before")
    @classmethod
    def coerce_idor(cls, v: object) -> object:
        if isinstance(v, bool):
            return IDORConfig(enabled=v)
        if isinstance(v, ToggleCheckConfig):
            return IDORConfig(enabled=v.enabled)
        if isinstance(v, ParamProbeCheckConfig) and not isinstance(v, IDORConfig):
            return IDORConfig(enabled=v.enabled, parameters=list(v.parameters))
        return v

    @field_validator("prober", mode="before")
    @classmethod
    def coerce_prober(cls, v: object) -> object:
        if isinstance(v, bool):
            return ProberConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return ProberConfig(enabled=v.enabled)
        return v

    @field_validator("secrets", mode="before")
    @classmethod
    def coerce_secrets(cls, v: object) -> object:
        if isinstance(v, bool):
            return SecretsConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return SecretsConfig(enabled=v.enabled)
        return v

    @field_validator("rule_engine", mode="before")
    @classmethod
    def coerce_rule_engine(cls, v: object) -> object:
        if isinstance(v, bool):
            return RuleEngineConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return RuleEngineConfig(enabled=v.enabled)
        return v

    @field_validator("sensitive_paths", mode="before")
    @classmethod
    def coerce_sensitive_paths(cls, v: object) -> object:
        if isinstance(v, bool):
            return SensitivePathsConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return SensitivePathsConfig(enabled=v.enabled)
        return v

    @field_validator("http_methods", mode="before")
    @classmethod
    def coerce_http_methods(cls, v: object) -> object:
        if isinstance(v, bool):
            return HTTPMethodsConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return HTTPMethodsConfig(enabled=v.enabled)
        return v

    @field_validator("waf_fingerprint", mode="before")
    @classmethod
    def coerce_waf_fingerprint(cls, v: object) -> object:
        if isinstance(v, bool):
            return WAFFingerprintConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return WAFFingerprintConfig(enabled=v.enabled)
        return v

    @field_validator("js_dependency_scan", mode="before")
    @classmethod
    def coerce_js_dependency_scan(cls, v: object) -> object:
        if isinstance(v, bool):
            return JSDependencyScanConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return JSDependencyScanConfig(enabled=v.enabled)
        return v

    @field_validator("dns_email_security", mode="before")
    @classmethod
    def coerce_dns_email_security(cls, v: object) -> object:
        if isinstance(v, bool):
            return DNSEmailSecurityConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return DNSEmailSecurityConfig(enabled=v.enabled)
        return v

    @field_validator("subdomain_takeover", mode="before")
    @classmethod
    def coerce_subdomain_takeover(cls, v: object) -> object:
        if isinstance(v, bool):
            return SubdomainTakeoverConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return SubdomainTakeoverConfig(enabled=v.enabled)
        return v

    @field_validator("jwt_analysis", mode="before")
    @classmethod
    def coerce_jwt_analysis(cls, v: object) -> object:
        if isinstance(v, bool):
            return JWTAnalysisConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return JWTAnalysisConfig(enabled=v.enabled)
        return v

    @field_validator("graphql_introspection", mode="before")
    @classmethod
    def coerce_graphql_introspection(cls, v: object) -> object:
        if isinstance(v, bool):
            return GraphQLIntrospectionConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return GraphQLIntrospectionConfig(enabled=v.enabled)
        return v

    @field_validator("cache_poisoning_headers", mode="before")
    @classmethod
    def coerce_cache_poisoning_headers(cls, v: object) -> object:
        if isinstance(v, bool):
            return CachePoisoningConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return CachePoisoningConfig(enabled=v.enabled)
        return v

    @field_validator("open_redirect", mode="before")
    @classmethod
    def coerce_open_redirect(cls, v: object) -> object:
        if isinstance(v, ToggleCheckConfig):
            return OpenRedirectCheckConfig(enabled=v.enabled)
        return v

    @field_validator("ssrf", mode="before")
    @classmethod
    def coerce_ssrf(cls, v: object) -> object:
        if isinstance(v, ToggleCheckConfig):
            return SSRFCheckConfig(enabled=v.enabled)
        elif isinstance(v, bool):
            return SSRFCheckConfig(enabled=v)
        return v

    @field_validator("xss", mode="before")
    @classmethod
    def coerce_xss(cls, v: object) -> object:
        if isinstance(v, ToggleCheckConfig):
            return XSSCheckConfig(enabled=v.enabled)
        elif isinstance(v, bool):
            return XSSCheckConfig(enabled=v)
        return v

    @field_validator("sqli", mode="before")
    @classmethod
    def coerce_sqli(cls, v: object) -> object:
        if isinstance(v, ToggleCheckConfig):
            return SQLiCheckConfig(enabled=v.enabled)
        elif isinstance(v, bool):
            return SQLiCheckConfig(enabled=v)
        return v

    @field_validator("fingerprint_tech", mode="before")
    @classmethod
    def coerce_fingerprint_tech(cls, v: object) -> object:
        if isinstance(v, bool):
            return FingerprintTechConfig(enabled=v)
        elif isinstance(v, ToggleCheckConfig):
            return FingerprintTechConfig(enabled=v.enabled)
        return v


class StorageConfig(StrictModel):
    directory: Path = Path("./data")
    database: Path = Path("./data/scans.sqlite3")

    @model_validator(mode="after")
    def database_is_inside_directory(self):
        directory = self.directory.resolve()
        database = self.database.resolve()
        if database == directory or directory not in database.parents:
            raise ValueError("storage.database must be inside storage.directory")
        return self


class ReportingConfig(StrictModel):
    severity_threshold: Severity = "low"
    formats: list[Literal["json", "html", "sarif", "pdf", "markdown", "md", "txt"]] = ["json"]

    @model_validator(mode="after")
    def require_format(self):
        if not self.formats:
            raise ValueError("At least one reporting format is required")
        return self


class KillChainConfig(StrictModel):
    """Kill-chain execution boundary for the scan pipeline.

    The default allows every supported phase. Setting max_phase to an earlier phase
    gates later checks off without changing each check's own enabled flag.
    """

    max_phase: KillChainPhase = KillChainPhase.exploitation_confirmation

    @field_validator("max_phase", mode="before")
    @classmethod
    def coerce_max_phase(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower().replace("-", "_")
        return value


class AuthIdentityConfig(StrictModel):
    """Single authenticated identity configuration supporting form, CSRF, JSON, and browser capture.

    Credentials support the ${ENV:VAR} substitution performed at config load,
    so config templates can be committed without embedding secrets. Tokens and
    cookie values obtained at login remain in RAM only and are never written to
    observations, reports, or SQLite.
    """

    enabled: bool = False
    mode: Literal["auto", "form", "json"] = "auto"
    login_url: str = ""
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    username: str = ""
    password: str = ""
    username_field: str = "email"
    password_field: str = "password"
    extra_fields: dict[str, Any] = Field(default_factory=dict)
    body_template: str | dict[str, Any] | None = None
    token_json_path: str | None = None
    token_response_header: str | None = None
    token_header_name: str = "Authorization"
    token_prefix: str = "Bearer "
    csrf_field: str | None = None
    csrf_url: str | None = None
    csrf_header_name: str | None = None
    storage_keys: list[str] = Field(
        default_factory=lambda: ["token", "access_token", "jwt", "authToken"]
    )
    # When set, login success requires this regex against the post-login
    # response body or final URL. When unset, JSON token/cookie or session
    # cookies determine success.
    success_regex: str | None = None

    def effective_mode(self) -> Literal["form", "json"]:
        if self.mode in ("form", "json"):
            return self.mode
        if (
            self.body_template is not None
            or self.token_json_path is not None
            or self.token_response_header is not None
        ):
            return "json"
        return "form"

    @model_validator(mode="after")
    def validate_auth(self):
        if not self.enabled:
            return self
        if not self.login_url.startswith(("https://", "http://")):
            raise ValueError("auth.login_url must be an absolute http(s) URL")
        if not self.username or not self.password:
            raise ValueError("auth.username and auth.password are required when auth is enabled")
        if not self.username_field.strip() or not self.password_field.strip():
            raise ValueError("auth field names must be non-empty")
        for hdr_attr in ("token_header_name", "token_prefix", "csrf_header_name"):
            val = getattr(self, hdr_attr, None)
            if val is not None and any(c in val for c in "\r\n\0"):
                raise ValueError(f"invalid auth.{hdr_attr}: contains CR/LF/NUL")
        if not self.token_header_name.strip():
            raise ValueError("auth.token_header_name must be non-empty")
        for key, val in self.extra_fields.items():
            sval = str(val)
            if any(c in str(key) for c in "\r\n=&") or any(c in sval for c in "\r\n"):
                raise ValueError(f"invalid auth.extra_fields entry {key!r}")
        if self.success_regex is not None:
            try:
                re.compile(self.success_regex)
            except re.error as exc:
                raise ValueError(f"invalid auth.success_regex: {exc}") from exc
        return self


class AuthConfig(AuthIdentityConfig):
    """Primary authentication config with optional multi-identity secondary accounts (e.g. account_b)."""

    secondary_accounts: dict[str, AuthIdentityConfig] = Field(default_factory=dict)


class CrawlerConfig(StrictModel):
    enabled: bool = False
    max_pages: int = Field(default=20, ge=1, le=500)
    max_depth: int = Field(default=2, ge=0, le=20)
    same_host_only: bool = True
    # Aggressive discovery options (all safe defaults preserve prior behavior)
    strategy: Literal["breadth-first", "depth-first"] = "breadth-first"
    scope_patterns: list[str] = []
    out_scope_patterns: list[str] = []
    extension_filter: list[str] = []
    filter_similar: bool = False
    promotion_threshold: int = Field(default=10, ge=1, le=1000)
    content_similarity: bool = False
    known_files: bool = False
    js_mining: bool = False
    collect_forms: bool = True
    # Headless browser rendering (requires the 'headless' extra). Off by
    # default: prior static-parsing behavior is preserved.
    headless: bool = False
    # Optional authenticated session bootstrap before crawling.
    auth: AuthConfig = Field(default_factory=AuthConfig)


class AIConfig(StrictModel):
    enabled: bool = False


PROFILE_PRESETS: dict[str, dict[str, bool]] = {
    "quick": {
        "headers": True,
        "cookies": True,
        "cors": False,
        "tls_certificate": False,
        "open_redirect": False,
        "ssrf": False,
        "xss": False,
        "sqli": False,
        "fingerprint_tech": True,
        "sensitive_paths": False,
        "http_methods": False,
        "waf_fingerprint": True,
        "js_dependency_scan": False,
        "dns_email_security": False,
        "subdomain_takeover": False,
        "jwt_analysis": False,
        "graphql_introspection": False,
        "cache_poisoning_headers": False,
    },
    "balanced": {
        "headers": True,
        "cookies": True,
        "cors": True,
        "tls_certificate": True,
        "open_redirect": True,
        "ssrf": False,
        "xss": False,
        "sqli": False,
        "fingerprint_tech": True,
        "sensitive_paths": False,
        "http_methods": False,
        "waf_fingerprint": True,
        "js_dependency_scan": False,
        "dns_email_security": False,
        "subdomain_takeover": False,
        "jwt_analysis": False,
        "graphql_introspection": False,
        "cache_poisoning_headers": False,
    },
    "deep": {
        "headers": True,
        "cookies": True,
        "cors": True,
        "tls_certificate": True,
        "open_redirect": True,
        "ssrf": True,
        "xss": True,
        "sqli": True,
        "fingerprint_tech": True,
        "sensitive_paths": True,
        "http_methods": True,
        "waf_fingerprint": True,
        "js_dependency_scan": True,
        "dns_email_security": True,
        "subdomain_takeover": True,
        "jwt_analysis": True,
        "graphql_introspection": True,
        "cache_poisoning_headers": True,
    },
}


def apply_profile(config: "AppConfig", profile_name: str) -> "AppConfig":
    p_lower = profile_name.strip().lower()
    if p_lower not in PROFILE_PRESETS:
        raise ValueError(f"Unknown scan profile '{profile_name}'. Supported profiles: 'quick', 'balanced', 'deep'.")
    preset = PROFILE_PRESETS[p_lower]
    updated_checks = config.checks.model_copy(
        update={
            "headers": config.checks.headers.model_copy(update={"enabled": preset["headers"]}),
            "cookies": config.checks.cookies.model_copy(update={"enabled": preset["cookies"]}),
            "cors": config.checks.cors.model_copy(update={"enabled": preset["cors"]}),
            "tls_certificate": config.checks.tls_certificate.model_copy(update={"enabled": preset["tls_certificate"]}),
            "open_redirect": config.checks.open_redirect.model_copy(update={"enabled": preset["open_redirect"]}),
            "ssrf": config.checks.ssrf.model_copy(update={"enabled": preset["ssrf"]}),
            "xss": config.checks.xss.model_copy(update={"enabled": preset["xss"]}),
            "sqli": config.checks.sqli.model_copy(update={"enabled": preset["sqli"]}),
            "fingerprint_tech": config.checks.fingerprint_tech.model_copy(update={"enabled": preset["fingerprint_tech"]}),
            "sensitive_paths": config.checks.sensitive_paths.model_copy(update={"enabled": preset["sensitive_paths"]}),
            "http_methods": config.checks.http_methods.model_copy(update={"enabled": preset["http_methods"]}),
            "waf_fingerprint": config.checks.waf_fingerprint.model_copy(update={"enabled": preset["waf_fingerprint"]}),
            "js_dependency_scan": config.checks.js_dependency_scan.model_copy(update={"enabled": preset["js_dependency_scan"]}),
            "dns_email_security": config.checks.dns_email_security.model_copy(update={"enabled": preset["dns_email_security"]}),
            "subdomain_takeover": config.checks.subdomain_takeover.model_copy(update={"enabled": preset["subdomain_takeover"]}),
            "jwt_analysis": config.checks.jwt_analysis.model_copy(update={"enabled": preset["jwt_analysis"]}),
            "graphql_introspection": config.checks.graphql_introspection.model_copy(update={"enabled": preset["graphql_introspection"]}),
            "cache_poisoning_headers": config.checks.cache_poisoning_headers.model_copy(update={"enabled": preset["cache_poisoning_headers"]}),
        }
    )
    return config.model_copy(update={"checks": updated_checks, "profile": p_lower})


class IntelConfig(StrictModel):
    """Threat-intelligence enrichment (post-scan, additive)."""

    enabled: bool = False
    offline: bool = False  # cache-only; no network calls
    cache_dir: str = "data/intel-cache"
    cache_ttl_hours: float = 24.0
    nvd_api_key_env: str = "NVD_API_KEY"
    max_results_per_query: int = Field(default=10, ge=1, le=50)
    request_interval_seconds: float = Field(default=6.0, ge=0.0)  # NVD anon pacing


class VerificationConfig(StrictModel):
    """Unified refute-vote verification protocol for active checks."""

    refute_votes_enabled: bool = False
    retries: int = Field(default=1, ge=0, le=3)
    backoff_seconds: float = Field(default=0.5, ge=0.0, le=30.0)
    # Serial re-verification of timing-based confirmations (cmdi/sqli) after
    # a parallel scan: differentials that only appear under load are
    # downgraded before they reach the report. On by default; only ever
    # triggers when limits.max_concurrent_targets > 1.
    timing_reverify_enabled: bool = True


class AppConfig(StrictModel):
    authorization: AuthorizationConfig = Field(default_factory=AuthorizationConfig)
    scope: ScopeConfig
    lab: LabConfig = Field(default_factory=LabConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    checks: ChecksConfig = Field(default_factory=ChecksConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    kill_chain: KillChainConfig = Field(default_factory=KillChainConfig)
    crawler: CrawlerConfig = Field(default_factory=CrawlerConfig)
    auth: AuthConfig | None = None
    ai: AIConfig = Field(default_factory=AIConfig)
    intel: IntelConfig = Field(default_factory=IntelConfig)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)
    targets: list[str] = Field(default_factory=list)
    profile: Literal["quick", "balanced", "deep"] | None = None

    @model_validator(mode="after")
    def apply_config_profile(self):
        if self.profile is not None:
            preset = PROFILE_PRESETS[self.profile]
            object.__setattr__(
                self,
                "checks",
                self.checks.model_copy(
                    update={
                        "headers": self.checks.headers.model_copy(update={"enabled": preset["headers"]}),
                        "cookies": self.checks.cookies.model_copy(update={"enabled": preset["cookies"]}),
                        "cors": self.checks.cors.model_copy(update={"enabled": preset["cors"]}),
                        "tls_certificate": self.checks.tls_certificate.model_copy(update={"enabled": preset["tls_certificate"]}),
                        "open_redirect": self.checks.open_redirect.model_copy(update={"enabled": preset["open_redirect"]}),
                        "ssrf": self.checks.ssrf.model_copy(update={"enabled": preset["ssrf"]}),
                        "xss": self.checks.xss.model_copy(update={"enabled": preset["xss"]}),
                        "sqli": self.checks.sqli.model_copy(update={"enabled": preset["sqli"]}),
                        "fingerprint_tech": self.checks.fingerprint_tech.model_copy(update={"enabled": preset["fingerprint_tech"]}),
                        "sensitive_paths": self.checks.sensitive_paths.model_copy(update={"enabled": preset["sensitive_paths"]}),
                        "http_methods": self.checks.http_methods.model_copy(update={"enabled": preset["http_methods"]}),
                        "waf_fingerprint": self.checks.waf_fingerprint.model_copy(update={"enabled": preset["waf_fingerprint"]}),
                        "js_dependency_scan": self.checks.js_dependency_scan.model_copy(update={"enabled": preset["js_dependency_scan"]}),
                        "dns_email_security": self.checks.dns_email_security.model_copy(update={"enabled": preset["dns_email_security"]}),
                        "subdomain_takeover": self.checks.subdomain_takeover.model_copy(update={"enabled": preset["subdomain_takeover"]}),
                        "jwt_analysis": self.checks.jwt_analysis.model_copy(update={"enabled": preset["jwt_analysis"]}),
                        "graphql_introspection": self.checks.graphql_introspection.model_copy(update={"enabled": preset["graphql_introspection"]}),
                        "cache_poisoning_headers": self.checks.cache_poisoning_headers.model_copy(update={"enabled": preset["cache_poisoning_headers"]}),
                    }
                ),
            )
        return self

    @model_validator(mode="after")
    def validate_lab_hosts_are_scoped(self):
        if self.lab.enabled:
            extra = set(self.lab.allowed_hosts) - set(self.scope.allowed_hosts)
            if extra:
                raise ValueError("Every lab host must also be in scope.allowed_hosts")
        return self

    @model_validator(mode="after")
    def validate_targets(self):
        for raw_url in self.targets:
            parsed = urllib.parse.urlsplit(raw_url)
            if parsed.scheme != "https":
                raise ValueError(f"Target URL must use https scheme: '{raw_url}'")
            if parsed.username or parsed.password or "@" in parsed.netloc:
                raise ValueError(f"Target URL must not contain userinfo: '{raw_url}'")
            if not parsed.hostname:
                raise ValueError(f"Target URL must contain a valid hostname: '{raw_url}'")
            norm_host = normalize_hostname(parsed.hostname)
            if norm_host not in self.scope.allowed_hosts:
                raise ValueError(f"Target host '{norm_host}' not in scope.allowed_hosts")
        return self


ENV_VAR_PATTERN = re.compile(r"\$\{ENV:([A-Za-z0-9_]+)(?::-([^}]*))?\}")


def resolve_env_vars(raw_text: str) -> str:
    """Replace ${ENV:VAR_NAME} or ${ENV:VAR_NAME:-default} with environment variable values."""
    def _repl(match: re.Match) -> str:
        var_name = match.group(1)
        default_val = match.group(2)
        if var_name in os.environ:
            return os.environ[var_name]
        elif default_val is not None:
            return default_val
        else:
            raise ValueError(f"Environment variable '{var_name}' referenced in configuration is not set")

    return ENV_VAR_PATTERN.sub(_repl, raw_text)


def load_config(path: Path) -> AppConfig:
    with path.open("r", encoding="utf-8") as stream:
        raw_text = stream.read()
    resolved_text = resolve_env_vars(raw_text)
    raw = yaml.safe_load(resolved_text)
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a YAML mapping")
    return AppConfig.model_validate(raw)
    return AppConfig.model_validate(raw)
