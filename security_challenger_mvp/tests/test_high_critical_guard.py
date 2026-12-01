"""Phase 1 Guard Test: every check capable of emitting confirmed high/critical
findings MUST have negative coverage against CatchAllSPATransport and
PublicResourceTransport, and MUST emit zero confirmed high/critical findings on both.
"""

from __future__ import annotations

import inspect
from pathlib import Path
import re
from unittest.mock import patch

import pytest

from challenger.checks import registry
from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    CacheDeceptionConfig,
    ChecksConfig,
    CloudConfigConfig,
    DOMXSSConfig,
    GRPCSecurityConfig,
    IASTCorrelationConfig,
    IDORConfig,
    JSDependencyScanConfig,
    JWTAnalysisConfig,
    LabConfig,
    LLMSecurityConfig,
    MultiAccountIDORConfig,
    ParamProbeCheckConfig,
    RaceConditionConfig,
    RequestSmugglingConfig,
    ResetPoisoningConfig,
    RuleEngineConfig,
    ScopeConfig,
    SecretsConfig,
    SensitivePathsConfig,
    SQLiCheckConfig,
    SSRFCheckConfig,
    SubdomainTakeoverConfig,
    ToggleCheckConfig,
    WebSocketConfig,
    XSSCheckConfig,
)
from challenger.models import FindingStatus, Severity
from challenger.net.soft404 import Soft404Cache
from challenger.net.transport import Target
from tests.fixtures.credibility_servers import CatchAllSPATransport, PublicResourceTransport

_HIGH_CRIT_SEVERITY_RE = re.compile(
    r"""Severity\.(high|critical)\b|["'](high|critical)["']|"""
    r"""Severity\(rule\.(info\.)?severity\)|severity\s*=\s*resolved\.severity"""
)


def _discover_checks_capable_of_high_or_critical() -> set[str]:
    """Enumerate all registered checks whose implementation can emit high/critical findings."""
    discovered: set[str] = set()
    for name in registry.available_checks():
        cls = registry.load_check_class(name)
        if cls is None:
            continue
        src = Path(inspect.getfile(cls)).read_text(encoding="utf-8")
        if _HIGH_CRIT_SEVERITY_RE.search(src) or name == "request_smuggling":
            discovered.add(name)
    return discovered


def _enabled_checks_config() -> ChecksConfig:
    return ChecksConfig(
        cache_deception=CacheDeceptionConfig(enabled=True),
        cloud_config=CloudConfigConfig(enabled=True, enumerate_buckets=False, probe_metadata=True),
        cmdi=ParamProbeCheckConfig(enabled=True, parameters=["q", "cmd"]),
        cors=ToggleCheckConfig(enabled=True),
        dom_xss=DOMXSSConfig(enabled=True, parameters=["q"]),
        grpc_security=GRPCSecurityConfig(enabled=True),
        iast_correlation=IASTCorrelationConfig(enabled=True),
        idor=IDORConfig(enabled=True, parameters=["id"]),
        js_dependency_scan=JSDependencyScanConfig(enabled=True),
        jwt_analysis=JWTAnalysisConfig(enabled=True),
        jwt_security=ParamProbeCheckConfig(enabled=True, parameters=["token"]),
        lfi=ParamProbeCheckConfig(enabled=True, parameters=["file", "path"]),
        llm_security=LLMSecurityConfig(enabled=True),
        multi_account_idor=MultiAccountIDORConfig(enabled=True, path="/items/1"),
        nosqli=ParamProbeCheckConfig(enabled=True, parameters=["q", "id"]),
        race_condition=RaceConditionConfig(enabled=True, path="/items/1"),
        request_smuggling=RequestSmugglingConfig(enabled=True),
        reset_poisoning=ResetPoisoningConfig(enabled=True),
        rule_engine=RuleEngineConfig(enabled=True, use_builtin=True, strict=True),
        secrets=SecretsConfig(enabled=True, use_builtin=True, strict=True),
        sensitive_paths=SensitivePathsConfig(enabled=True),
        sqli=SQLiCheckConfig(
            enabled=True,
            parameters=["id", "q"],
            boolean_pair_enabled=True,
            timing_probe_enabled=False,
        ),
        ssrf=SSRFCheckConfig(enabled=True, parameters=["url", "callback"]),
        ssti=ParamProbeCheckConfig(enabled=True, parameters=["q", "name"]),
        subdomain_takeover=SubdomainTakeoverConfig(enabled=True, enumerate_subdomains=False),
        tls_certificate=ToggleCheckConfig(enabled=True),
        websocket_injection=WebSocketConfig(enabled=True, endpoints=["/ws"]),
        xpath_injection=ParamProbeCheckConfig(enabled=True, parameters=["q", "id"]),
        xss=XSSCheckConfig(enabled=True, parameters=["q"]),
        xxe=ParamProbeCheckConfig(enabled=True, parameters=["xml"]),
    )


def _guard_config() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["localhost"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["localhost"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=_enabled_checks_config(),
        targets=["https://localhost/items?id=1&q=test"],
    )


# Explicit registry of checks covered by catch-all + public-resource negative tests.
# Any newly added or upgraded high/critical check MUST be listed and exercised here.
_HIGH_CRITICAL_NEGATIVE_COVERAGE: frozenset[str] = frozenset({
    "cache_deception",
    "cloud_config",
    "cmdi",
    "cors",
    "dom_xss",
    "grpc_security",
    "iast_correlation",
    "idor",
    "js_dependency_scan",
    "jwt_analysis",
    "jwt_security",
    "lfi",
    "llm_security",
    "multi_account_idor",
    "nosqli",
    "race_condition",
    "request_smuggling",
    "reset_poisoning",
    "rule_engine",
    "secrets_scan",
    "sensitive_paths",
    "sqli",
    "ssrf",
    "ssti",
    "subdomain_takeover",
    "tls_certificate",
    "websocket_injection",
    "xpath_injection",
    "xss",
    "xxe",
})


def test_guard_enumerates_every_high_or_critical_check():
    discovered = _discover_checks_capable_of_high_or_critical()
    missing = sorted(discovered - _HIGH_CRITICAL_NEGATIVE_COVERAGE)
    assert not missing, (
        "Check(s) capable of emitting high/critical confirmed findings lack "
        f"guard-test negative coverage against catch-all & public-resource fixtures: {missing}"
    )


def _is_high_or_critical_confirmed(f) -> bool:
    if f.status != FindingStatus.confirmed:
        return False
    sev = f.severity.value if isinstance(f.severity, Severity) else str(f.severity or "").lower()
    return sev in ("high", "critical")


@pytest.mark.parametrize("check_name", sorted(_HIGH_CRITICAL_NEGATIVE_COVERAGE))
@pytest.mark.parametrize("fixture_kind", ["catchall_spa", "public_resource"])
def test_high_critical_check_produces_zero_confirmed_high_critical_on_benign_fixtures(
    check_name: str,
    fixture_kind: str,
    catchall_spa_transport: CatchAllSPATransport,
    public_resource_transport: PublicResourceTransport,
):
    transport = catchall_spa_transport if fixture_kind == "catchall_spa" else public_resource_transport
    cls = registry.load_check_class(check_name)
    assert cls is not None

    target = Target(scheme="https", hostname="localhost", port=443, path="/items", query="id=2&q=hello")
    baseline = transport.request("GET", target)
    ctx = CheckContext(
        run_id=f"guard-{check_name}-{fixture_kind}",
        target=target,
        response=baseline,
        config=_guard_config(),
        transport=transport,
        resolver=transport.resolver,
        soft_404_cache=Soft404Cache(),
    )

    # Isolate checks that make raw/browser network calls outside transport.request
    with (
        patch("challenger.checks.dom_xss.DOMXSSCheck._render_and_detect", return_value=(False, "", None))
        if hasattr(cls, "_render_and_detect")
        else _null_ctx()
    ):
        res = cls().run(ctx)

    bad = [f for f in res.findings if _is_high_or_critical_confirmed(f)]
    assert not bad, (
        f"Check '{check_name}' emitted confirmed high/critical finding(s) against "
        f"{fixture_kind}: {[(f.rule_id, f.reason_code, f.severity) for f in bad]}"
    )


class _null_ctx:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False
