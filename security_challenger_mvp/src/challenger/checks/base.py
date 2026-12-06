from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from challenger.config import AppConfig
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import NetworkResponse, Target


class TransportProtocol(Protocol):
    """Protocol defining the network and TLS operations exposed to checks."""

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        ...

    def inspect_tls(self, target: Target) -> Any:
        ...


@dataclass(frozen=True)
class CheckContext:
    run_id: str
    target: Target
    response: NetworkResponse | None
    config: AppConfig
    transport: TransportProtocol | None = None
    resolver: Any = None
    # Optional injectable fetcher for out-of-band discovery calls (e.g.
    # Certificate Transparency enumeration). Tests use this to stay offline.
    subdomain_fetch: Any = None
    # Optional injectable fetcher for cloud provider endpoints (bucket
    # probing). Same offline-testing role as subdomain_fetch.
    cloud_fetch: Any = None
    # Shared per-scan cache of origin-level soft-404 / catch-all baselines.
    soft_404_cache: Any = None
    # Crawler- and JS-mined URLs discovered during reconnaissance.
    discovered_urls: tuple[str, ...] | list[str] = ()
    # Optional collector for already-fetched verified OpenAPI/Swagger documents (url, body_text).
    openapi_docs: list[tuple[str, str]] | None = None
    # Structured EndpointSpec objects discovered for the target origin (built from AttackSurface.endpoints).
    endpoints: tuple[Any, ...] = ()
    # Origin-keyed runtime AuthSession registry (in memory only; never persisted).
    sessions: Any = None
    now: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc))

    def unauthenticated_request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        """Issue a request bypassing SessionAwareTransport credential injection."""
        if self.transport is None:
            raise RuntimeError("CheckContext.transport is required")
        inner = getattr(self.transport, "_inner", None)
        if inner is not None:
            return inner.request(
                method,
                target,
                headers=headers,
                body=body,
                follow_redirects=follow_redirects,
            )
        return self.transport.request(
            method,
            target,
            headers=headers,
            body=body,
            follow_redirects=follow_redirects,
        )

    @property
    def dns_resolver(self) -> Any:
        if self.resolver is not None:
            return self.resolver
        if self.transport is not None and hasattr(self.transport, "resolver"):
            return getattr(self.transport, "resolver")
        return None

    @property
    def current_iso_timestamp(self) -> str:
        return self.now().isoformat()

    def get_soft404_baseline(self) -> Any:
        """Return the cached per-origin Soft404Baseline (or unavailable offline)."""
        from challenger.net.soft404 import Soft404Baseline, Soft404Cache

        if self.transport is None:
            return Soft404Baseline.unavailable(self.target.origin, "")
        cache = self.soft_404_cache
        if cache is None:
            cache = Soft404Cache()
        return cache.get_or_fetch(self.target, self.transport)


@dataclass
class CheckResult:
    observations: list[Observation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class Check(Protocol):
    name: str
    required: bool

    def run(self, ctx: CheckContext) -> CheckResult:
        ...


def make_error_finding(
    ctx: CheckContext,
    check_name: str,
    reason_code: str,
    message: str,
    *,
    finding_id: str | None = None,
    observation_ids: list[str] | None = None,
) -> Finding:
    """Create a standardized error Finding (severity must be None for non-confirmed)."""
    fid = finding_id or f"{ctx.run_id}-{check_name}-error"
    return Finding(
        id=fid,
        run_id=ctx.run_id,
        check=check_name,
        status=FindingStatus.error,
        severity=None,
        confidence=Confidence.high,
        rationale=f"Check execution error: {message}",
        verification_predicate="check_executed == True",
        observation_ids=list(observation_ids or []),
        reason_code=reason_code,
        timestamp=ctx.current_iso_timestamp,
        rule_id=reason_code or "check_internal_error",
        target_origin=ctx.target.origin,
        stable_key=check_name,
    )
