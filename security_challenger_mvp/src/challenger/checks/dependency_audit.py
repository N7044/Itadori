"""Dependency audit: software composition analysis from package manifests.

Collects dependency inventories from (a) operator-supplied local manifest
paths and (b) manifest files exposed on the target origin, then records them
as observations. CVE matching is deliberately NOT done here: the intel
enrichment layer (NVD/KEV/EPSS) consumes `dependency_manifest` observations
and attaches live vulnerability data, keeping one enrichment code path.

A remotely readable manifest is additionally reported as its own confirmed
exposure finding — leaking the exact dependency inventory aids attackers.
"""

from __future__ import annotations

from pathlib import Path
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.intel.manifests import (
    REMOTE_MANIFEST_PATHS,
    Dependency,
    parse_manifest,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.transport import Target


class DependencyAuditCheck:
    """Inventory third-party dependencies from package manifests."""

    name = "dependency_audit"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "dependency_audit", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        observations: list[Observation] = []
        findings: list[Finding] = []
        max_deps = max(1, getattr(cfg, "max_dependencies", 200))

        # Source 1: local manifest files supplied by the operator.
        for raw_path in getattr(cfg, "manifest_paths", None) or []:
            path = Path(raw_path)
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            deps = parse_manifest(path.name, text)[:max_deps]
            if not deps:
                continue
            self._record(
                ctx, observations, findings,
                source=f"local:{path.name}", source_detail=str(path),
                deps=deps, remote_exposure=False,
            )

        # Source 2: manifest files exposed on the target origin.
        if getattr(cfg, "probe_remote", False) and ctx.transport and ctx.target:
            for path in REMOTE_MANIFEST_PATHS:
                probe = Target(
                    scheme=ctx.target.scheme,
                    hostname=ctx.target.hostname,
                    port=ctx.target.port,
                    path=path,
                )
                try:
                    resp = ctx.transport.request("GET", probe)
                except Exception:
                    continue
                if resp.status_code != 200:
                    continue
                body = resp.body.decode("utf-8", errors="replace")
                # Skip HTML error pages masquerading as 200s.
                if body.lstrip().startswith("<"):
                    continue
                deps = parse_manifest(path, body)[:max_deps]
                if not deps:
                    continue
                self._record(
                    ctx, observations, findings,
                    source=f"remote:{path}", source_detail=path,
                    deps=deps, remote_exposure=True,
                )

        return CheckResult(observations=observations, findings=findings)

    def _record(
        self,
        ctx: CheckContext,
        observations: list[Observation],
        findings: list[Finding],
        *,
        source: str,
        source_detail: str,
        deps: list[Dependency],
        remote_exposure: bool,
    ) -> None:
        obs_id = f"{ctx.run_id}-obs-depaudit-{uuid.uuid4().hex[:8]}"
        observations.append(
            Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                timestamp=ctx.current_iso_timestamp,
                kind="dependency_manifest",
                evidence={
                    "source": source,
                    "dependency_count": len(deps),
                    "dependencies": [
                        {"name": d.name, "version": d.version, "ecosystem": d.ecosystem}
                        for d in deps
                    ],
                },
                body_truncated=False,
            )
        )

        if remote_exposure:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-find-depaudit-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    rule_id="exposed_dependency_manifest",
                    status=FindingStatus.confirmed,
                    severity="low",
                    confidence=Confidence.high,
                    rationale=(
                        f"Dependency manifest '{source_detail}' is publicly readable and "
                        f"discloses {len(deps)} exact dependency versions, aiding "
                        "targeted exploitation of known vulnerabilities."
                    ),
                    reason_code="manifest_publicly_readable",
                    verification_predicate="http_status == 200 and dependencies_parsed > 0",
                    references=["CWE-200", "OWASP-A05:2021", "CWE-1395"],
                    target_origin=ctx.target.origin,
                    stable_key=f"exposed_manifest_{source_detail}",
                    observation_ids=[obs_id],
                    timestamp=ctx.current_iso_timestamp,
                )
            )

        findings.append(
            Finding(
                id=f"{ctx.run_id}-find-depaudit-{uuid.uuid4().hex[:8]}",
                run_id=ctx.run_id,
                check=self.name,
                rule_id="dependency_inventory",
                status=FindingStatus.inconclusive,
                severity=None,
                confidence=Confidence.medium,
                rationale=(
                    f"Inventoried {len(deps)} dependencies from {source_detail}. "
                    "CVE matching is performed by the intel enrichment layer."
                ),
                reason_code="inventory_collected",
                verification_predicate="dependencies_parsed > 0",
                references=["CWE-1395", "OWASP-A06:2021"],
                target_origin=ctx.target.origin,
                stable_key=f"dependency_inventory_{source}",
                observation_ids=[obs_id],
                timestamp=ctx.current_iso_timestamp,
            )
        )
