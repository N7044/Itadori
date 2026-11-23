"""GraphQL schema introspection detection check.

Sends a single standard GraphQL introspection query:
  { __schema { types { name } } }
to configured GraphQL paths (e.g. /graphql, /api/graphql, /v1/graphql).
If schema types are returned -> Confirmed Medium (CWE-200).
If introspection is disabled or endpoint returns error/404 -> Rejected.
"""

from __future__ import annotations

import json
from typing import Any

from challenger.checks.base import CheckContext, CheckResult
from challenger.config import DEFAULT_GRAPHQL_PATHS
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import Target

INTROSPECTION_QUERY = '{"query": "{ __schema { types { name } } }"}'


class GraphQLIntrospectionCheck:
    """Check whether GraphQL schema introspection is exposed to unauthenticated clients."""

    name = "graphql_introspection"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        findings: list[Finding] = []
        observations: list[Observation] = []

        cfg = getattr(ctx.config.checks, "graphql_introspection", None)
        if not cfg or not cfg.enabled:
            return CheckResult()

        if not ctx.transport:
            return CheckResult()

        paths_to_test = getattr(cfg, "paths", None) or DEFAULT_GRAPHQL_PATHS
        norm_origin = ctx.target.origin
        ts = ctx.current_iso_timestamp

        found_endpoint = False
        introspection_active = False
        active_path = ""
        type_names_summary: list[str] = []

        for p in paths_to_test:
            clean_path = "/" + p.lstrip("/")
            test_target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=clean_path,
            )

            try:
                resp = ctx.transport.request(
                    "POST",
                    test_target,
                    headers=[("Content-Type", "application/json")],
                    body=INTROSPECTION_QUERY.encode("utf-8"),
                )
            except Exception:
                continue

            # Check if this endpoint is a GraphQL endpoint
            body_text = (resp.body or b"").decode("utf-8", errors="replace")
            try:
                data = json.loads(body_text)
            except Exception:
                data = None

            if resp.status_code in (200, 400) and isinstance(data, dict):
                # Has GraphQL response structure
                if "data" in data or "errors" in data:
                    found_endpoint = True
                    active_path = clean_path

                    types_list = (
                        data.get("data", {})
                        .get("__schema", {})
                        .get("types", [])
                        if isinstance(data.get("data"), dict) and isinstance(data.get("data", {}).get("__schema"), dict)
                        else []
                    )

                    if isinstance(types_list, list) and len(types_list) > 0:
                        introspection_active = True
                        type_names_summary = [
                            t.get("name") for t in types_list if isinstance(t, dict) and t.get("name")
                        ][:10]
                        break

        if introspection_active:
            evidence_snippet = ", ".join(type_names_summary)[:200]
            obs = Observation(
                id=f"{ctx.run_id}-obs-graphql-{active_path.replace('/', '_')}",
                run_id=ctx.run_id,
                check=self.name,
                kind="graphql_schema_exposed",
                timestamp=ts,
                evidence={
                    "path": active_path,
                    "types_sample": type_names_summary,
                    "evidence_snippet": evidence_snippet,
                },
                body_truncated=False,
            )
            observations.append(obs)

            findings.append(
                Finding(
                    id=f"{ctx.run_id}-graphql-introspection-{active_path.replace('/', '_')}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity.medium,
                    confidence=Confidence.high,
                    rationale=f"GraphQL schema introspection is enabled at '{active_path}', exposing types: {evidence_snippet} (CWE-200)",
                    verification_predicate="graphql_introspection_disabled == True",
                    observation_ids=[obs.id],
                    reason_code="introspection_enabled",
                    timestamp=ts,
                    rule_id="graphql_introspection_enabled",
                    target_origin=norm_origin,
                    stable_key=f"graphql_introspection_{active_path}",
                    references=["CWE-200"],
                )
            )
        elif found_endpoint:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-graphql-introspection-disabled",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=f"GraphQL endpoint detected at '{active_path}' but introspection query was rejected or disabled",
                    verification_predicate="graphql_introspection_disabled == True",
                    observation_ids=[],
                    reason_code="introspection_disabled",
                    timestamp=ts,
                    rule_id="graphql_introspection_enabled",
                    target_origin=norm_origin,
                    stable_key="graphql_introspection",
                )
            )
        else:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-graphql-not-found",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale="No GraphQL endpoint responded to introspection probe on tested paths",
                    verification_predicate="graphql_introspection_disabled == True",
                    observation_ids=[],
                    reason_code="endpoint_not_found",
                    timestamp=ts,
                    rule_id="graphql_introspection_enabled",
                    target_origin=norm_origin,
                    stable_key="graphql_introspection",
                )
            )

        return CheckResult(findings=findings, observations=observations)
