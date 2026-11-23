"""IAST correlation check: gray-box confirmation via the in-app agent.

When the target application runs the ChallengerIASTMiddleware (challenger.iast),
this check proves — at the code level — whether attacker-controlled input
reaches a dangerous sink:

1. Query the agent endpoint with the shared API key (from the configured
   environment variable) to confirm the agent is live.
2. Fire requests carrying a unique canary at the configured probe paths.
3. Ask the agent whether the canary reached any watched sink.

A sink hit is code-level CONFIRMED proof of tainted data flow, with the
file and line where the sink fired. Agent present + canary untouched =
rejected. No agent = observation only (the check silently no-ops on
black-box targets).
"""

from __future__ import annotations

import json
import os
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import Target


class IASTCorrelationCheck(Check):
    name: str = "iast_correlation"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "iast_correlation", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()
        if not ctx.config.authorization.acknowledged:
            return CheckResult()
        if ctx.transport is None:
            return CheckResult()

        agent_path = getattr(cfg, "agent_path", "/.challenger-iast")
        key_env = getattr(cfg, "api_key_env", "CHALLENGER_IAST_KEY")
        api_key = os.environ.get(key_env, "")
        if not api_key:
            # Cannot authenticate to the agent — nothing provable.
            return CheckResult()

        probe_paths = list(getattr(cfg, "probe_paths", None) or ["/"])

        obs_id = f"{ctx.run_id}-obs-iast-{uuid.uuid4().hex[:6]}"
        finding_id = f"{ctx.run_id}-find-iast-{uuid.uuid4().hex[:6]}"
        stable_key = f"iast_{ctx.target.origin}"

        def agent_query(query: str) -> tuple[int, dict] | None:
            target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=f"{agent_path}?{query}",
            )
            try:
                resp = ctx.transport.request("GET", target)
            except Exception:
                return None
            try:
                return resp.status_code, json.loads(resp.body.decode("utf-8", errors="replace"))
            except (ValueError, UnicodeDecodeError):
                return resp.status_code, {}

        # 1. Is the agent live and is our key valid?
        advert = agent_query(f"key={api_key}")
        agent_present = bool(
            advert
            and (
                advert[0] == 403  # agent gate rejecting a bad/absent key
                or (advert[0] == 200 and advert[1].get("agent") == "challenger-iast")
            )
        )
        if advert is None or advert[0] != 200 or advert[1].get("agent") != "challenger-iast":
            # No agent (or wrong key): observation only, no finding.
            return CheckResult(
                observations=[
                    Observation(
                        id=obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="iast_agent_discovery",
                        evidence={
                            "agent_path": agent_path,
                            "agent_present": agent_present,
                            "key_accepted": bool(advert and advert[0] == 200
                                                 and advert[1].get("agent") == "challenger-iast"),
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        # 2. Fire canary probes at the configured paths.
        canary = f"challenger-iast-{uuid.uuid4().hex[:12]}"
        probed: list[str] = []
        for path in probe_paths:
            sep = "&" if "?" in path else "?"
            target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=f"{path}{sep}q={canary}",
            )
            try:
                ctx.transport.request("GET", target)
                probed.append(path)
            except Exception:
                pass

        # 3. Ask the agent what the canary touched.
        report = agent_query(f"key={api_key}&token={canary}")
        hits = report[1].get("hits", []) if report and report[0] == 200 else []

        observations = [
            Observation(
                id=obs_id,
                run_id=ctx.run_id,
                check=self.name,
                kind="iast_correlation",
                evidence={
                    "agent_path": agent_path,
                    "canary": canary,
                    "probed_paths": probed,
                    "sink_hits": hits[:20],
                    "sink_hit_count": len(hits),
                },
                timestamp=ctx.current_iso_timestamp,
            )
        ]

        findings: list[Finding] = []
        if hits:
            first = hits[0]
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity.high,
                    confidence=Confidence.high,
                    rationale=(
                        f"Gray-box agent confirmed attacker-controlled input reached "
                        f"dangerous sink {first['sink']} at {first['file']}:{first['line']} "
                        f"({len(hits)} sink hit(s) total). The canary was injected "
                        f"unauthenticated via query parameter."
                    ),
                    verification_predicate="iast_agent_reports_canary_in_sink_locals",
                    observation_ids=[obs_id],
                    reason_code="iast_sink_reached",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="iast_sink_reached",
                    target_origin=ctx.target.origin,
                    stable_key=stable_key,
                    references=["CWE-74", "OWASP-A03:2021"],
                )
            )
        else:
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.medium,
                    rationale=(
                        f"Gray-box agent is live but the canary did not reach any watched "
                        f"sink via probed paths {probed}. Only the probed paths are "
                        "covered by this verdict."
                    ),
                    verification_predicate="iast_agent_reports_canary_in_sink_locals",
                    observation_ids=[obs_id],
                    reason_code="iast_canary_no_sink",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="iast_sink_reached",
                    target_origin=ctx.target.origin,
                    stable_key=stable_key,
                    references=["CWE-74"],
                )
            )

        return CheckResult(observations=observations, findings=findings)
