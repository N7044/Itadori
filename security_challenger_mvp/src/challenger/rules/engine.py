"""Rule engine check: executes data-driven rules against scan targets.

Execution discipline:
- every request goes through the pinned, scope-gated transport;
- per-rule request budgets are enforced (logical requests attempted);
- identical requests across rules are clustered: one network fetch, many rules;
- a rule is confirmed only when its matchers (or extractor evidence) say so,
  rejected when every request was honestly evaluated and nothing matched,
  inconclusive when budgets or errors prevented full evaluation.
"""

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any
import urllib.parse
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.killchain import phase_index
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.soft404 import Soft404Baseline, Soft404Cache
from challenger.net.transport import NetworkResponse, Target
from challenger.rules.extractor import run_extractors, sanitize_evidence_text
from challenger.rules.fuzzer import expand_request_variants
from challenger.rules.matcher import ResponseView, evaluate_matchers
from challenger.rules.model import (
    Rule,
    RuleLoadError,
    builtin_rules_directory,
    load_rules_from_paths,
)

_BASE_URL_TOKEN = "{{BaseURL}}"
_CALLBACK_MARKER = "{{CallbackURL}}"
_WERKZEUG_PIN_LOCKED_RE = re.compile(
    r"(?:EVALEX_TRUSTED\s*=\s*false|Console\s+Locked|class\s*=\s*[\"'][^\"']*pin-prompt)",
    re.IGNORECASE,
)
_WERKZEUG_UNLOCKED_RE = re.compile(r"EVALEX_TRUSTED\s*=\s*true", re.IGNORECASE)


def _werkzeug_pin_locked(body_text: str) -> tuple[bool, bool]:
    """Return ``(is_pin_locked, explicit_evalex_trusted_true)`` for Werkzeug consoles."""
    if _WERKZEUG_PIN_LOCKED_RE.search(body_text or ""):
        return True, False
    if _WERKZEUG_UNLOCKED_RE.search(body_text or ""):
        return False, True
    return False, False


def rule_uses_oob(rule: Rule) -> bool:
    """True when any request block references the {{CallbackURL}} marker."""
    for req in rule.requests:
        if any(_CALLBACK_MARKER in p for p in req.paths):
            return True
        if req.body and _CALLBACK_MARKER in req.body:
            return True
        if any(_CALLBACK_MARKER in v for v in req.headers.values()):
            return True
    return False


def build_target(base: Target, raw_path: str) -> Target:
    """Resolve a rule path ({{BaseURL}}-prefixed or absolute) onto the base target."""

    path_part = raw_path[len(_BASE_URL_TOKEN):] if raw_path.startswith(_BASE_URL_TOKEN) else raw_path
    split = urllib.parse.urlsplit(path_part)
    return Target(
        scheme=base.scheme,
        hostname=base.hostname,
        port=base.port,
        path=split.path or "/",
        query=split.query or "",
    )


def _cache_key(
    method: str,
    target: Target,
    headers: dict[str, str],
    body: str | None,
    follow_redirects: bool,
) -> tuple:
    return (
        method,
        target.scheme,
        target.hostname,
        target.port,
        target.path,
        target.query,
        tuple(sorted((k.lower(), v) for k, v in headers.items())),
        body or "",
        follow_redirects,
    )


class RuleEngineCheck:
    """Data-driven detection engine: rules as YAML, verdicts from evidence."""

    name = "rule_engine"
    required = False

    def __init__(
        self,
        rules: list[Rule] | None = None,
        load_errors: list[RuleLoadError] | None = None,
    ) -> None:
        self._injected_rules = rules
        self._injected_errors = load_errors

    def _load(self, ctx: CheckContext) -> tuple[list[Rule], list[RuleLoadError]]:
        if self._injected_rules is not None:
            return self._injected_rules, list(self._injected_errors or [])
        cfg = ctx.config.checks.rule_engine
        paths: list[Path] = []
        if cfg.use_builtin:
            paths.append(builtin_rules_directory())
        paths.extend(Path(p) for p in cfg.rule_paths)
        return load_rules_from_paths(paths)

    def run(self, ctx: CheckContext) -> CheckResult:  # noqa: C901 - linear pipeline
        cfg = getattr(ctx.config.checks, "rule_engine", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()
        if ctx.transport is None:
            return CheckResult()

        rules, load_errors = self._load(ctx)
        if cfg.strict and load_errors:
            details = "; ".join(f"{e.path}: {e.error}" for e in load_errors[:5])
            raise ValueError(
                f"rule engine strict mode: {len(load_errors)} rule file(s) failed validation: {details}"
            )
        observations: list[Observation] = []
        findings: list[Finding] = []

        for error in load_errors:
            findings.append(
                Finding(
                    id=f"{ctx.run_id}-rule-engine-load-error-{uuid.uuid4().hex[:8]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.error,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=f"Rule file failed validation and was not executed: {error.error}",
                    verification_predicate="rule_file_valid == True",
                    observation_ids=[],
                    reason_code="rule_load_error",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="rule_load_error",
                    target_origin=ctx.target.origin,
                    stable_key=error.path,
                )
            )

        max_phase = ctx.config.kill_chain.max_phase
        eligible = [r for r in rules if phase_index(r.phase) <= phase_index(max_phase)]
        skipped_phase = len(rules) - len(eligible)

        # Out-of-band channel: one shared listener for the whole run, created
        # only when some rule actually uses the {{CallbackURL}} marker.
        oob_listener = None
        oob_session = None
        if any(rule_uses_oob(r) for r in eligible):
            from challenger.oob import CallbackListener, OOBSession

            oob_listener = CallbackListener()
            oob_session = OOBSession(oob_listener)

        cache: dict[tuple, NetworkResponse | Exception] = {}
        soft_404_cache = (
            ctx.soft_404_cache if getattr(ctx, "soft_404_cache", None) is not None else Soft404Cache()
        )
        stats = {
            "requests_fired": 0,
            "cache_hits": 0,
            "budget_stops": 0,
            "catchall_suppressed": 0,
            "rules_skipped_budget": 0,
        }
        skipped_budget_rules: list[dict[str, Any]] = []
        remaining_total: int | None = getattr(cfg, "max_total_requests", None)

        try:
            for rule in eligible:
                per_rule_limit = min(rule.max_requests, cfg.max_rule_requests)
                if remaining_total is not None:
                    budget = min(per_rule_limit, max(0, remaining_total))
                    limit_source = (
                        "max_total_requests"
                        if remaining_total < per_rule_limit
                        else ("max_rule_requests" if cfg.max_rule_requests < rule.max_requests else "rule.max_requests")
                    )
                else:
                    budget = per_rule_limit
                    limit_source = (
                        "max_rule_requests" if cfg.max_rule_requests < rule.max_requests else "rule.max_requests"
                    )
                outcome = self._run_rule(
                    rule,
                    ctx,
                    budget,
                    cache,
                    stats,
                    soft_404_cache=soft_404_cache,
                    limit_source=limit_source,
                    oob_session=oob_session,
                    oob_wait=getattr(cfg, "oob_wait_seconds", 2.0),
                )
                observations.extend(outcome["observations"])
                findings.append(outcome["finding"])
                if remaining_total is not None:
                    remaining_total = max(0, remaining_total - outcome["attempted"])
                if outcome.get("skipped_budget"):
                    stats["rules_skipped_budget"] += 1
                    skipped_budget_rules.append(outcome["skipped_budget"])
        finally:
            if oob_listener is not None:
                oob_listener.close()

        observations.append(
            Observation(
                id=f"{ctx.run_id}-obs-rule-engine-summary",
                run_id=ctx.run_id,
                check=self.name,
                kind="rule_engine_summary",
                timestamp=ctx.current_iso_timestamp,
                evidence={
                    "target": ctx.target.origin + ctx.target.path,
                    "rules_loaded": len(rules),
                    "rules_executed": len(eligible) - len(skipped_budget_rules),
                    "rules_skipped_phase": skipped_phase,
                    "skipped_budget_rules": skipped_budget_rules,
                    "load_errors": len(load_errors),
                    **stats,
                },
            )
        )

        return CheckResult(observations=observations, findings=findings)

    def _run_rule(
        self,
        rule: Rule,
        ctx: CheckContext,
        budget: int,
        cache: dict[tuple, NetworkResponse | Exception],
        stats: dict[str, int],
        soft_404_cache: Soft404Cache | None = None,
        limit_source: str = "rule.max_requests",
        oob_session: Any = None,
        oob_wait: float = 2.0,
    ) -> dict[str, Any]:
        observations: list[Observation] = []
        attempted = 0
        evaluated = 0
        errored = 0
        matched = False
        matched_path = ""
        matched_body_text = ""
        matcher_hits: list[str] = []
        extractor_outputs: dict[str, list[str]] = {}
        hit_budget_limit = False

        # Blind-vulnerability channel: mint a unique callback URL for this rule
        # and substitute it into the request blocks. The verdict waits for the
        # target (or something it talks to) to call back.
        oob_token: str | None = None
        oob_hit: Any = None
        if oob_session is not None and rule_uses_oob(rule):
            oob_token = oob_session.new_token()
            callback_url = oob_session.callback_url(oob_token)
            rule = rule.model_copy(
                update={
                    "requests": [
                        req.model_copy(
                            update={
                                "paths": [p.replace(_CALLBACK_MARKER, callback_url) for p in req.paths],
                                "body": (req.body.replace(_CALLBACK_MARKER, callback_url) if req.body else req.body),
                                "headers": {k: v.replace(_CALLBACK_MARKER, callback_url) for k, v in req.headers.items()},
                            }
                        )
                        for req in rule.requests
                    ]
                }
            )

        # Expand fuzzing blocks once: variants drive both the request loop and
        # the honest "fully evaluated" accounting in the verdict.
        planned: list[tuple[Any, list[tuple[list[str], dict[str, str], str | None, str]]]] = [
            (request, expand_request_variants(request)) for request in rule.requests
        ]
        total_planned = sum(len(paths) for _, variants in planned for paths, _, _, _ in variants)

        for request, variants in planned:
            if matched and request.stop_at_first_match:
                break
            for variant_paths, variant_headers, variant_body, variant_label in variants:
                if matched and request.stop_at_first_match:
                    break
                for raw_path in variant_paths:
                    if matched and request.stop_at_first_match:
                        break
                    if attempted >= budget:
                        stats["budget_stops"] += 1
                        hit_budget_limit = True
                        break
                    attempted += 1

                    target = build_target(ctx.target, raw_path)
                    body_bytes = variant_body.encode("utf-8") if variant_body else None
                    key = _cache_key(
                        request.method, target, variant_headers, variant_body, request.follow_redirects
                    )

                    cached = key in cache
                    if cached:
                        stats["cache_hits"] += 1
                        response_or_exc = cache[key]
                    else:
                        try:
                            response_or_exc = ctx.transport.request(  # type: ignore[union-attr]
                                request.method,
                                target,
                                headers=dict(variant_headers) or None,
                                body=body_bytes,
                                follow_redirects=request.follow_redirects,
                            )
                        except Exception as exc:  # network/policy failure recorded honestly
                            response_or_exc = exc
                        cache[key] = response_or_exc
                        stats["requests_fired"] += 1

                    obs_id = f"{ctx.run_id}-obs-rule-{uuid.uuid4().hex[:8]}"
                    fuzz_evidence: dict[str, Any] = (
                        {"attack": request.attack, "payload": variant_label}
                        if variant_label
                        else {}
                    )

                    if isinstance(response_or_exc, Exception):
                        errored += 1
                        observations.append(
                            Observation(
                                id=obs_id,
                                run_id=ctx.run_id,
                                check=self.name,
                                kind="rule_request",
                                timestamp=ctx.current_iso_timestamp,
                                evidence={
                                    "rule_id": rule.id,
                                    "method": request.method,
                                    "path": target.path,
                                    "error": type(response_or_exc).__name__,
                                    "cached": cached,
                                    **fuzz_evidence,
                                },
                            )
                        )
                        continue

                    evaluated += 1
                    view_resp = response_or_exc
                    for hk, hv in variant_headers.items():
                        if hk.lower() == "range":
                            import re as _re
                            rm = _re.match(r"^\s*bytes\s*=\s*0-(\d+)\s*$", hv, _re.IGNORECASE)
                            if rm:
                                cap = int(rm.group(1)) + 1
                                if len(view_resp.body) > cap:
                                    view_resp = NetworkResponse(
                                        status_code=view_resp.status_code,
                                        headers=view_resp.headers,
                                        body=view_resp.body[:cap],
                                        final_url=view_resp.final_url,
                                        body_truncated=True,
                                        hop_chain=view_resp.hop_chain,
                                        elapsed_ms=view_resp.elapsed_ms,
                                    )
                            break
                    view = ResponseView.from_response(view_resp)
                    block_matched, hits = evaluate_matchers(
                        request.matchers, view, condition=request.matchers_condition
                    )
                    internal_extracts, output_extracts = run_extractors(request.extractors, view)
                    # A matcher-less request block counts as matched when an extractor
                    # produced evidence (documented engine semantics).
                    if not request.matchers and output_extracts:
                        block_matched = True
                        hits = ["extractor_evidence"]

                    catchall_reason: str | None = None
                    has_content_signature = any(
                        m.part in ("body", "raw") and m.type in ("word", "regex", "dsl")
                        for m in request.matchers
                    )
                    should_check_baseline = (
                        block_matched
                        and soft_404_cache is not None
                        and ctx.transport is not None
                        and request.matchers
                        and (has_content_signature or target.path != "/")
                    )
                    if should_check_baseline:
                        baseline = soft_404_cache.get_or_fetch(ctx.target, ctx.transport)
                        if baseline.matches_response(view.status_code, view.body, probed_path=target.path):
                            block_matched = False
                            hits = []
                            catchall_reason = "catchall_baseline_match"
                        elif (
                            has_content_signature
                            and baseline.available
                            and baseline.response is not None
                        ):
                            baseline_view = ResponseView.from_response(baseline.response)
                            base_hit, _ = evaluate_matchers(
                                request.matchers,
                                baseline_view,
                                condition=request.matchers_condition,
                            )
                            if base_hit:
                                block_matched = False
                                hits = []
                                catchall_reason = "catchall_signature_in_baseline"
                        if catchall_reason is not None:
                            stats["catchall_suppressed"] = stats.get("catchall_suppressed", 0) + 1

                    obs_evidence = {
                        "rule_id": rule.id,
                        "method": request.method,
                        "path": target.path,
                        "status_code": view.status_code,
                        "content_length": len(view.body),
                        "matched": block_matched,
                        "matcher_hits": hits,
                        "extractors": output_extracts,
                        "snippet": (
                            sanitize_evidence_text(view.body_text) if block_matched else None
                        ),
                        "cached": cached,
                        **fuzz_evidence,
                    }
                    if rule.id == "werkzeug-console-exposure" and block_matched:
                        pin_locked, _ = _werkzeug_pin_locked(view.body_text)
                        obs_evidence["pin_locked"] = pin_locked
                    if catchall_reason is not None:
                        obs_evidence["catchall_suppressed"] = True
                        obs_evidence["catchall_reason"] = catchall_reason

                    observations.append(
                        Observation(
                            id=obs_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            kind="rule_request",
                            timestamp=ctx.current_iso_timestamp,
                            evidence=obs_evidence,
                            body_truncated=len(view.body) > 200,
                        )
                    )

                    if block_matched and not matched:
                        matched = True
                        matched_path = target.path
                        matched_body_text = view.body_text
                        matcher_hits = hits
                        extractor_outputs = output_extracts
                        if (
                            rule.id in ("openapi-json-exposure", "swagger-json-exposure", "openapi-yaml-exposure")
                            and getattr(ctx, "openapi_docs", None) is not None
                        ):
                            base_netloc = (
                                ctx.target.hostname
                                if (ctx.target.scheme == "https" and ctx.target.port == 443)
                                or (ctx.target.scheme == "http" and ctx.target.port == 80)
                                else f"{ctx.target.hostname}:{ctx.target.port}"
                            )
                            ctx.openapi_docs.append((f"{ctx.target.scheme}://{base_netloc}{target.path}", view.body_text))

        # Blind confirmation: matchers said nothing — did the target call back?
        if oob_token is not None and not matched and oob_session is not None:
            oob_hit = oob_session.wait_hit(oob_token, oob_wait)
            if oob_hit is not None:
                matched = True
                matched_path = "(oob-callback)"
                matcher_hits = ["oob_callback_received"]
                observations.append(
                    Observation(
                        id=f"{ctx.run_id}-obs-rule-oob-{uuid.uuid4().hex[:8]}",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="oob_callback_received",
                        timestamp=ctx.current_iso_timestamp,
                        evidence={
                            "rule_id": rule.id,
                            "callback_token": oob_token,
                            "hit_method": oob_hit.method,
                            "hit_path": oob_hit.path,
                            "hit_client_ip": oob_hit.client_ip,
                            "hit_timestamp": oob_hit.timestamp,
                        },
                    )
                )

        budget_skipped_entry: dict[str, Any] | None = None
        if (
            not matched
            and total_planned > 0
            and (
                budget <= 0
                or (hit_budget_limit and limit_source in ("max_rule_requests", "max_total_requests"))
            )
        ):
            budget_skipped_entry = {
                "rule_id": rule.id,
                "status": "skipped: budget",
                "reason": limit_source,
                "attempted": attempted,
                "planned": total_planned,
            }

        findings = self._verdict(
            rule=rule,
            ctx=ctx,
            attempted=attempted,
            evaluated=evaluated,
            errored=errored,
            matched=matched,
            matched_path=matched_path,
            matched_body_text=matched_body_text,
            matcher_hits=matcher_hits,
            extractor_outputs=extractor_outputs,
            total_paths=total_planned,
            oob_hit=oob_hit,
            budget_skipped_entry=budget_skipped_entry,
        )
        return {
            "observations": observations,
            "finding": findings,
            "attempted": attempted,
            "skipped_budget": budget_skipped_entry,
        }

    def _verdict(
        self,
        *,
        rule: Rule,
        ctx: CheckContext,
        attempted: int,
        evaluated: int,
        errored: int,
        matched: bool,
        matched_path: str,
        matcher_hits: list[str],
        extractor_outputs: dict[str, list[str]],
        matched_body_text: str = "",
        total_paths: int | None = None,
        oob_hit: Any = None,
        budget_skipped_entry: dict[str, Any] | None = None,
    ) -> Finding:
        references = list(rule.info.references)
        if rule.info.cwe_id and rule.info.cwe_id not in references:
            references.append(rule.info.cwe_id)

        base: dict[str, Any] = dict(
            id=f"{ctx.run_id}-rule-{rule.id}-{uuid.uuid4().hex[:8]}",
            run_id=ctx.run_id,
            check=self.name,
            confidence=Confidence(rule.info.confidence),
            observation_ids=[],
            timestamp=ctx.current_iso_timestamp,
            rule_id=rule.id,
            target_origin=ctx.target.origin,
            references=references,
            kill_chain_phase=rule.phase,
        )

        if total_paths is None:
            total_paths = sum(len(r.paths) for r in rule.requests)

        if matched:
            if oob_hit is not None:
                return Finding(
                    **base,
                    status=FindingStatus.confirmed,
                    severity=Severity(rule.info.severity),
                    rationale=(
                        f"Rule '{rule.id}' confirmed out-of-band: {rule.info.name}. "
                        f"The target (or a system it talks to) called back to the "
                        f"controlled listener from {oob_hit.client_ip}."
                    ),
                    reason_code="oob_callback_received",
                    verification_predicate=f"oob_callback('{rule.id}') == True",
                    stable_key=f"{rule.id}:{matched_path}",
                )
            effective_severity = Severity(rule.info.severity)
            extra_note = ""
            if rule.id == "werkzeug-console-exposure":
                pin_locked, explicit_trusted = _werkzeug_pin_locked(matched_body_text)
                if pin_locked:
                    effective_severity = Severity.medium
                    extra_note = (
                        " PIN-locked console detected (Console Locked / EVALEX_TRUSTED=false); "
                        "downgraded from critical because unauthenticated RCE requires leaking "
                        "or brute-forcing the Werkzeug startup PIN."
                    )
                elif explicit_trusted:
                    extra_note = " Unlocked console confirmed (EVALEX_TRUSTED=true); no PIN required."
                else:
                    extra_note = " No PIN-lock prompt observed (EVALEX enabled without Console Locked marker)."
            return Finding(
                **base,
                status=FindingStatus.confirmed,
                severity=effective_severity,
                rationale=(
                    f"Rule '{rule.id}' matched: {rule.info.name}. "
                    f"Evidence: {', '.join(matcher_hits) or 'extractor evidence'}.{extra_note}"
                ),
                reason_code="rule_matched",
                verification_predicate=f"rule_match('{rule.id}', '{matched_path}') == True",
                stable_key=f"{rule.id}:{matched_path}",
            )

        if evaluated > 0 and errored == 0 and attempted >= total_paths:
            return Finding(
                **base,
                status=FindingStatus.rejected,
                severity=None,
                rationale=(
                    f"Rule '{rule.id}' did not match ({rule.info.name}); "
                    f"{evaluated} request(s) probed and answered"
                ),
                reason_code="rule_not_matched",
                verification_predicate=f"rule_match('{rule.id}', target) == False",
                stable_key=rule.id,
            )

        if evaluated == 0 and errored > 0:
            return Finding(
                **base,
                status=FindingStatus.error,
                severity=None,
                rationale=(
                    f"Rule '{rule.id}' could not be evaluated: all {errored} request(s) failed"
                ),
                reason_code="request_failed",
                verification_predicate="request_successful == True",
                stable_key=rule.id,
            )

        if budget_skipped_entry is not None:
            return Finding(
                **base,
                status=FindingStatus.inconclusive,
                severity=None,
                rationale=(
                    f"Rule '{rule.id}' skipped: budget ({budget_skipped_entry['reason']}; "
                    f"{attempted}/{total_paths} paths attempted, {evaluated} ok)"
                ),
                reason_code="skipped_budget",
                verification_predicate=f"rule_within_budget('{rule.id}') == True",
                stable_key=rule.id,
            )

        return Finding(
            **base,
            status=FindingStatus.inconclusive,
            severity=None,
            rationale=(
                f"Rule '{rule.id}' partially evaluated: {evaluated} ok, {errored} failed, "
                f"{attempted}/{total_paths} paths attempted"
            ),
            reason_code="partial_evaluation",
            verification_predicate=f"rule_fully_evaluated('{rule.id}') == True",
            stable_key=rule.id,
        )
