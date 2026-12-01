import re
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import Target
from challenger.verification.refute import apply_outcome, refute_gate

SQLI_SIGNATURES: dict[str, list[str]] = {
    "sqlite": [
        "unrecognized token",
        "near \"\": syntax error",
        "near \"'\": syntax error",
        "sqlite3.operationalerror",
        "incomplete input",
        "sqlite error",
    ],
    "mysql": [
        "you have an error in your sql syntax",
        "warning: mysql",
        "valid mysql result",
        "check the manual that corresponds to your mysql server version",
        "mysqlfunc",
    ],
    "postgresql": [
        "postgresql query failed",
        "pg_query()",
        "syntax error at or near",
        "psycopg2.errors",
        "pg_exec()",
    ],
    "mssql": [
        "unclosed quotation mark after the character string",
        "microsoft ole db provider for sql server",
        "driver][sql server",
        "syntax error in string in query expression",
    ],
    "oracle": [
        "ora-00933",
        "ora-00936",
        "ora-01756",
        "ora-00907",
        "ora-06512",
        "quoted string not properly terminated",
        "sql command not properly ended",
        "oracle error",
        "oracle.jdbc",
        "ociexecute(",
    ],
}

_ORA_CODE_RE = re.compile(r"\bora-\d{4,5}\b")


def detect_signatures(body_text: str) -> set[str]:
    """Search body text for known database error patterns.

    Returns a set of matched pattern identifiers (e.g. 'sqlite:unrecognized token').
    Never extracts or returns sensitive schema or user data.
    """
    matched = set()
    body_lower = body_text.lower()
    for db, patterns in SQLI_SIGNATURES.items():
        for pat in patterns:
            if pat in body_lower:
                matched.add(f"{db}:{pat}")
    for m in _ORA_CODE_RE.finditer(body_lower):
        matched.add(f"oracle:{m.group(0)}")
    return matched


class SQLiErrorBasedCheck(Check):
    """Error-Based SQL Injection Detection Check.

    SAFETY & OPERATIONAL GUARANTEES:
    - Disabled by default; requires explicit opt-in (checks.sqli.enabled) and authorization.acknowledged.
    - SYNTAX-ONLY PROBING: Sends only a single quote (') to trigger standard syntax parsing errors.
    - NEVER sends data-modifying commands (no INSERT, UPDATE, DELETE, DROP).
    - NEVER sends data-extraction queries (no UNION SELECT).
    - NEVER sends time-based sleep payloads (e.g. pg_sleep, sleep, waitfor) against targets by default.
      Any timing probe requires separate explicit opt-in (checks.sqli.timing_probe_enabled).
    - Only tests parameters explicitly present in target query string or config list.
    - Evidence stores ONLY the matched signature names (e.g. 'sqlite:syntax error'). Full error dumps,
      stack traces, or database responses are NEVER stored to prevent schema leakage.
    """

    name: str = "sqli"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        if not getattr(ctx.config.checks, "sqli", None) or not ctx.config.checks.sqli.enabled:
            return CheckResult()

        if not ctx.config.authorization.acknowledged:
            return CheckResult(
                findings=[
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="authorization_required",
                        message="Active injection testing requires explicit authorization.acknowledged=true",
                    )
                ]
            )

        if ctx.transport is None:
            return CheckResult(
                findings=[
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="transport_unavailable",
                        message="Transport not provided in check context",
                    )
                ]
            )

        # 1. Identify candidate parameters
        candidate_params: list[str] = []
        if ctx.target.query:
            qsl = urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            for k, _ in qsl:
                if k not in candidate_params:
                    candidate_params.append(k)

        config_params = getattr(ctx.config.checks.sqli, "parameters", None) or []
        for p in config_params:
            if p not in candidate_params:
                candidate_params.append(p)

        if not candidate_params:
            return CheckResult()

        # 2. Baseline request verification and baseline signature inspection
        baseline_resp = ctx.response
        if baseline_resp is None:
            try:
                baseline_resp = ctx.transport.request("GET", ctx.target)
            except Exception as exc:
                return CheckResult(
                    findings=[
                        make_error_finding(
                            ctx,
                            check_name=self.name,
                            reason_code="baseline_request_failed",
                            message=f"Baseline request failed: {exc}",
                        )
                    ]
                )

        baseline_text = baseline_resp.body.decode("utf-8", errors="replace")
        baseline_sigs = detect_signatures(baseline_text)

        observations: list[Observation] = []
        findings: list[Finding] = []

        # 3. Probe each parameter with syntax-only single quote
        for param in candidate_params:
            existing_qsl = (
                urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
                if ctx.target.query
                else []
            )

            has_param = False
            new_qsl: list[tuple[str, str]] = []
            for k, v in existing_qsl:
                if k == param:
                    # Append single quote to existing value
                    new_qsl.append((k, f"{v}'"))
                    has_param = True
                else:
                    new_qsl.append((k, v))
            if not has_param:
                new_qsl.append((param, "'"))

            probe_query = urllib.parse.urlencode(new_qsl)
            probe_target = Target(
                scheme=ctx.target.scheme,
                hostname=ctx.target.hostname,
                port=ctx.target.port,
                path=ctx.target.path,
                query=probe_query,
            )

            try:
                probe_resp = ctx.transport.request("GET", probe_target)
            except Exception as exc:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-sqli-{param}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_probe_error",
                    evidence={
                        "parameter": param,
                        "error": str(exc),
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(err_obs)
                findings.append(
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="probe_request_failed",
                        message=f"SQLi syntax probe for parameter '{param}' failed: {exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            probe_text = probe_resp.body.decode("utf-8", errors="replace")
            probe_sigs = detect_signatures(probe_text)

            obs_id = f"{ctx.run_id}-obs-sqli-{param}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-sqli-{param}"
            stable_key = f"sqli_{param}"

            new_sigs = probe_sigs - baseline_sigs
            if new_sigs:
                # Database error signatures detected in probe that were not in baseline -> Confirmed
                matched_list = sorted(list(new_sigs))
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_error_signature_detected",
                    evidence={
                        "parameter": param,
                        "matched_signatures": matched_list,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                status = FindingStatus.confirmed
                severity = Severity.high
                reason_code = "sqli_error_signature_detected"
                rationale = f"Database error signature ({', '.join(matched_list)}) detected upon syntax probe for parameter '{param}'"
                outcome = refute_gate(
                    ctx,
                    param=param,
                    signal_fn=lambda r: bool(
                        detect_signatures(r.body.decode("utf-8", errors="replace"))
                        & set(matched_list)
                    ),
                )
                if outcome is not None:
                    obs.evidence["refute_votes"] = [
                        {"name": v.name, "reproduced_signal": v.reproduced_signal, "detail": v.detail}
                        for v in outcome.votes
                    ]
                    status, severity, reason_code, rationale = apply_outcome(
                        status, severity, reason_code, rationale, outcome
                    )

                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=status,
                        severity=severity,
                        confidence=Confidence.high,
                        rationale=rationale,
                        verification_predicate="new_database_error_signatures_detected == True",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="sqli_error_based",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )
            elif baseline_sigs:
                # Ambiguous: error signature already present in baseline response
                baseline_list = sorted(list(baseline_sigs))
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_baseline_error_present",
                    evidence={
                        "parameter": param,
                        "baseline_signatures": baseline_list,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.low,
                        rationale=f"Database error signatures were already present in baseline response for parameter '{param}'; cannot confirm probe causality",
                        verification_predicate="database_error_signatures_in_baseline == True",
                        observation_ids=[obs_id],
                        reason_code="sqli_error_in_baseline",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="sqli_error_based",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )
            else:
                # No signatures detected -> Rejected
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_no_error_detected",
                    evidence={
                        "parameter": param,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale="No database error signature observed in the tested response; this does not show the parameter is safe.",
                        verification_predicate="database_error_signatures_detected == False",
                        observation_ids=[obs_id],
                        reason_code="no_sqli_signature_detected",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="sqli_error_based",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                    )
                )

        # 4. Optional Boolean-Pair SQLi Comparison Mode (Task J2)
        boolean_enabled = getattr(ctx.config.checks.sqli, "boolean_pair_enabled", False)
        if boolean_enabled:
            soft404 = ctx.get_soft404_baseline()
            for param in candidate_params:
                existing_qsl = (
                    urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
                    if ctx.target.query
                    else []
                )
                curr_val = ""
                for k, v in existing_qsl:
                    if k == param:
                        curr_val = v
                        break
                base_val = curr_val if curr_val else "1"

                def _make_bool_target(payload_val: str) -> Target:
                    qsl: list[tuple[str, str]] = []
                    found_k = False
                    for k, v in existing_qsl:
                        if k == param:
                            qsl.append((k, payload_val))
                            found_k = True
                        else:
                            qsl.append((k, v))
                    if not found_k:
                        qsl.append((param, payload_val))
                    return Target(
                        scheme=ctx.target.scheme,
                        hostname=ctx.target.hostname,
                        port=ctx.target.port,
                        path=ctx.target.path,
                        query=urllib.parse.urlencode(qsl),
                    )

                bool_pairs = [
                    ("numeric", f"{base_val} AND 1=1", f"{base_val} AND 1=2"),
                    ("single_quote", f"{base_val}' AND '1'='1", f"{base_val}' AND '1'='2"),
                    ("double_quote", f'{base_val}" AND "1"="1', f'{base_val}" AND "1"="2'),
                ]

                bool_obs_id = f"{ctx.run_id}-obs-bool-sqli-{param}-{uuid.uuid4().hex[:6]}"
                bool_find_id = f"{ctx.run_id}-find-bool-sqli-{param}"
                bool_stable_key = f"sqli_boolean_{param}"

                matched_bool = None
                last_stats = None
                status_base, len_base = baseline_resp.status_code, len(baseline_resp.body or b"")

                for quote_style, val_true, val_false in bool_pairs:
                    try:
                        resp_true = ctx.transport.request("GET", _make_bool_target(val_true))
                        resp_false = ctx.transport.request("GET", _make_bool_target(val_false))
                    except Exception:
                        continue

                    status_true, len_true = resp_true.status_code, len(resp_true.body or b"")
                    status_false, len_false = resp_false.status_code, len(resp_false.body or b"")
                    last_stats = (status_true, status_false, len_true, len_false)

                    if soft404 is not None and (
                        soft404.matches_response(status_true, resp_true.body, probed_path=ctx.target.path)
                        and soft404.matches_response(status_false, resp_false.body, probed_path=ctx.target.path)
                    ):
                        continue

                    true_matches_base = (status_true == status_base) and (
                        abs(len_true - len_base) <= max(50, int(len_base * 0.1))
                    )
                    status_diff = status_false != status_true
                    length_diff = (abs(len_true - len_false) >= 20) and (
                        len_true == 0 or len_false == 0 or abs(len_true - len_false) / max(len_true, 1) >= 0.1
                    )
                    if true_matches_base and (status_diff or length_diff):
                        matched_bool = (
                            quote_style,
                            val_true,
                            val_false,
                            status_true,
                            status_false,
                            len_true,
                            len_false,
                        )
                        break

                if matched_bool is not None:
                    quote_style, val_true, val_false, status_true, status_false, len_true, len_false = matched_bool
                    obs_bool = Observation(
                        id=bool_obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="sqli_boolean_differential",
                        evidence={
                            "parameter": param,
                            "quote_style": quote_style,
                            "true_status": status_true,
                            "false_status": status_false,
                            "true_length": len_true,
                            "false_length": len_false,
                            "baseline_status": status_base,
                            "baseline_length": len_base,
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(obs_bool)

                    b_status = FindingStatus.confirmed
                    b_severity = Severity.medium
                    b_reason = "boolean_differential_response"
                    b_rationale = (
                        f"Parameter '{param}' exhibited a significant response differential between "
                        f"boolean-true ('{val_true}') and boolean-false ('{val_false}') {quote_style} comparison probes "
                        f"(status {status_true} vs {status_false}, length {len_true} vs {len_false}) (CWE-89)"
                    )
                    outcome_bool = refute_gate(
                        ctx,
                        param=param,
                        signal_fn=lambda r, fs=status_false: (
                            (r.status_code >= 400 and r.status_code == fs)
                            or bool(detect_signatures(r.body.decode("utf-8", errors="replace")))
                        ),
                    )
                    if outcome_bool is not None:
                        obs_bool.evidence["refute_votes"] = [
                            {"name": v.name, "reproduced_signal": v.reproduced_signal, "detail": v.detail}
                            for v in outcome_bool.votes
                        ]
                        b_status, b_severity, b_reason, b_rationale = apply_outcome(
                            b_status, b_severity, b_reason, b_rationale, outcome_bool
                        )

                    findings.append(
                        Finding(
                            id=bool_find_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=b_status,
                            severity=b_severity,
                            confidence=Confidence.medium,
                            rationale=b_rationale,
                            verification_predicate="boolean_comparison_probes_yield_differential == True",
                            observation_ids=[obs_bool.id],
                            reason_code=b_reason,
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="sqli_boolean_differential",
                            target_origin=ctx.target.origin,
                            stable_key=bool_stable_key,
                            references=["CWE-89"],
                        )
                    )
                elif last_stats is not None:
                    status_true, status_false, len_true, len_false = last_stats
                    findings.append(
                        Finding(
                            id=bool_find_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.rejected,
                            severity=None,
                            confidence=Confidence.high,
                            rationale=f"No boolean comparison response differential observed for parameter '{param}' (status {status_true}/{status_false}, length {len_true}/{len_false})",
                            verification_predicate="boolean_comparison_probes_yield_differential == True",
                            observation_ids=[],
                            reason_code="no_boolean_differential",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="sqli_boolean_differential",
                            target_origin=ctx.target.origin,
                            stable_key=bool_stable_key,
                        )
                    )

        # 5. Optional Time-Based Blind SQLi Mode.
        # Gated on timing_probe_enabled. Sends bounded delay payloads (max 5s),
        # confirms only on a REPRODUCIBLE timing delta: both repetitions delayed
        # while the interleaved control request stays at baseline speed.
        timing_enabled = getattr(ctx.config.checks.sqli, "timing_probe_enabled", False)
        if timing_enabled:
            delay_s = float(getattr(ctx.config.checks.sqli, "timing_delay_seconds", 2.0))
            delay_ms = delay_s * 1000.0
            threshold_ms = delay_ms * 0.8  # tolerate scheduling jitter below the delay

            time_payloads = [
                ("mysql", f"' AND SLEEP({delay_s:g})-- -"),
                ("postgresql", f"'; SELECT pg_sleep({delay_s:g})-- -"),
                ("mssql", f"'; WAITFOR DELAY '0:0:{delay_s:g}'-- -"),
                (
                    "sqlite",
                    f"' AND 1=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB({max(1, int(delay_s)) * 50000000}))))-- -",
                ),
            ]

            def _measure(target: Target) -> float | None:
                try:
                    resp = ctx.transport.request("GET", target)
                except Exception:
                    return None
                return resp.elapsed_ms

            for param in candidate_params:
                # Baseline timing: use the response elapsed time when available,
                # otherwise take one fresh measurement.
                base_ms = baseline_resp.elapsed_ms
                if base_ms is None:
                    base_ms = _measure(ctx.target)
                if base_ms is None:
                    continue

                existing_qsl = (
                    urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
                    if ctx.target.query
                    else []
                )
                curr_val = ""
                for k, v in existing_qsl:
                    if k == param:
                        curr_val = v
                        break

                def _make_time_target(payload_val: str) -> Target:
                    qsl: list[tuple[str, str]] = []
                    found_k = False
                    for k, v in existing_qsl:
                        if k == param:
                            qsl.append((k, payload_val))
                            found_k = True
                        else:
                            qsl.append((k, v))
                    if not found_k:
                        qsl.append((param, payload_val))
                    return Target(
                        scheme=ctx.target.scheme,
                        hostname=ctx.target.hostname,
                        port=ctx.target.port,
                        path=ctx.target.path,
                        query=urllib.parse.urlencode(qsl),
                    )

                time_obs_id = f"{ctx.run_id}-obs-time-sqli-{param}-{uuid.uuid4().hex[:6]}"
                time_find_id = f"{ctx.run_id}-find-time-sqli-{param}"
                time_stable_key = f"sqli_time_{param}"

                confirmed_family: str | None = None
                measured: list[float] = []
                control_ms: float | None = None

                for family, payload in time_payloads:
                    value = f"{curr_val}{payload}" if curr_val else f"1{payload}"
                    t1 = _measure(_make_time_target(value))
                    if t1 is None:
                        continue
                    # Control: re-measure unmodified request to rule out network noise.
                    c = _measure(ctx.target)
                    t2 = _measure(_make_time_target(value))
                    if t2 is None or c is None:
                        continue

                    if (
                        t1 >= base_ms + threshold_ms
                        and t2 >= base_ms + threshold_ms
                        and c < base_ms + threshold_ms
                    ):
                        confirmed_family = family
                        measured = [t1, t2]
                        control_ms = c
                        break

                if confirmed_family is not None:
                    obs_time = Observation(
                        id=time_obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="sqli_time_differential",
                        evidence={
                            "parameter": param,
                            "db_family": confirmed_family,
                            "baseline_ms": round(base_ms, 1),
                            "delayed_ms": [round(m, 1) for m in measured],
                            "control_ms": round(control_ms, 1),
                            "delay_seconds": delay_s,
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(obs_time)
                    findings.append(
                        Finding(
                            id=time_find_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.confirmed,
                            severity=Severity.high,
                            confidence=Confidence.medium,
                            rationale=(
                                f"Parameter '{param}' showed a reproducible timing delta with the "
                                f"{confirmed_family} delay payload: two probes took >= {delay_s}s while the "
                                "interleaved control request stayed at baseline speed. Time-based blind SQL "
                                "injection confirmed; no data was read or modified. (CWE-89)"
                            ),
                            verification_predicate="reproducible_delay_with_normal_control == True",
                            observation_ids=[obs_time.id],
                            reason_code="sqli_time_differential",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="sqli_time_based",
                            target_origin=ctx.target.origin,
                            stable_key=time_stable_key,
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            id=time_find_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.rejected,
                            severity=None,
                            confidence=Confidence.high,
                            rationale=(
                                f"No reproducible timing differential observed for parameter '{param}' "
                                "across tested delay payloads; this does not show the parameter is safe."
                            ),
                            verification_predicate="reproducible_delay_with_normal_control == False",
                            observation_ids=[],
                            reason_code="no_time_differential",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="sqli_time_based",
                            target_origin=ctx.target.origin,
                            stable_key=time_stable_key,
                        )
                    )

        return CheckResult(observations=observations, findings=findings)
