import re
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import (
    ProbeLocation,
    get_baseline_response,
    injection_gates,
    iter_probe_points,
    send_probe,
)
from challenger.discovery.attack import EndpointSpec
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse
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


def _point_default_value(ctx: CheckContext, endpoint: EndpointSpec, location: ProbeLocation, param: str) -> str:
    if location == "query":
        qsl = urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True) if ctx.target.query else []
        for k, v in qsl:
            if k == param:
                return v
        return str((getattr(endpoint, "query_defaults", None) or {}).get(param) or "")
    defaults = getattr(endpoint, "body_defaults", None) or {}
    val = defaults.get(param)
    return "" if val is None else str(val)


def _slug_for_point(ctx: CheckContext, endpoint: EndpointSpec, location: ProbeLocation, param: str) -> tuple[str, str, str | None]:
    """Return (finding_suffix, stable_key_suffix, explicit_target_url)."""
    ep_path = urllib.parse.urlsplit(endpoint.url).path or "/"
    ctx_path = ctx.target.path or "/"
    if location == "query" and ep_path == ctx_path:
        return param, param, None
    path_slug = ep_path.strip("/").replace("/", "_") or "root"
    tag = f"{path_slug}_{location}_{param}"
    return tag, tag, endpoint.url


class SQLiErrorBasedCheck(Check):
    """Error-Based, Boolean-Differential, and Time-Based SQL Injection Check.

    Supports URL query parameters as well as EndpointSpec JSON, form, and
    multipart request bodies via send_probe(). State-changing verbs require
    checks.allow_state_changing_probes=True.
    """

    name: str = "sqli"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "sqli", None)
        gated = injection_gates(ctx, self.name, cfg)
        if gated is not None:
            return gated

        points = iter_probe_points(
            ctx,
            getattr(cfg, "parameters", None),
            include_locations=("query", "json", "form", "multipart"),
        )
        if not points:
            return CheckResult()

        get_base_resp, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err

        baseline_cache: dict[tuple[str, str, str], NetworkResponse] = {}
        ctx_path = ctx.target.path or "/"

        def _get_point_baseline(
            endpoint: EndpointSpec, location: ProbeLocation, param: str
        ) -> tuple[NetworkResponse | None, Exception | None]:
            ep_path = urllib.parse.urlsplit(endpoint.url).path or "/"
            if location == "query" and ep_path == ctx_path:
                return get_base_resp, None
            cache_key = (endpoint.url, (endpoint.method or "GET").upper(), location)
            if cache_key in baseline_cache:
                return baseline_cache[cache_key], None
            default_val = _point_default_value(ctx, endpoint, location, param) or "normaltest"
            try:
                resp = send_probe(ctx, endpoint, location, param, default_val)
            except Exception as exc:
                return None, exc
            baseline_cache[cache_key] = resp
            return resp, None

        observations: list[Observation] = []
        findings: list[Finding] = []

        # 3. Probe each (endpoint, location, param) with syntax-only single quote
        for endpoint, location, param in points:
            ep_base, base_exc = _get_point_baseline(endpoint, location, param)
            if ep_base is None:
                obs_err = Observation(
                    id=f"{ctx.run_id}-obs-sqli-{param}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_probe_error",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "error": str(base_exc),
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs_err)
                findings.append(
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="probe_request_failed",
                        message=f"SQLi baseline for {location} parameter '{param}' failed: {base_exc}",
                        observation_ids=[obs_err.id],
                    )
                )
                continue

            base_text = ep_base.body.decode("utf-8", errors="replace")
            base_sigs = detect_signatures(base_text)
            curr_val = _point_default_value(ctx, endpoint, location, param)
            quote_val = f"{curr_val}'" if curr_val else "'"

            try:
                probe_resp = send_probe(ctx, endpoint, location, param, quote_val)
            except Exception as exc:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-sqli-{param}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_probe_error",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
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

            fid_suffix, sk_suffix, explicit_url = _slug_for_point(ctx, endpoint, location, param)
            obs_id = f"{ctx.run_id}-obs-sqli-{fid_suffix}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-sqli-{fid_suffix}"
            stable_key = f"sqli_{sk_suffix}"

            new_sigs = probe_sigs - base_sigs
            if new_sigs:
                matched_list = sorted(list(new_sigs))
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_error_signature_detected",
                    target_url=explicit_url,
                    evidence={
                        "parameter": param,
                        "location": location,
                        "method": (endpoint.method or "GET").upper(),
                        "endpoint": endpoint.url,
                        "matched_signatures": matched_list,
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
                observations.append(obs)

                status = FindingStatus.confirmed
                severity = Severity.high
                reason_code = "sqli_error_signature_detected"
                rationale = (
                    f"Database error signature ({', '.join(matched_list)}) detected upon syntax "
                    f"probe for {location} parameter '{param}'"
                )
                if explicit_url is None:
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
                else:
                    # Non-query EndpointSpec benign control check
                    try:
                        control_resp = send_probe(
                            ctx, endpoint, location, param, f"{curr_val or 'test'}clean"
                        )
                        if detect_signatures(control_resp.body.decode("utf-8", errors="replace")) & set(matched_list):
                            status = FindingStatus.inconclusive
                            severity = None
                            reason_code = "refuted_by_benign_control"
                            rationale = (
                                f"Benign control for {location} parameter '{param}' also produced DB signature"
                            )
                    except Exception:
                        pass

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
                        target_url=explicit_url,
                        stable_key=stable_key,
                    )
                )
            elif base_sigs:
                baseline_list = sorted(list(base_sigs))
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_baseline_error_present",
                    target_url=explicit_url,
                    evidence={
                        "parameter": param,
                        "location": location,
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
                        target_url=explicit_url,
                        stable_key=stable_key,
                    )
                )
            else:
                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="sqli_no_error_detected",
                    target_url=explicit_url,
                    evidence={
                        "parameter": param,
                        "location": location,
                        "method": (endpoint.method or "GET").upper(),
                        "endpoint": endpoint.url,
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
                        target_url=explicit_url,
                        stable_key=stable_key,
                    )
                )

        # 4. Optional Boolean-Pair SQLi Comparison Mode
        boolean_enabled = getattr(cfg, "boolean_pair_enabled", False)
        if boolean_enabled:
            soft404 = ctx.get_soft404_baseline()
            for endpoint, location, param in points:
                ep_base, _ = _get_point_baseline(endpoint, location, param)
                if ep_base is None:
                    continue
                curr_val = _point_default_value(ctx, endpoint, location, param)
                base_val = curr_val if curr_val else "1"
                bool_pairs = [
                    ("numeric", f"{base_val} AND 1=1", f"{base_val} AND 1=2"),
                    ("single_quote", f"{base_val}' AND '1'='1", f"{base_val}' AND '1'='2"),
                    ("double_quote", f'{base_val}" AND "1"="1', f'{base_val}" AND "1"="2'),
                ]
                fid_suffix, sk_suffix, explicit_url = _slug_for_point(ctx, endpoint, location, param)
                bool_obs_id = f"{ctx.run_id}-obs-bool-sqli-{fid_suffix}-{uuid.uuid4().hex[:6]}"
                bool_find_id = f"{ctx.run_id}-find-bool-sqli-{fid_suffix}"
                bool_stable_key = f"sqli_boolean_{sk_suffix}"

                matched_bool = None
                last_stats = None
                status_base, len_base = ep_base.status_code, len(ep_base.body or b"")
                probed_path = urllib.parse.urlsplit(endpoint.url).path or "/"

                for quote_style, val_true, val_false in bool_pairs:
                    try:
                        resp_true = send_probe(ctx, endpoint, location, param, val_true)
                        resp_false = send_probe(ctx, endpoint, location, param, val_false)
                    except Exception:
                        continue

                    status_true, len_true = resp_true.status_code, len(resp_true.body or b"")
                    status_false, len_false = resp_false.status_code, len(resp_false.body or b"")
                    last_stats = (status_true, status_false, len_true, len_false)

                    if soft404 is not None and (
                        soft404.matches_response(status_true, resp_true.body, probed_path=probed_path)
                        and soft404.matches_response(status_false, resp_false.body, probed_path=probed_path)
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
                        target_url=explicit_url,
                        evidence={
                            "parameter": param,
                            "location": location,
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
                    if explicit_url is None:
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
                            target_url=explicit_url,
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
                            target_url=explicit_url,
                            stable_key=bool_stable_key,
                        )
                    )

        # 5. Optional Time-Based Blind SQLi Mode
        timing_enabled = getattr(cfg, "timing_probe_enabled", False)
        if timing_enabled:
            delay_s = float(getattr(cfg, "timing_delay_seconds", 2.0))
            delay_ms = delay_s * 1000.0
            threshold_ms = delay_ms * 0.8

            time_payloads = [
                ("mysql", f"' AND SLEEP({delay_s:g})-- -"),
                ("postgresql", f"'; SELECT pg_sleep({delay_s:g})-- -"),
                ("mssql", f"'; WAITFOR DELAY '0:0:{delay_s:g}'-- -"),
                (
                    "sqlite",
                    f"' AND 1=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB({max(1, int(delay_s)) * 50000000}))))-- -",
                ),
            ]

            for endpoint, location, param in points:
                ep_base, _ = _get_point_baseline(endpoint, location, param)
                if ep_base is None:
                    continue
                curr_val = _point_default_value(ctx, endpoint, location, param)

                def _measure(val: str) -> float | None:
                    try:
                        resp = send_probe(ctx, endpoint, location, param, val)
                    except Exception:
                        return None
                    return resp.elapsed_ms

                def _measure_control() -> float | None:
                    if location == "query" and (urllib.parse.urlsplit(endpoint.url).path or "/") == ctx_path:
                        try:
                            return ctx.transport.request("GET", ctx.target).elapsed_ms
                        except Exception:
                            return None
                    return _measure(curr_val or "1")

                base_ms = ep_base.elapsed_ms
                if base_ms is None:
                    base_ms = _measure_control()
                if base_ms is None:
                    continue

                fid_suffix, sk_suffix, explicit_url = _slug_for_point(ctx, endpoint, location, param)
                time_obs_id = f"{ctx.run_id}-obs-time-sqli-{fid_suffix}-{uuid.uuid4().hex[:6]}"
                time_find_id = f"{ctx.run_id}-find-time-sqli-{fid_suffix}"
                time_stable_key = f"sqli_time_{sk_suffix}"

                confirmed_family: str | None = None
                measured: list[float] = []
                control_ms: float | None = None

                for family, payload in time_payloads:
                    value = f"{curr_val}{payload}" if curr_val else f"1{payload}"
                    t1 = _measure(value)
                    if t1 is None:
                        continue
                    c = _measure_control()
                    t2 = _measure(value)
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
                        target_url=explicit_url,
                        evidence={
                            "parameter": param,
                            "location": location,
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
                            target_url=explicit_url,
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
                            target_url=explicit_url,
                            stable_key=time_stable_key,
                        )
                    )

        return CheckResult(observations=observations, findings=findings)
