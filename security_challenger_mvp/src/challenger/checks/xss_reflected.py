import html
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import (
    injection_gates,
    iter_probe_points,
    send_probe,
)
from challenger.checks.probe_helpers import (
    is_root_query_point,
    point_default_value,
    slug_for_point,
)
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import Target


class XSSReflectedCheck(Check):
    """Reflected Cross-Site Scripting (XSS) Detection Check.

    SAFETY & OPERATIONAL GUARANTEES:
    - Disabled by default; requires explicit opt-in (checks.xss.enabled) and authorization.acknowledged.
    - INERT PAYLOADS ONLY: Probes send unique synthetic XML/HTML markers (e.g. <challenger-xss-{token}>)
      or inert non-executable attribute probes (data-ch-xss).
    - NEVER sends executable JavaScript, event handlers (onload, onerror), or exploit payloads.
    - Detection is purely syntactic: checks whether the inert marker is reflected unescaped (reflection, not execution).
    - Context classifier differentiates script context (High severity) from attribute/HTML context (Medium severity).
    - Strictly tests parameters present in target query string or explicitly listed in config.
    - Evidence captures only the marker, parameter name, classified context, and max 200 chars of surrounding snippet.
      Full response bodies and cookies are NEVER stored.
    """

    name: str = "xss"
    required: bool = False
    _DISCLAIMER = (
        "Script execution is not tested; this finding shows unescaped reflection only. "
        "Evidence is reflection, not execution."
    )

    @staticmethod
    def _build_probe_target(ctx: CheckContext, param: str, value: str) -> Target:
        existing_qsl = (
            urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            if ctx.target.query
            else []
        )
        has_param = False
        new_qsl: list[tuple[str, str]] = []
        for k, v in existing_qsl:
            if k == param:
                new_qsl.append((k, value))
                has_param = True
            else:
                new_qsl.append((k, v))
        if not has_param:
            new_qsl.append((param, value))
        return Target(
            scheme=ctx.target.scheme,
            hostname=ctx.target.hostname,
            port=ctx.target.port,
            path=ctx.target.path,
            query=urllib.parse.urlencode(new_qsl),
        )

    @staticmethod
    def _inside_html_tag(html_text: str, index: int) -> bool:
        before = html_text[:index]
        return before.rfind("<") > before.rfind(">") and before.rfind("<") != -1

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "xss", None)
        gated = injection_gates(ctx, self.name, cfg)
        if gated is not None:
            return gated

        points = iter_probe_points(
            ctx,
            getattr(cfg, "parameters", None),
            include_locations=("query", "json", "form", "multipart"),
        )

        observations: list[Observation] = []
        findings: list[Finding] = []

        stored_enabled = getattr(cfg, "stored_check_enabled", False)
        form_ep = getattr(cfg, "stored_form_endpoint", None)
        readback_url = getattr(cfg, "stored_readback_url", None)

        if not points and not (stored_enabled and form_ep and readback_url):
            return CheckResult()

        # 2. Baseline request verification (when reflected candidate points present)
        if points:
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

        # 3. Probe each (endpoint, location, param) with an inert marker
        for endpoint, location, param in points:
            token = uuid.uuid4().hex[:8]
            marker = f"<challenger-xss-{token}>"
            tag, skey_suffix, target_url = slug_for_point(ctx, endpoint, location, param)
            extra_finding_kwargs: dict = {"target_url": target_url} if target_url else {}

            def _send_xss(val: str):
                if is_root_query_point(ctx, endpoint, location):
                    return ctx.transport.request("GET", self._build_probe_target(ctx, param, val))
                return send_probe(ctx, endpoint, location, param, val)

            try:
                probe_resp = _send_xss(marker)
            except Exception as exc:
                err_obs = Observation(
                    id=f"{ctx.run_id}-obs-xss-{tag}-{uuid.uuid4().hex[:6]}",
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="xss_probe_error",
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
                        message=f"XSS probe for {location} parameter '{param}' failed: {exc}",
                        observation_ids=[err_obs.id],
                    )
                )
                continue

            body_text = probe_resp.body.decode("utf-8", errors="replace")
            escaped_variants = [
                f"&lt;challenger-xss-{token}&gt;",
                f"&#60;challenger-xss-{token}&#62;",
                f"&#x3c;challenger-xss-{token}&#x3e;",
                f"&#x3C;challenger-xss-{token}&#x3E;",
                html.escape(marker),
            ]

            obs_id = f"{ctx.run_id}-obs-xss-{tag}-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-xss-{tag}"
            stable_key = f"xss_{skey_suffix}"

            # Content-type evaluation: only text/html and application/xhtml+xml can be confirmed
            ct_headers = probe_resp.get_all("content-type")
            ct_raw = ct_headers[0].split(";")[0].strip().lower() if ct_headers else ""
            is_html_content_type = ct_raw in ("text/html", "application/xhtml+xml")

            if marker in body_text:
                idx = body_text.find(marker)
                snip_start = max(0, idx - 50)
                snip_end = min(len(body_text), idx + len(marker) + 50)
                snippet = body_text[snip_start:snip_end][:200]

                if not is_html_content_type:
                    obs = Observation(
                        id=obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="xss_non_html_reflection",
                        evidence={
                            "parameter": param,
                            "location": location,
                            "endpoint": endpoint.url,
                            "marker": marker,
                            "content_type": ct_raw,
                            "surrounding_snippet": snippet,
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
                            rationale=(
                                f"Inert probe marker for {location} parameter '{param}' was reflected in non-HTML response "
                                f"({ct_raw or 'missing Content-Type'}); not an executable HTML context. "
                                f"{self._DISCLAIMER}"
                            ),
                            verification_predicate="content_type_is_html == False",
                            observation_ids=[obs_id],
                            reason_code="non_html_content_type",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="xss_reflected",
                            target_origin=ctx.target.origin,
                            stable_key=stable_key,
                            **extra_finding_kwargs,
                        )
                    )
                else:
                    before = body_text[:idx].lower()
                    disclaimer = self._DISCLAIMER

                    last_script_open = before.rfind("<script")
                    last_script_close = before.rfind("</script")

                    if last_script_open != -1 and last_script_open > last_script_close:
                        context = "script"
                        severity = Severity.high
                        rationale = (
                            f"Inert probe marker for {location} parameter '{param}' reflected unescaped inside executable "
                            f"script context. {disclaimer}"
                        )
                    else:
                        last_tag_open = before.rfind("<")
                        last_tag_close = before.rfind(">")
                        if last_tag_open != -1 and last_tag_open > last_tag_close:
                            context = "attribute"
                            severity = Severity.medium
                            rationale = (
                                f"Inert probe marker for {location} parameter '{param}' reflected unescaped inside HTML "
                                f"attribute/tag context. {disclaimer}"
                            )
                        else:
                            context = "html"
                            severity = Severity.medium
                            rationale = (
                                f"Inert probe marker for {location} parameter '{param}' reflected unescaped in HTML body "
                                f"context. {disclaimer}"
                            )

                    obs = Observation(
                        id=obs_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="xss_reflection_detected",
                        evidence={
                            "parameter": param,
                            "location": location,
                            "endpoint": endpoint.url,
                            "marker": marker,
                            "context": context,
                            "content_type": ct_raw,
                            "surrounding_snippet": snippet,
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                    observations.append(obs)

                    final_status = FindingStatus.confirmed
                    final_reason = "xss_marker_reflected"
                    final_rationale = rationale
                    verification_cfg = getattr(ctx.config, "verification", None)
                    if verification_cfg is not None and verification_cfg.refute_votes_enabled:
                        if is_root_query_point(ctx, endpoint, location):
                            from challenger.verification import RefuteVerdict, run_refute_votes

                            outcome = run_refute_votes(
                                ctx,
                                param=param,
                                signal_fn=lambda r: marker in r.body.decode("utf-8", errors="replace"),
                                retries=verification_cfg.retries,
                                backoff_seconds=verification_cfg.backoff_seconds,
                            )
                            obs.evidence["refute_votes"] = [
                                {"name": v.name, "reproduced_signal": v.reproduced_signal, "detail": v.detail}
                                for v in outcome.votes
                            ]
                            if outcome.verdict is RefuteVerdict.REFUTED:
                                final_status = FindingStatus.rejected
                                severity = None
                                final_reason = "xss_refute_vote_reproduced"
                                final_rationale = (
                                    f"Marker reflection for parameter '{param}' was refuted: the endpoint "
                                    "reproduces the signal for inert/canary values, so reflection is not "
                                    "proof of injection."
                                )
                            elif outcome.verdict is RefuteVerdict.INCONCLUSIVE:
                                final_status = FindingStatus.inconclusive
                                severity = None
                                final_reason = "xss_target_unhealthy"
                                final_rationale = (
                                    f"Marker reflection for parameter '{param}' could not be verified: "
                                    "target became unhealthy during refute-vote baseline repeat."
                                )
                        else:
                            try:
                                benign_val = point_default_value(ctx, endpoint, location, param) or "challenger_benign_val"
                                b_resp = _send_xss(benign_val)
                                if marker in b_resp.body.decode("utf-8", errors="replace"):
                                    final_status = FindingStatus.rejected
                                    severity = None
                                    final_reason = "xss_refute_vote_reproduced"
                                    final_rationale = (
                                        f"Marker reflection for {location} parameter '{param}' reproduced on benign control."
                                    )
                            except Exception:
                                pass

                    findings.append(
                        Finding(
                            id=finding_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=final_status,
                            severity=severity,
                            confidence=Confidence.high,
                            rationale=final_rationale,
                            verification_predicate="probe_marker_reflected_unescaped == True",
                            observation_ids=[obs_id],
                            reason_code=final_reason,
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="xss_reflected",
                            target_origin=ctx.target.origin,
                            stable_key=stable_key,
                            **extra_finding_kwargs,
                        )
                    )
            else:
                is_escaped = any(ev in body_text for ev in escaped_variants) or (
                    token in body_text and marker not in body_text
                )

                attr_confirmed_finding: Finding | None = None
                if is_escaped and is_html_content_type and token in body_text:
                    tok_idx = body_text.find(token)
                    if tok_idx != -1 and self._inside_html_tag(body_text, tok_idx):
                        for attr_probe in (
                            f'" data-ch-xss="{token}',
                            f"' data-ch-xss='{token}",
                        ):
                            try:
                                attr_resp = _send_xss(attr_probe)
                            except Exception:
                                continue
                            attr_ct_hdrs = attr_resp.get_all("content-type")
                            attr_ct = attr_ct_hdrs[0].split(";")[0].strip().lower() if attr_ct_hdrs else ""
                            if attr_ct not in ("text/html", "application/xhtml+xml"):
                                continue
                            attr_body = attr_resp.body.decode("utf-8", errors="replace")
                            aidx = attr_body.find(attr_probe)
                            if aidx != -1 and self._inside_html_tag(attr_body, aidx):
                                snip = attr_body[max(0, aidx - 50) : min(len(attr_body), aidx + len(attr_probe) + 50)][:200]
                                obs = Observation(
                                    id=obs_id,
                                    run_id=ctx.run_id,
                                    check=self.name,
                                    kind="xss_reflection_detected",
                                    evidence={
                                        "parameter": param,
                                        "location": location,
                                        "endpoint": endpoint.url,
                                        "marker": attr_probe,
                                        "context": "attribute",
                                        "content_type": attr_ct,
                                        "surrounding_snippet": snip,
                                    },
                                    timestamp=ctx.current_iso_timestamp,
                                )
                                observations.append(obs)
                                final_status = FindingStatus.confirmed
                                severity = Severity.medium
                                final_reason = "xss_attribute_context_reflection"
                                final_rationale = (
                                    f"Inert attribute-context probe for {location} parameter '{param}' broke out of an "
                                    f"HTML attribute via unescaped quote reflection (context=attribute). {self._DISCLAIMER}"
                                )
                                verification_cfg = getattr(ctx.config, "verification", None)
                                if verification_cfg is not None and verification_cfg.refute_votes_enabled:
                                    if is_root_query_point(ctx, endpoint, location):
                                        from challenger.verification import RefuteVerdict, run_refute_votes

                                        outcome = run_refute_votes(
                                            ctx,
                                            param=param,
                                            signal_fn=lambda r, ap=attr_probe: ap in r.body.decode("utf-8", errors="replace"),
                                            retries=verification_cfg.retries,
                                            backoff_seconds=verification_cfg.backoff_seconds,
                                        )
                                        obs.evidence["refute_votes"] = [
                                            {"name": v.name, "reproduced_signal": v.reproduced_signal, "detail": v.detail}
                                            for v in outcome.votes
                                        ]
                                        if outcome.verdict is RefuteVerdict.REFUTED:
                                            final_status = FindingStatus.rejected
                                            severity = None
                                            final_reason = "xss_refute_vote_reproduced"
                                        elif outcome.verdict is RefuteVerdict.INCONCLUSIVE:
                                            final_status = FindingStatus.inconclusive
                                            severity = None
                                            final_reason = "xss_target_unhealthy"
                                attr_confirmed_finding = Finding(
                                    id=finding_id,
                                    run_id=ctx.run_id,
                                    check=self.name,
                                    status=final_status,
                                    severity=severity,
                                    confidence=Confidence.high,
                                    rationale=final_rationale,
                                    verification_predicate="attribute_breakout_reflected_unescaped == True",
                                    observation_ids=[obs_id],
                                    reason_code=final_reason,
                                    timestamp=ctx.current_iso_timestamp,
                                    rule_id="xss_reflected",
                                    target_origin=ctx.target.origin,
                                    stable_key=stable_key,
                                    **extra_finding_kwargs,
                                )
                                findings.append(attr_confirmed_finding)
                                break

                if attr_confirmed_finding is not None:
                    continue

                reason_code = "xss_marker_escaped" if is_escaped else "xss_marker_not_reflected"
                rationale = (
                    f"Probe marker for {location} parameter '{param}' was properly sanitized or escaped in response"
                    if is_escaped
                    else f"Probe marker for {location} parameter '{param}' was not reflected in response"
                )

                obs = Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="xss_probe_result",
                    evidence={
                        "parameter": param,
                        "location": location,
                        "endpoint": endpoint.url,
                        "marker": marker,
                        "escaped": is_escaped,
                        "reflected": False,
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
                        rationale=rationale,
                        verification_predicate="probe_marker_reflected_unescaped == False",
                        observation_ids=[obs_id],
                        reason_code=reason_code,
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="xss_reflected",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        **extra_finding_kwargs,
                    )
                )

        # 4. Optional Stored-Context Mode (Task J2)
        if stored_enabled and form_ep and readback_url:
            param = getattr(ctx.config.checks.xss, "stored_param", "content")
            token = uuid.uuid4().hex[:8]
            marker = f"<challenger-xss-{token}>"

            def _parse_endpoint_to_target(ep: str) -> Target:
                if ep.startswith("http://") or ep.startswith("https://"):
                    p = urllib.parse.urlsplit(ep)
                    port = p.port or (443 if p.scheme == "https" else 80)
                    return Target(scheme=p.scheme, hostname=p.hostname or ctx.target.hostname, port=port, path=p.path or "/", query=p.query)
                else:
                    return Target(scheme=ctx.target.scheme, hostname=ctx.target.hostname, port=ctx.target.port, path="/" + ep.lstrip("/"))

            form_target = _parse_endpoint_to_target(form_ep)
            readback_target = _parse_endpoint_to_target(readback_url)

            # Request 1: Submit marker via POST to form endpoint
            post_ok = True
            try:
                post_body = urllib.parse.urlencode({param: marker}).encode("utf-8")
                ctx.transport.request(
                    "POST",
                    form_target,
                    headers=[("Content-Type", "application/x-www-form-urlencoded")],
                    body=post_body,
                )
            except Exception:
                post_ok = False

            # Request 2: Read back from readback URL
            stored_obs_id = f"{ctx.run_id}-obs-stored-xss-{token}"
            stored_find_id = f"{ctx.run_id}-find-stored-xss"
            stored_stable_key = f"stored_xss_{form_ep}_{readback_url}"

            if post_ok:
                try:
                    read_resp = ctx.transport.request("GET", readback_target)
                    ct_list = read_resp.get_all("Content-Type") if hasattr(read_resp, "get_all") else []
                    ct_raw = ct_list[0] if ct_list else ""
                    is_html = "text/html" in ct_raw.lower() or "application/xhtml+xml" in ct_raw.lower()
                    body_text = (read_resp.body or b"").decode("utf-8", errors="replace")

                    if marker in body_text:
                        if not is_html:
                            # Reflected in non-HTML -> rejected
                            obs = Observation(
                                id=stored_obs_id,
                                run_id=ctx.run_id,
                                check=self.name,
                                kind="stored_xss_non_html",
                                evidence={
                                    "form_endpoint": form_ep,
                                    "readback_url": readback_url,
                                    "marker": marker,
                                    "content_type": ct_raw,
                                },
                                timestamp=ctx.current_iso_timestamp,
                            )
                            observations.append(obs)
                            findings.append(
                                Finding(
                                    id=stored_find_id,
                                    run_id=ctx.run_id,
                                    check=self.name,
                                    status=FindingStatus.rejected,
                                    severity=None,
                                    confidence=Confidence.high,
                                    rationale=f"Inert marker was reflected in stored readback URL, but Content-Type is '{ct_raw}' (non-HTML); HTML injection is not possible",
                                    verification_predicate="stored_marker_reflected_unescaped == False",
                                    observation_ids=[obs.id],
                                    reason_code="non_html_content_type",
                                    timestamp=ctx.current_iso_timestamp,
                                    rule_id="xss_stored_marker_reflected",
                                    target_origin=ctx.target.origin,
                                    stable_key=stored_stable_key,
                                )
                            )
                        else:
                            # Classified context
                            idx = body_text.find(marker)
                            snippet = body_text[max(0, idx - 50) : min(len(body_text), idx + len(marker) + 50)].strip()[:200]
                            lower_before = body_text[:idx].lower()
                            in_script = ("<script" in lower_before) and (lower_before.rfind("<script") > lower_before.rfind("</script"))

                            severity = Severity.high if in_script else Severity.medium
                            ctx_desc = "script tag" if in_script else "HTML content"

                            obs = Observation(
                                id=stored_obs_id,
                                run_id=ctx.run_id,
                                check=self.name,
                                kind="stored_xss_reflection_detected",
                                evidence={
                                    "form_endpoint": form_ep,
                                    "readback_url": readback_url,
                                    "marker": marker,
                                    "context": ctx_desc,
                                    "surrounding_snippet": snippet,
                                },
                                timestamp=ctx.current_iso_timestamp,
                            )
                            observations.append(obs)
                            findings.append(
                                Finding(
                                    id=stored_find_id,
                                    run_id=ctx.run_id,
                                    check=self.name,
                                    status=FindingStatus.confirmed,
                                    severity=severity,
                                    confidence=Confidence.high,
                                    rationale=(
                                        f"Inert marker submitted to '{form_ep}' was stored and reflected unescaped in "
                                        f"{ctx_desc} on readback page '{readback_url}'. {self._DISCLAIMER} (CWE-79)"
                                    ),
                                    verification_predicate="stored_marker_reflected_unescaped == True",
                                    observation_ids=[obs.id],
                                    reason_code="stored_xss_marker_reflected",
                                    timestamp=ctx.current_iso_timestamp,
                                    rule_id="xss_stored_marker_reflected",
                                    target_origin=ctx.target.origin,
                                    stable_key=stored_stable_key,
                                    references=["CWE-79"],
                                )
                            )
                    else:
                        findings.append(
                            Finding(
                                id=stored_find_id,
                                run_id=ctx.run_id,
                                check=self.name,
                                status=FindingStatus.rejected,
                                severity=None,
                                confidence=Confidence.high,
                                rationale=f"Inert marker submitted to '{form_ep}' was not reflected in readback page '{readback_url}'",
                                verification_predicate="stored_marker_reflected_unescaped == False",
                                observation_ids=[],
                                reason_code="stored_xss_not_reflected",
                                timestamp=ctx.current_iso_timestamp,
                                rule_id="xss_stored_marker_reflected",
                                target_origin=ctx.target.origin,
                                stable_key=stored_stable_key,
                            )
                        )
                except Exception:
                    pass

        return CheckResult(observations=observations, findings=findings)
