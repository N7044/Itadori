"""IDOR / Broken Object Level Authorization check.

Proof model: for each numeric object-reference parameter, request neighboring
object ids (v-1, v+1).

- Unauthenticated numeric-id responses returning distinct HTTP 200 objects
  could be public catalog endpoints (not necessarily private records), so they
  yield at most ``candidate`` (``idor_public_or_unknown_privacy``).
- ``confirmed`` (HIGH) requires BOTH an anonymous baseline demonstrating that
  authentication is required (HTTP 401/403 or login redirect) AND supplied
  credentials unlocking distinct HTTP 200 objects across neighbor ids.
- Catch-all SPA shells, identical bodies, or blocked neighbor probes are
  ``rejected``.
"""

from __future__ import annotations

import hashlib
import json
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult, make_error_finding
from challenger.checks.injection_common import (
    ProbeLocation,
    build_probe_target,
    candidate_params,
    get_baseline_response,
    injection_gates,
    iter_probe_points,
    send_probe,
)
from challenger.checks.probe_helpers import point_default_value, slug_for_point
from challenger.discovery.attack import EndpointSpec
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.net.transport import NetworkResponse, Target


def _body_fingerprint(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _auth_challenged(resp) -> bool:
    if resp.status_code in (401, 403):
        return True
    if 300 <= resp.status_code < 400:
        locations = resp.get_all("Location")
        return any("login" in loc.lower() or "signin" in loc.lower() for loc in locations)
    return False


def _configured_auth_headers(ctx: CheckContext, cfg) -> dict[str, str]:
    headers = dict(getattr(cfg, "auth_headers", None) or {})
    if headers:
        return headers
    ma = getattr(ctx.config.checks, "multi_account_idor", None)
    ma_headers = dict(getattr(ma, "account_a_headers", None) or {}) if ma is not None else {}
    return ma_headers


def _has_active_session(ctx: CheckContext, origin: str) -> bool:
    sessions = getattr(ctx, "sessions", None)
    if sessions is None:
        return False
    return sessions.session_for(origin, "account_a") is not None


def _build_body_request(
    endpoint: EndpointSpec, location: ProbeLocation, param: str, val: str | int
) -> tuple[list[tuple[str, str]], bytes]:
    defaults = dict(getattr(endpoint, "body_defaults", None) or {})
    payload = dict(defaults)
    payload[param] = val
    if location == "json":
        return [("Content-Type", "application/json")], json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = urllib.parse.urlencode({k: "" if v is None else str(v) for k, v in payload.items()}).encode("utf-8")
    return [("Content-Type", "application/x-www-form-urlencoded")], encoded


def _replace_path_segment(path: str, index: int, new_val: str) -> str:
    leading_slash = path.startswith("/")
    segs = path.strip("/").split("/") if path.strip("/") else []
    if 0 <= index < len(segs):
        segs[index] = new_val
    rebuilt = "/".join(segs)
    return f"/{rebuilt}" if leading_slash else rebuilt


def _url_with_path(target: Target, new_path: str) -> str:
    netloc = target.hostname if target.port in (80, 443) else f"{target.hostname}:{target.port}"
    return urllib.parse.urlunsplit((target.scheme, netloc, new_path, target.query or "", ""))


class IDORCheck(Check):
    name: str = "idor"
    required: bool = False

    def _evaluate_idor_point(
        self,
        ctx: CheckContext,
        *,
        param_label: str,
        current_str: str,
        location: ProbeLocation,
        endpoint_url: str,
        probed_path: str,
        explicit_target_url: str | None,
        finding_suffix: str,
        stable_key_suffix: str,
        anon_baseline: NetworkResponse,
        eval_baseline: NetworkResponse,
        supplied_headers: dict[str, str],
        has_active_session: bool,
        soft404,
        probe_fn,
        observations: list[Observation],
        findings: list[Finding],
    ) -> None:
        value = int(current_str)
        neighbors = [v for v in (value - 1, value + 1) if v > 0]
        if not neighbors:
            return

        obs_id = f"{ctx.run_id}-obs-idor-{finding_suffix}-{uuid.uuid4().hex[:6]}"
        finding_id = f"{ctx.run_id}-find-idor-{finding_suffix}"
        stable_key = f"idor_{stable_key_suffix}"
        extra_kwargs: dict = {"target_url": explicit_target_url} if explicit_target_url else {}

        anon_status = anon_baseline.status_code
        anon_requires_auth = _auth_challenged(anon_baseline)
        baseline_fp = _body_fingerprint(eval_baseline.body)
        baseline_status = eval_baseline.status_code

        neighbor_results = []
        for neighbor in neighbors:
            try:
                resp = probe_fn(neighbor)
            except Exception as exc:
                observations.append(
                    Observation(
                        id=f"{obs_id}-err",
                        run_id=ctx.run_id,
                        check=self.name,
                        kind="idor_probe_error",
                        evidence={
                            "parameter": param_label,
                            "location": location,
                            "endpoint": endpoint_url,
                            "error": str(exc),
                        },
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
                findings.append(
                    make_error_finding(
                        ctx,
                        check_name=self.name,
                        reason_code="probe_request_failed",
                        message=f"IDOR probe for {location} parameter '{param_label}' failed: {exc}",
                        observation_ids=[f"{obs_id}-err"],
                    )
                )
                return
            neighbor_results.append(
                (neighbor, resp.status_code, _body_fingerprint(resp.body), resp)
            )

        challenged = any(_auth_challenged(r) for *_, r in neighbor_results)
        all_200 = all(s == 200 for _, s, _, _ in neighbor_results)
        if soft404 is not None and soft404.available and all(
            soft404.matches_response(r.status_code, r.body, probed_path=probed_path)
            for *_, r in neighbor_results
        ):
            distinct_objects = False
        else:
            fingerprints = {fp for _, _, fp, _ in neighbor_results}
            distinct_objects = len(fingerprints) == len(neighbor_results) and (
                baseline_fp not in fingerprints or baseline_status != 200
            )

        has_credentials = bool(supplied_headers) or has_active_session
        auth_outcome_changed = bool(
            has_credentials and anon_requires_auth and baseline_status == 200
        )

        obs = Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            kind="idor_object_reference_probe",
            evidence={
                "parameter": param_label,
                "location": location,
                "endpoint": endpoint_url,
                "baseline_value": current_str,
                "anon_baseline_status": anon_status,
                "anon_requires_auth": anon_requires_auth,
                "credentials_supplied": has_credentials,
                "auth_outcome_changed": auth_outcome_changed,
                "baseline_status": baseline_status,
                "baseline_body_sha256": baseline_fp,
                "neighbors": [
                    {"value": n, "status": s, "body_sha256": fp}
                    for n, s, fp, _ in neighbor_results
                ],
                "auth_challenged": challenged,
                "distinct_objects": distinct_objects,
            },
            timestamp=ctx.current_iso_timestamp,
        )
        observations.append(obs)

        if all_200 and distinct_objects and not challenged:
            if auth_outcome_changed:
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.high,
                        rationale=(
                            f"Object-reference parameter '{param_label}' ({location}, value {current_str}) rejected "
                            f"anonymous baseline (HTTP {anon_status}) but supplied credentials "
                            f"unlocked distinct HTTP 200 neighbor ids {neighbors} — confirmed "
                            "auth-gated object-reference exposure."
                        ),
                        verification_predicate=(
                            "anon baseline requires auth AND supplied credential unlocks 200 "
                            "AND all neighbor probes returned distinct 200 objects"
                        ),
                        observation_ids=[obs_id],
                        reason_code="idor_object_reference_honored",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="idor_bola",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        references=["CWE-639", "CWE-284", "OWASP-A01:2021"],
                        **extra_kwargs,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.candidate,
                        severity=None,
                        confidence=Confidence.medium,
                        rationale=(
                            f"Object-reference parameter '{param_label}' ({location}, value {current_str}) returned "
                            f"distinct HTTP 200 responses for neighbor ids {neighbors} without an "
                            "anonymous auth challenge, so this may be a public catalog rather "
                            "than broken authorization."
                        ),
                        verification_predicate=(
                            "anon baseline requires auth (401/403/login redirect) AND "
                            "supplied credential unlocks distinct neighbor objects"
                        ),
                        observation_ids=[obs_id],
                        reason_code="idor_public_or_unknown_privacy",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="idor_bola",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        references=["CWE-639", "OWASP-A01:2021"],
                        **extra_kwargs,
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
                    confidence=Confidence.high,
                    rationale=(
                        f"Object-reference parameter '{param_label}' ({location}) did not expose swapped objects "
                        f"(auth_challenged={challenged}, all_200={all_200}, "
                        f"distinct_objects={distinct_objects})."
                    ),
                    verification_predicate=(
                        "all neighbor probes returned 200 AND distinct object content "
                        "AND no auth challenge"
                    ),
                    observation_ids=[obs_id],
                    reason_code="idor_object_reference_protected",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="idor_bola",
                    target_origin=ctx.target.origin,
                    stable_key=stable_key,
                    references=["CWE-639", "OWASP-A01:2021"],
                    **extra_kwargs,
                )
            )

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "idor", None)
        gate = injection_gates(ctx, self.name, cfg)
        if gate is not None:
            return gate

        baseline_resp, err = get_baseline_response(ctx, self.name)
        if err is not None:
            return err

        params = candidate_params(ctx, getattr(cfg, "parameters", None))
        observations: list[Observation] = []
        findings: list[Finding] = []
        supplied_headers = _configured_auth_headers(ctx, cfg)
        active_session = _has_active_session(ctx, ctx.target.origin)
        soft404 = ctx.get_soft404_baseline()

        if active_session:
            try:
                root_anon_baseline = ctx.unauthenticated_request("GET", ctx.target)
            except Exception:
                root_anon_baseline = baseline_resp
        else:
            root_anon_baseline = baseline_resp

        base_qsl = (
            urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            if ctx.target.query
            else []
        )

        # 1. Query string numeric object references (preserves existing behavior)
        for param in params:
            current = dict(base_qsl).get(param)
            if current is None or not current.isdigit():
                continue
            eval_baseline = baseline_resp
            probe_headers: dict[str, str] | None = None
            if supplied_headers:
                probe_headers = supplied_headers
                try:
                    eval_baseline = ctx.transport.request("GET", ctx.target, headers=supplied_headers)
                except Exception as exc:
                    err_obs_id = f"{ctx.run_id}-obs-idor-{param}-{uuid.uuid4().hex[:6]}-err"
                    observations.append(
                        Observation(
                            id=err_obs_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            kind="idor_probe_error",
                            evidence={"parameter": param, "error": str(exc)},
                            timestamp=ctx.current_iso_timestamp,
                        )
                    )
                    findings.append(
                        make_error_finding(
                            ctx,
                            check_name=self.name,
                            reason_code="probe_request_failed",
                            message=f"IDOR authenticated baseline for '{param}' failed: {exc}",
                            observation_ids=[err_obs_id],
                        )
                    )
                    continue

            self._evaluate_idor_point(
                ctx,
                param_label=param,
                current_str=current,
                location="query",
                endpoint_url=_url_with_path(ctx.target, ctx.target.path or "/"),
                probed_path=ctx.target.path or "/",
                explicit_target_url=None,
                finding_suffix=param,
                stable_key_suffix=param,
                anon_baseline=root_anon_baseline,
                eval_baseline=eval_baseline,
                supplied_headers=supplied_headers,
                has_active_session=active_session,
                soft404=soft404,
                probe_fn=lambda n, p=param, hdrs=probe_headers: (
                    ctx.transport.request("GET", build_probe_target(ctx, p, str(n)), headers=hdrs)
                    if hdrs
                    else ctx.transport.request("GET", build_probe_target(ctx, p, str(n)))
                ),
                observations=observations,
                findings=findings,
            )

        # 2. REST numeric path segments on current target (e.g. /api/basket/1)
        target_path = ctx.target.path or "/"
        segs = target_path.strip("/").split("/") if target_path.strip("/") else []
        for idx, seg in enumerate(segs):
            if not (seg.isdigit() and 0 < int(seg) < 10_000_000):
                continue
            prev_seg = segs[idx - 1] if idx > 0 and not segs[idx - 1].isdigit() else f"seg{idx}"
            param_label = f"{prev_seg}_id"
            path_slug = target_path.strip("/").replace("/", "_")
            eval_baseline = baseline_resp
            probe_headers = None
            if supplied_headers:
                probe_headers = supplied_headers
                try:
                    eval_baseline = ctx.transport.request("GET", ctx.target, headers=supplied_headers)
                except Exception:
                    continue

            def _probe_rest_path(neighbor: int, sidx: int = idx, hdrs=probe_headers) -> NetworkResponse:
                new_path = _replace_path_segment(target_path, sidx, str(neighbor))
                t = Target(
                    scheme=ctx.target.scheme,
                    hostname=ctx.target.hostname,
                    port=ctx.target.port,
                    path=new_path,
                    query=ctx.target.query,
                )
                return ctx.transport.request("GET", t, headers=hdrs) if hdrs else ctx.transport.request("GET", t)

            self._evaluate_idor_point(
                ctx,
                param_label=param_label,
                current_str=seg,
                location="path",
                endpoint_url=_url_with_path(ctx.target, target_path),
                probed_path=target_path,
                explicit_target_url=_url_with_path(ctx.target, target_path),
                finding_suffix=f"{path_slug}_path_{param_label}",
                stable_key_suffix=f"{path_slug}_path_{param_label}",
                anon_baseline=root_anon_baseline,
                eval_baseline=eval_baseline,
                supplied_headers=supplied_headers,
                has_active_session=active_session,
                soft404=soft404,
                probe_fn=_probe_rest_path,
                observations=observations,
                findings=findings,
            )

        # 3. Body-only / JSON / form numeric ID parameters (gated by allow_state_changing_probes)
        body_points = iter_probe_points(
            ctx,
            getattr(cfg, "parameters", None),
            include_locations=("json", "form", "multipart"),
        )
        for endpoint, location, param in body_points:
            curr_val = point_default_value(ctx, endpoint, location, param)
            if not (curr_val.isdigit() and 0 < int(curr_val) < 10_000_000):
                continue
            parsed_ep = urllib.parse.urlsplit(endpoint.url)
            ep_path = parsed_ep.path or "/"
            ep_target = Target(
                scheme=parsed_ep.scheme or ctx.target.scheme,
                hostname=parsed_ep.hostname or ctx.target.hostname,
                port=parsed_ep.port or ctx.target.port,
                path=ep_path,
                query=parsed_ep.query,
            )
            ep_method = (endpoint.method or "POST").upper()
            typed_curr: str | int = int(curr_val) if location == "json" else curr_val
            try:
                eval_base = send_probe(
                    ctx,
                    endpoint,
                    location,
                    param,
                    typed_curr,
                    headers=supplied_headers or None,
                )
                anon_hdrs, anon_body = _build_body_request(endpoint, location, param, typed_curr)
                anon_base = ctx.unauthenticated_request(
                    ep_method, ep_target, headers=anon_hdrs, body=anon_body
                )
            except Exception:
                continue

            tag, skey_suffix, target_url = slug_for_point(ctx, endpoint, location, param)
            self._evaluate_idor_point(
                ctx,
                param_label=param,
                current_str=curr_val,
                location=location,
                endpoint_url=endpoint.url,
                probed_path=ep_path,
                explicit_target_url=target_url or endpoint.url,
                finding_suffix=tag,
                stable_key_suffix=skey_suffix,
                anon_baseline=anon_base,
                eval_baseline=eval_base,
                supplied_headers=supplied_headers,
                has_active_session=active_session,
                soft404=soft404,
                probe_fn=lambda n, ep=endpoint, loc=location, p=param, hdrs=supplied_headers: send_probe(
                    ctx,
                    ep,
                    loc,
                    p,
                    int(n) if loc == "json" else str(n),
                    headers=hdrs or None,
                ),
                observations=observations,
                findings=findings,
            )

        return CheckResult(observations=observations, findings=findings)
