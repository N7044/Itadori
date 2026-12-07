"""Shared helpers for active injection-confirmation checks.

Every active check in this package repeats the same discipline:
  1. config gate (explicit opt-in)
  2. authorization gate (authorization.acknowledged)
  3. transport gate
  4. candidate-parameter discovery (query string + config list)
  5. probe-target construction (replace or append a single parameter value)

These helpers centralize that boilerplate so each check module carries only
its detection logic. Nothing here weakens any gate — callers still perform
their own evidence discipline.
"""

import json
from typing import Any, Literal
import urllib.parse

from challenger.checks.base import CheckContext, CheckResult, make_error_finding
from challenger.config import normalize_hostname
from challenger.discovery.attack import EndpointSpec
from challenger.net.transport import NetworkResponse, Target

ProbeLocation = Literal["query", "json", "form", "multipart", "path"]
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MULTIPART_BOUNDARY = "----itadoriProbeBoundary7f8a"


class StateChangingProbeBlocked(RuntimeError):
    """Raised when a mutating HTTP method is attempted with allow_state_changing_probes=False."""


def injection_gates(ctx: CheckContext, check_name: str, check_config) -> CheckResult | None:
    """Run the standard active-check gates.

    Returns None when the check may proceed, otherwise a CheckResult to return
    immediately (empty when simply disabled; an error finding when a hard gate
    such as authorization or transport fails).
    """
    if check_config is None or not getattr(check_config, "enabled", False):
        return CheckResult()

    if not ctx.config.authorization.acknowledged:
        return CheckResult(
            findings=[
                make_error_finding(
                    ctx,
                    check_name=check_name,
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
                    check_name=check_name,
                    reason_code="transport_unavailable",
                    message="Transport not provided in check context",
                )
            ]
        )

    return None


def candidate_params(ctx: CheckContext, config_params: list[str] | None) -> list[str]:
    """Ordered unique parameters: those present in the target query string
    first, then any explicitly configured names."""
    params: list[str] = []
    if ctx.target.query:
        for key, _ in urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True):
            if key not in params:
                params.append(key)
    for p in config_params or []:
        if p not in params:
            params.append(p)
    return params


def build_probe_target(ctx: CheckContext, param: str, value: str) -> Target:
    """Return a copy of the context target with `param` set to `value`.

    Existing occurrences are replaced in place; a missing parameter is
    appended. All other query parameters are preserved verbatim.
    """
    existing = (
        urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
        if ctx.target.query
        else []
    )
    found = False
    new_qsl: list[tuple[str, str]] = []
    for k, v in existing:
        if k == param:
            new_qsl.append((k, value))
            found = True
        else:
            new_qsl.append((k, v))
    if not found:
        new_qsl.append((param, value))
    return Target(
        scheme=ctx.target.scheme,
        hostname=ctx.target.hostname,
        port=ctx.target.port,
        path=ctx.target.path,
        query=urllib.parse.urlencode(new_qsl),
    )


def get_baseline_response(ctx: CheckContext, check_name: str):
    """Return (baseline_response, error_result). Exactly one is non-None."""
    resp = ctx.response
    if resp is not None:
        return resp, None
    try:
        return ctx.transport.request("GET", ctx.target), None
    except Exception as exc:
        return None, CheckResult(
            findings=[
                make_error_finding(
                    ctx,
                    check_name=check_name,
                    reason_code="baseline_request_failed",
                    message=f"Baseline request failed: {exc}",
                )
            ]
        )


def endpoint_probe_allowed(endpoint: EndpointSpec, config: Any) -> bool:
    """Return False for state-changing verbs unless checks.allow_state_changing_probes is True."""
    method = (endpoint.method or "GET").upper()
    if method in _STATE_CHANGING_METHODS:
        checks_cfg = getattr(config, "checks", None)
        return bool(getattr(checks_cfg, "allow_state_changing_probes", False))
    return True


def target_for_probe(
    endpoint: EndpointSpec,
    ctx: CheckContext,
    *,
    path_override: str | None = None,
    query_override: str | None = None,
) -> Target:
    """Build a Target from an EndpointSpec safely bound to URL components."""
    parsed = urllib.parse.urlsplit(endpoint.url)
    scheme = parsed.scheme or ctx.target.scheme
    raw_host = parsed.hostname or ctx.target.hostname
    host = normalize_hostname(raw_host)
    port = parsed.port or (443 if scheme == "https" else 80)
    path = path_override if path_override is not None else (parsed.path or "/")
    query = query_override if query_override is not None else (parsed.query or "")
    return Target(scheme=scheme, hostname=host, port=port, path=path, query=query)


def _default_body_dict(endpoint: EndpointSpec) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    defaults = dict(getattr(endpoint, "body_defaults", None) or {})
    for pname in getattr(endpoint, "body_params", None) or []:
        if pname in defaults and defaults[pname] is not None:
            obj[pname] = defaults[pname]
        elif pname not in obj:
            obj[pname] = "test"
    for k, v in defaults.items():
        if k not in obj and v is not None:
            obj[k] = v
    return obj


def _build_query_string(
    base_pairs: list[tuple[str, str]],
    param: str,
    value: Any,
    *,
    raw_query: bool = False,
) -> str:
    str_val = "" if value is None else str(value)
    if not raw_query:
        new_qsl: list[tuple[str, str]] = []
        found = False
        for k, v in base_pairs:
            if k == param:
                new_qsl.append((k, str_val))
                found = True
            else:
                new_qsl.append((k, v))
        if not found:
            new_qsl.append((param, str_val))
        return urllib.parse.urlencode(new_qsl)

    parts: list[str] = []
    found = False
    for k, v in base_pairs:
        if k == param:
            parts.append(f"{urllib.parse.quote(k, safe='')}={str_val}")
            found = True
        else:
            parts.append(
                f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
            )
    if not found:
        parts.append(f"{urllib.parse.quote(param, safe='')}={str_val}")
    return "&".join(parts)


def _encode_multipart(pairs: list[tuple[str, str]]) -> tuple[bytes, str]:
    chunks: list[bytes] = []
    for k, v in pairs:
        chunks.append(
            (
                f"--{_MULTIPART_BOUNDARY}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n"
            ).encode("utf-8")
        )
    chunks.append(f"--{_MULTIPART_BOUNDARY}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={_MULTIPART_BOUNDARY}"


def _substitute_path_param(path: str, param: str, value: Any) -> str:
    str_val = urllib.parse.quote("" if value is None else str(value), safe="")
    token = "{" + param + "}"
    if token in path:
        return path.replace(token, str_val)
    # Optional fallback: replace numeric segment when param == "<index>" or "id" on unmatched paths
    segments = path.split("/")
    for idx, seg in enumerate(segments):
        if seg.isdigit() and (param in ("id", str(idx))):
            segments[idx] = str_val
            return "/".join(segments)
    raise ValueError(f"Path parameter '{param}' not found in endpoint path {path!r}")


def send_probe(
    ctx: CheckContext,
    endpoint: EndpointSpec,
    location: ProbeLocation,
    param: str,
    value: Any,
    *,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    raw_query: bool = False,
) -> NetworkResponse:
    """Construct and dispatch a query, JSON, form, multipart, or path probe through pinned transport."""
    if ctx.transport is None:
        raise RuntimeError("CheckContext.transport is required for send_probe")

    method = (endpoint.method or "GET").upper()
    if not endpoint_probe_allowed(endpoint, ctx.config):
        raise StateChangingProbeBlocked(
            f"Blocked {method} probe to {endpoint.url}: checks.allow_state_changing_probes is False"
        )

    parsed_ep = urllib.parse.urlsplit(endpoint.url)
    req_headers: list[tuple[str, str]] = (
        list(headers.items()) if isinstance(headers, dict) else list(headers or [])
    )
    existing_hdr_keys = {k.lower() for k, _ in req_headers}
    body_bytes: bytes | None = None
    path_override: str | None = None
    query_override: str | None = None

    if location == "query":
        q_pairs: list[tuple[str, str]] = []
        for k, v in (getattr(endpoint, "query_defaults", None) or {}).items():
            q_pairs.append((str(k), str(v)))
        if parsed_ep.query:
            seen_q = {k for k, _ in q_pairs}
            for k, v in urllib.parse.parse_qsl(parsed_ep.query, keep_blank_values=True):
                if k not in seen_q:
                    q_pairs.append((k, v))
                    seen_q.add(k)
        query_override = _build_query_string(q_pairs, param, value, raw_query=raw_query)

    elif location == "json":
        payload_obj = _default_body_dict(endpoint)
        payload_obj[param] = value  # preserve structured values (e.g. {"$ne": ""}) un-stringified
        body_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        if "content-type" not in existing_hdr_keys:
            req_headers.append(("Content-Type", "application/json"))

    elif location == "form":
        body_dict = _default_body_dict(endpoint)
        body_dict[param] = "" if value is None else str(value)
        pairs = [(str(k), str(v)) for k, v in body_dict.items()]
        body_bytes = urllib.parse.urlencode(pairs).encode("utf-8")
        if "content-type" not in existing_hdr_keys:
            req_headers.append(("Content-Type", "application/x-www-form-urlencoded"))

    elif location == "multipart":
        body_dict = _default_body_dict(endpoint)
        body_dict[param] = "" if value is None else str(value)
        pairs = [(str(k), str(v)) for k, v in body_dict.items()]
        body_bytes, ct_header = _encode_multipart(pairs)
        if "content-type" not in existing_hdr_keys:
            req_headers.append(("Content-Type", ct_header))

    elif location == "path":
        raw_path = parsed_ep.path or "/"
        path_override = _substitute_path_param(raw_path, param, value)

    else:
        raise ValueError(f"Unsupported probe location: {location!r}")

    probe_target = target_for_probe(
        endpoint, ctx, path_override=path_override, query_override=query_override
    )
    req_kwargs: dict[str, Any] = {}
    if req_headers:
        req_kwargs["headers"] = req_headers
    if body_bytes is not None:
        req_kwargs["body"] = body_bytes
    return ctx.transport.request(method, probe_target, **req_kwargs)


def iter_probe_points(
    ctx: CheckContext,
    config_params: list[str] | None,
    *,
    include_locations: tuple[ProbeLocation, ...] = ("query", "json", "form", "multipart", "path"),
    max_endpoint_probes: int = 24,
) -> list[tuple[EndpointSpec, ProbeLocation, str]]:
    """Yield deduplicated (EndpointSpec, location, param) probe tuples for ctx.target.

    1. Always preserves ctx.target query params first (exact GET-query order).
    2. Includes EndpointSpecs on ctx.target's path.
    3. On the scan's root/seed target, also includes state-changing body-only
       EndpointSpecs (e.g. OpenAPI POST /api/feedback or POST <form>) whose paths
       are not covered as standalone GET targets in ctx.discovered_urls.
    """
    points: list[tuple[EndpointSpec, ProbeLocation, str]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def _add(ep: EndpointSpec, loc: ProbeLocation, param: str) -> None:
        if loc not in include_locations or not param:
            return
        if not endpoint_probe_allowed(ep, ctx.config):
            return
        method = (ep.method or "GET").upper()
        key = (ep.url, method, loc, param)
        if key in seen:
            return
        seen.add(key)
        points.append((ep, loc, param))

    # 1. Existing target query behavior (preserved identically first)
    base_url = urllib.parse.urlunsplit(
        (
            ctx.target.scheme,
            f"{ctx.target.hostname}:{ctx.target.port}"
            if ctx.target.port not in (80, 443)
            else ctx.target.hostname,
            ctx.target.path or "/",
            "",
            "",
        )
    )
    q_defaults = (
        dict(urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True))
        if ctx.target.query
        else {}
    )
    q_names = candidate_params(ctx, config_params)
    if q_names:
        base_ep = EndpointSpec(
            url=base_url,
            method="GET",
            query_params=q_names,
            query_defaults={k: v for k, v in q_defaults.items() if v},
            source="crawler",
        )
        for p in q_names:
            _add(base_ep, "query", p)

    # 2. Enriched EndpointSpecs scoped to ctx.target (and unvisited body-only endpoints on seed root)
    target_path = ctx.target.path or "/"
    discovered_paths = {
        urllib.parse.urlsplit(u).path or "/"
        for u in (getattr(ctx, "discovered_urls", ()) or ())
    }
    first_discovered_path = (
        urllib.parse.urlsplit(ctx.discovered_urls[0]).path or "/"
        if getattr(ctx, "discovered_urls", None)
        else target_path
    )
    is_seed_root = target_path == "/" or target_path == first_discovered_path

    extra_count = 0
    for ep in getattr(ctx, "endpoints", ()) or ():
        if extra_count >= max_endpoint_probes:
            break
        ep_path = urllib.parse.urlsplit(ep.url).path or "/"
        ep_method = (ep.method or "GET").upper()
        matches_here = ep_path == target_path
        is_body_only_on_seed = (
            is_seed_root
            and ep_method in _STATE_CHANGING_METHODS
            and ep_path not in discovered_paths
        )
        if not (matches_here or is_body_only_on_seed):
            continue
        ct = (getattr(ep, "content_type", None) or "").lower()
        body_loc: ProbeLocation = (
            "json"
            if "json" in ct
            else ("multipart" if "multipart" in ct else "form")
        )
        for p in getattr(ep, "query_params", None) or []:
            if extra_count >= max_endpoint_probes:
                break
            _add(ep, "query", p)
            extra_count += 1
        for p in getattr(ep, "body_params", None) or []:
            if extra_count >= max_endpoint_probes:
                break
            _add(ep, body_loc, p)
            extra_count += 1
        for p in getattr(ep, "path_params", None) or []:
            if extra_count >= max_endpoint_probes:
                break
            _add(ep, "path", p)
            extra_count += 1

    return points
