"""Shared EndpointSpec multi-location helpers for migrated injection checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
import urllib.parse

from challenger.checks.base import CheckContext
from challenger.checks.injection_common import ProbeLocation, send_probe
from challenger.discovery.attack import EndpointSpec
from challenger.net.transport import NetworkResponse
from challenger.verification.refute import RefuteOutcome, refute_gate


def is_root_query_point(
    ctx: CheckContext, endpoint: EndpointSpec, location: ProbeLocation
) -> bool:
    """True when probing a query parameter directly on the seed ``ctx.target`` path."""
    ep_path = urllib.parse.urlsplit(endpoint.url).path or "/"
    ctx_path = ctx.target.path or "/"
    return location == "query" and ep_path == ctx_path


def endpoint_probe_path(ctx: CheckContext, endpoint: EndpointSpec) -> str:
    """Return URL path used for soft-404 and relative comparisons."""
    return urllib.parse.urlsplit(endpoint.url).path or ctx.target.path or "/"


def point_default_value(
    ctx: CheckContext, endpoint: EndpointSpec, location: ProbeLocation, param: str
) -> str:
    """Return baseline default value for ``param`` at ``(endpoint, location)``."""
    if location == "query":
        qsl = (
            urllib.parse.parse_qsl(ctx.target.query, keep_blank_values=True)
            if ctx.target.query
            else []
        )
        for k, v in qsl:
            if k == param:
                return v
        return str((getattr(endpoint, "query_defaults", None) or {}).get(param) or "")
    defaults = getattr(endpoint, "body_defaults", None) or {}
    val = defaults.get(param)
    return "" if val is None else str(val)


def slug_for_point(
    ctx: CheckContext, endpoint: EndpointSpec, location: ProbeLocation, param: str
) -> tuple[str, str, str | None]:
    """Return ``(finding_id_suffix, stable_key_suffix, explicit_target_url)``.

    Preserves exact root query ``finding.id`` / ``stable_key`` for existing unit tests,
    while disambiguating discovered endpoints and non-query locations cleanly.
    """
    if is_root_query_point(ctx, endpoint, location):
        return param, param, None
    ep_path = urllib.parse.urlsplit(endpoint.url).path or "/"
    path_slug = ep_path.strip("/").replace("/", "_") or "root"
    tag = f"{path_slug}_{location}_{param}"
    return tag, tag, endpoint.url


def get_point_baseline(
    ctx: CheckContext,
    endpoint: EndpointSpec,
    location: ProbeLocation,
    param: str,
    root_baseline: NetworkResponse,
    cache: dict[tuple[str, str, str], NetworkResponse],
    *,
    default_fallback: str = "normaltest",
) -> tuple[NetworkResponse | None, Exception | None]:
    """Return baseline response for ``(endpoint, location)``, reusing cached entries."""
    if is_root_query_point(ctx, endpoint, location):
        return root_baseline, None
    cache_key = (endpoint.url, (endpoint.method or "GET").upper(), location)
    if cache_key in cache:
        return cache[cache_key], None
    default_val = point_default_value(ctx, endpoint, location, param) or default_fallback
    try:
        resp = send_probe(ctx, endpoint, location, param, default_val)
    except Exception as exc:
        return None, exc
    cache[cache_key] = resp
    return resp, None


def refute_point(
    ctx: CheckContext,
    endpoint: EndpointSpec,
    location: ProbeLocation,
    param: str,
    signal_fn: Callable[[NetworkResponse], bool],
    *,
    benign_value: str | None = None,
) -> tuple[RefuteOutcome | None, bool]:
    """Verify signal via ``refute_gate`` (root query) or a benign ``send_probe`` control.

    Returns ``(refute_outcome, benign_reproduced)``. If ``benign_reproduced`` is
    True for a non-root/non-query endpoint, the caller must reject the finding.
    """
    if is_root_query_point(ctx, endpoint, location):
        return refute_gate(ctx, param=param, signal_fn=signal_fn), False
    val = (
        benign_value
        if benign_value is not None
        else (point_default_value(ctx, endpoint, location, param) or "challenger_benign_val")
    )
    try:
        benign_resp = send_probe(ctx, endpoint, location, param, val)
    except Exception:
        return None, False
    return None, bool(signal_fn(benign_resp))
