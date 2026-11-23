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

import urllib.parse

from challenger.checks.base import CheckContext, CheckResult, make_error_finding
from challenger.net.transport import Target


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
