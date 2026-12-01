"""Check coverage summary & setup-hint classification across all registered checks."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlsplit

from challenger.checks import registry
from challenger.config import AppConfig
from challenger.killchain import phase_for_check
from challenger.models import Finding, FindingStatus, Observation

CHECK_STATUS_ORDER: tuple[str, ...] = (
    "ran_with_findings",
    "ran_clean",
    "needs_setup",
    "disabled",
    "skipped",
)

CHECK_STATUS_LABELS: dict[str, str] = {
    "ran_with_findings": "Ran with findings",
    "ran_clean": "Ran clean",
    "needs_setup": "Needs setup",
    "disabled": "Disabled",
    "skipped": "Skipped",
}

CHECK_SETUP_HINTS: dict[str, str] = {
    "ssrf": "Set checks.ssrf.oob_public_base_url (public callback URL for remote targets) and checks.ssrf.parameters.",
    "race_condition": "Set checks.race_condition.path (plus method/body/expect_single_success) to a state-changing endpoint.",
    "multi_account_idor": "Set checks.multi_account_idor.path plus account_a_headers and account_b_headers for two authenticated accounts.",
    "iast_correlation": "Instrument target with ChallengerIASTMiddleware (/.challenger-iast) and set CHALLENGER_IAST_KEY env var (checks.iast_correlation.api_key_env).",
    "cloud_config": "Enable checks.cloud_config.enumerate_buckets and/or checks.cloud_config.probe_metadata.",
    "port_scan": "Set checks.port_scan.ports to non-web TCP ports (or leave empty [] to scan default service ports).",
    "dom_xss": "Install Playwright/Chromium (playwright install chromium) and configure checks.dom_xss.parameters.",
    "websocket_injection": "Set checks.websocket_injection.endpoints (or expose ws:// / wss:// URLs in target responses).",
}

_SETUP_REASON_CODES: dict[str, set[str]] = {
    "ssrf": {"callback_unreachable_from_target", "no_parameters_configured"},
    "race_condition": {"no_endpoint_configured"},
    "multi_account_idor": {"accounts_not_configured"},
    "dom_xss": {"playwright_unavailable", "no_candidate_parameters"},
}


def _target_ports(targets_scanned: list[str] | None) -> set[int]:
    ports: set[int] = set()
    for raw in targets_scanned or []:
        try:
            parsed = urlsplit(raw)
            ports.add(parsed.port or (443 if parsed.scheme == "https" else 80))
        except Exception:
            continue
    return ports or {443}


def _detect_needs_setup(
    chk: str,
    chk_cfg: Any,
    chk_findings: list[Finding],
    chk_obs: list[Observation],
    targets_scanned: list[str] | None,
) -> str | None:
    """Return setup detail string when check is missing setup prerequisites, else None."""
    reason_codes = {f.reason_code for f in chk_findings if f.reason_code}
    has_non_setup_outcome = any(
        f.status in (FindingStatus.confirmed, FindingStatus.candidate)
        or (f.status == FindingStatus.rejected and f.check != "port_scan")
        for f in chk_findings
    )

    if chk == "ssrf":
        setup_reasons = _SETUP_REASON_CODES["ssrf"]
        if reason_codes & setup_reasons and not has_non_setup_outcome:
            return "OOB callback URL or candidate parameters not configured for target"
        if chk_cfg is not None and not getattr(chk_cfg, "parameters", None) and not chk_findings:
            return "No candidate SSRF parameters configured"
        return None

    if chk == "race_condition":
        if "no_endpoint_configured" in reason_codes or (
            chk_cfg is not None and not getattr(chk_cfg, "path", None)
        ):
            return "Race target path not configured"
        return None

    if chk == "multi_account_idor":
        if "accounts_not_configured" in reason_codes or (
            chk_cfg is not None
            and (
                not getattr(chk_cfg, "path", None)
                or not getattr(chk_cfg, "account_a_headers", None)
                or not getattr(chk_cfg, "account_b_headers", None)
            )
        ):
            return "Target path and two account credential sets not configured"
        return None

    if chk == "iast_correlation":
        key_env = getattr(chk_cfg, "api_key_env", "CHALLENGER_IAST_KEY") if chk_cfg is not None else "CHALLENGER_IAST_KEY"
        if not chk_findings:
            if not os.environ.get(key_env, ""):
                return f"Environment variable {key_env} not set"
            if chk_obs and all(o.evidence.get("agent_present") is False for o in chk_obs):
                return "IAST middleware agent not detected at configured path"
        return None

    if chk == "cloud_config":
        if chk_cfg is not None and not getattr(chk_cfg, "enumerate_buckets", False) and not getattr(
            chk_cfg, "probe_metadata", False
        ):
            if not chk_findings and not chk_obs:
                return "Both enumerate_buckets and probe_metadata are false (no-op)"
        return None

    if chk == "port_scan":
        if chk_cfg is not None:
            cfg_ports = list(getattr(chk_cfg, "ports", None) or [])
            if cfg_ports:
                tports = _target_ports(targets_scanned)
                if set(cfg_ports) <= tports and not any(
                    f.status in (FindingStatus.confirmed, FindingStatus.inconclusive)
                    for f in chk_findings
                ):
                    return f"Configured ports {cfg_ports} only cover target web port(s) {sorted(tports)}"
        return None

    if chk == "dom_xss":
        if reason_codes & _SETUP_REASON_CODES["dom_xss"] and not has_non_setup_outcome:
            return "Playwright/Chromium or candidate parameters unavailable"
        return None

    return None


def _count_statuses(chk_findings: list[Finding]) -> dict[str, int]:
    counts = {
        "confirmed": 0,
        "candidate": 0,
        "rejected": 0,
        "inconclusive": 0,
        "error": 0,
    }
    for f in chk_findings:
        s = f.status.value if hasattr(f.status, "value") else str(f.status)
        if s in counts:
            counts[s] += 1
    return counts


def build_check_coverage(
    config: AppConfig | None,
    *,
    executed_checks: list[str],
    skipped_checks: list[str],
    findings: list[Finding],
    observations: list[Observation],
    targets_scanned: list[str] | None = None,
) -> dict[str, Any]:
    """Classify every registered check into the 5 visibility buckets with setup hints."""
    executed_set = set(executed_checks)
    skipped_set = set(skipped_checks)

    findings_by_check: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_check.setdefault(f.check, []).append(f)

    obs_by_check: dict[str, list[Observation]] = {}
    for o in observations:
        obs_by_check.setdefault(o.check, []).append(o)

    entries: list[dict[str, Any]] = []
    totals = {status: 0 for status in CHECK_STATUS_ORDER}

    for chk in registry.available_checks():
        attr = registry.config_attr_for(chk) or chk
        chk_cfg = getattr(config.checks, attr, None) if config is not None else None
        is_enabled = bool(chk_cfg and getattr(chk_cfg, "enabled", False)) if config is not None else None

        chk_findings = findings_by_check.get(chk, [])
        chk_obs = obs_by_check.get(chk, [])
        fcounts = _count_statuses(chk_findings)
        setup_hint = CHECK_SETUP_HINTS.get(chk)
        detail: str | None = None

        if is_enabled is False:
            status = "disabled"
        elif chk in skipped_set or (is_enabled is True and chk not in executed_set):
            status = "skipped"
            detail = "Gated by kill_chain.max_phase or target blocked/skipped"
        elif chk not in executed_set and not chk_findings and not chk_obs:
            status = "disabled" if config is None else "skipped"
        else:
            setup_detail = _detect_needs_setup(chk, chk_cfg, chk_findings, chk_obs, targets_scanned)
            if setup_detail is not None:
                status = "needs_setup"
                detail = setup_detail
            elif fcounts["confirmed"] > 0 or fcounts["candidate"] > 0:
                status = "ran_with_findings"
            else:
                status = "ran_clean"

        totals[status] += 1
        entries.append(
            {
                "check": chk,
                "status": status,
                "phase": phase_for_check(chk).value,
                "setup_hint": setup_hint if status == "needs_setup" else None,
                "detail": detail,
                "counts": fcounts,
            }
        )

    return {
        "counts": totals,
        "checks": entries,
    }


def coverage_from_report_parts(
    *,
    config_summary: dict[str, Any],
    kill_chain: dict[str, Any],
    findings: list[Finding],
    observations: list[Observation],
) -> dict[str, Any]:
    """Return existing check_coverage from config_summary or derive a compatible fallback."""
    existing = (config_summary or {}).get("check_coverage")
    if isinstance(existing, dict) and isinstance(existing.get("checks"), list):
        return existing

    executed: set[str] = set((config_summary or {}).get("enabled_checks") or [])
    skipped: set[str] = set()
    for pdata in (kill_chain or {}).get("phases", {}).values():
        if isinstance(pdata, dict):
            executed.update(pdata.get("checks_run") or [])
            skipped.update(pdata.get("checks_skipped") or [])
    for f in findings:
        executed.add(f.check)
    for o in observations:
        executed.add(o.check)

    return build_check_coverage(
        None,
        executed_checks=sorted(executed),
        skipped_checks=sorted(skipped - executed),
        findings=findings,
        observations=observations,
    )
