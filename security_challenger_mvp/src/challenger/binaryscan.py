"""Unified binary security scanning (desktop-scan + deep-scan + rev-scan).

Staged static pipeline behind ``binary-scan``:
  - ``triage``          — desktop surface triage (PE headers, hardening,
                          imports, .NET/Electron asar, secrets, endpoints) plus
                          fast native byte identification & crypto/anti-debug markers
  - ``static_analysis`` — shared single ``angr`` CFG build reused across
                          CFG reachability (deep-scan) and function decompilation
                          (rev-scan), plus optional FLOSS string recovery

Behavioral execution engines (``emu-scan`` and ``runtime-scan``) remain
separate commands and are never included as ``binary-scan`` stages.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

from challenger.deepscan import DeepScanError, analyze_binary, build_angr_cfg, function_reachability_map
from challenger.desktopscan import DesktopScanError, run_desktop_scan
from challenger.revscan import RevScanError, detect_format, run_rev_scan
from challenger.shared.findings import dedupe_findings
from challenger.shared.reports import (
    SEV_ORDER as _SEV_ORDER,
    format_severity_counts as _format_sev_counts,
    render_endpoints_section as _render_endpoints_section,
    render_findings_table as _render_findings_table,
    severity_summary_bullet as _sev_bullet,
    tally_findings as _tally_findings,
    write_weapon_reports as _write_weapon_reports,
)

TOOL = "challenger-binary-scan"
VALID_STAGES = ("triage", "recover", "static_analysis")
DEFAULT_STAGES = ("triage", "static_analysis")
_NATIVE_FORMATS = {"PE", "ELF", "Mach-O", "Mach-O-fat"}


class BinaryScanError(Exception):
    """User-facing failure: bad input, unsupported stage, or binary load failure."""


def normalize_stages(
    stages: Iterable[str] | str | None,
    *,
    recover: bool = False,
) -> list[str]:
    """Validate and normalize requested pipeline stages."""
    if stages is None:
        base = ["triage", "recover", "static_analysis"] if recover else list(DEFAULT_STAGES)
        return base
    raw_items: list[str] = (
        [stages] if isinstance(stages, str) else list(stages)
    )
    tokens: list[str] = []
    for item in raw_items:
        for part in str(item).split(","):
            norm = part.strip().lower().replace("-", "_")
            if norm:
                tokens.append(norm)
    if not tokens:
        return ["triage", "recover", "static_analysis"] if recover else list(DEFAULT_STAGES)
    if "all" in tokens:
        return list(VALID_STAGES)

    ordered: list[str] = []
    for tok in tokens:
        if tok not in VALID_STAGES:
            raise BinaryScanError(
                f"invalid binary-scan stage {tok!r}; expected one of: {', '.join(VALID_STAGES)}"
            )
        if tok not in ordered:
            ordered.append(tok)
    if recover and "recover" not in ordered:
        ordered.append("recover")
    return ordered


def run_binary_scan(
    target: str,
    *,
    stages: Iterable[str] | str | None = None,
    recover: bool = False,
    recovered_dir: Path | None = None,
    recovery_limits: Any = None,
    no_floss: bool = False,
    no_decompile: bool = False,
    max_functions: int = 12,
    min_length: int = 6,
    cfg_max_time_s: int = 180,
) -> dict[str, Any]:
    """Run staged static binary analysis on a PE/ELF/Mach-O binary, .asar, or directory."""
    t0 = time.time()
    stage_list = normalize_stages(stages, recover=recover)

    p = Path(target)
    if not p.exists():
        raise BinaryScanError(f"target not found: {target!r}")

    is_native = False
    fmt = "unknown"
    raw = b""
    sha256 = ""
    if p.is_file():
        raw = p.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        fmt = detect_format(raw)
        is_native = fmt in _NATIVE_FORMATS

    findings: list[dict[str, Any]] = []
    endpoints: list[str] = []
    artifacts: list[dict[str, Any]] = []
    identification: list[dict[str, Any]] = []
    recovered_strings: list[dict[str, Any]] = []
    decompiled_functions: list[dict[str, Any]] = []
    pseudocode: dict[str, str] = {}
    binary_meta: dict[str, Any] = {
        "path": str(p),
        "format": fmt,
        **({"sha256": sha256, "size_bytes": len(raw)} if p.is_file() else {}),
    }
    stage_status: dict[str, str] = {}
    executed_stages: list[str] = []
    stats: dict[str, Any] = {
        "cfg_builds": 0,
        "functions": 0,
        "cfg_seconds": 0.0,
    }

    # ---------------------------------------------------------------- triage
    rev_triage_ran = False
    if "triage" in stage_list:
        triage_ok = False
        try:
            desk_report = run_desktop_scan(str(p))
            findings.extend(desk_report.get("findings", []))
            endpoints.extend(desk_report.get("endpoints", []))
            artifacts = desk_report.get("artifacts", [])
            stats.update(
                {f"triage_{k}": v for k, v in desk_report.get("stats", {}).items()}
            )
            triage_ok = True
        except DesktopScanError as exc:
            if not is_native:
                raise BinaryScanError(str(exc)) from exc

        if is_native:
            try:
                rev_fast = run_rev_scan(
                    str(p),
                    no_floss=True,
                    no_decompile=True,
                    min_length=min_length,
                )
                findings.extend(rev_fast.get("findings", []))
                identification = rev_fast.get("identification", [])
                binary_meta.update(rev_fast.get("binary", {}))
                rev_triage_ran = True
                triage_ok = True
            except RevScanError as exc:
                if not triage_ok:
                    raise BinaryScanError(str(exc)) from exc

        if triage_ok:
            executed_stages.append("triage")
            stage_status["triage"] = "ok"

    report_id = f"binary-scan-{uuid.uuid4().hex[:12]}"
    shared_proj: Any = None
    shared_cfg: Any = None
    shared_cfg_s: float = 0.0

    # ------------------------------------------------------- static_analysis
    if "static_analysis" in stage_list:
        if not is_native:
            stage_status["static_analysis"] = (
                "skipped (requires a single PE/ELF/Mach-O binary)"
            )
        else:
            try:
                shared_proj, shared_cfg, shared_cfg_s = build_angr_cfg(p)
                stats["cfg_builds"] = 1
                deep_findings, deep_stats = analyze_binary(
                    p,
                    cfg_max_time_s=cfg_max_time_s,
                    proj=shared_proj,
                    cfg=shared_cfg,
                    cfg_time=shared_cfg_s,
                )
                findings.extend(deep_findings)
                stats["functions"] = deep_stats.get("functions", 0)
                stats["cfg_seconds"] = deep_stats.get("cfg_seconds", 0.0)
                stats["symbols_seen"] = deep_stats.get("symbols_seen", 0)
                stats["sink_symbols_matched"] = deep_stats.get("sink_symbols_matched", 0)
                binary_meta.setdefault("arch", deep_stats.get("arch"))
                binary_meta.setdefault("entry", deep_stats.get("entry"))

                rev_report = run_rev_scan(
                    str(p),
                    no_floss=no_floss,
                    no_decompile=no_decompile,
                    max_functions=max_functions,
                    min_length=min_length,
                    proj=shared_proj,
                    cfg=shared_cfg,
                )
                if not rev_triage_ran:
                    identification = rev_report.get("identification", [])
                    binary_meta.update(rev_report.get("binary", {}))
                findings.extend(rev_report.get("findings", []))
                endpoints.extend(rev_report.get("endpoints", []))
                recovered_strings = rev_report.get("recovered_strings", [])
                decompiled_functions = rev_report.get("decompiled_functions", [])
                pseudocode = rev_report.get("pseudocode", {})
                stats["decompiled_functions"] = len(decompiled_functions)
                executed_stages.append("static_analysis")
                stage_status["static_analysis"] = "ok"
            except (DeepScanError, RevScanError) as exc:
                raise BinaryScanError(str(exc)) from exc

    # -------------------------------------------------------------- recover
    recovery_coverage: dict[str, Any] | None = None
    recovery_manifest_dict: dict[str, Any] | None = None
    if "recover" in stage_list:
        from challenger.recovery.asar import recover_asar
        from challenger.recovery.base import (
            build_coverage_summary,
            detect as detect_recovery_format,
            feed_recovered_tree,
        )
        from challenger.recovery.dotnet_backend import recover_dotnet
        from challenger.recovery.native_backend import apply_reachability, recover_native
        from challenger.recovery.pyinstaller_backend import recover_pyinstaller

        rec_fmt = detect_recovery_format(p) if p.is_file() else None
        rec_out = Path(recovered_dir) if recovered_dir else (Path("./data/recovered") / report_id)
        manifest = None
        fidelity: str = "source"
        if rec_fmt == "asar":
            manifest = recover_asar(p, rec_out, recovery_limits)
        elif rec_fmt == "dotnet":
            manifest = recover_dotnet(p, rec_out, recovery_limits)
        elif rec_fmt == "pyinstaller":
            manifest = recover_pyinstaller(p, rec_out, recovery_limits)
        elif rec_fmt == "native":
            fidelity = "pseudocode"
            if shared_proj is None or shared_cfg is None:
                shared_proj, shared_cfg, shared_cfg_s = build_angr_cfg(p)
                stats["cfg_builds"] = 1
            manifest = recover_native(
                p,
                rec_out,
                recovery_limits,
                proj=shared_proj,
                cfg=shared_cfg,
                max_functions=max_functions,
            )

        if manifest is not None:
            recovery_manifest_dict = manifest.to_dict()
            recovery_coverage = build_coverage_summary(manifest)
            if manifest.units:
                rec_findings, rec_stats = feed_recovered_tree(
                    rec_out,
                    manifest,
                    target_label=str(p),
                    source_fidelity=fidelity,  # type: ignore[arg-type]
                    limits=recovery_limits,
                    intel=False,
                )
                if fidelity == "pseudocode" and shared_proj is not None and shared_cfg is not None:
                    apply_reachability(
                        rec_findings,
                        function_reachability_map(shared_proj, shared_cfg),
                    )
                findings.extend(rec_findings)
                stats["recovered_files_scanned"] = rec_stats["files_scanned"]
            if not recovery_coverage["complete_enough_for_clean_verdict"]:
                findings.append(
                    {
                        "kind": "coverage",
                        "rule": "recovery.incomplete-coverage",
                        "severity": "informational",
                        "confidence": "high",
                        "status": "candidate",
                        "description": "Code recovery incomplete: "
                        + "; ".join(recovery_coverage["coverage_warnings"] or ["incomplete"]),
                        "file": str(p),
                        "line": 0,
                        "excerpt": (
                            f"recovered {recovery_coverage['recovered_pct']}% · "
                            f"partial {recovery_coverage['partial_pct']}% · "
                            f"failed {recovery_coverage['failed_pct']}%"
                        ),
                    }
                )
            executed_stages.append("recover")
            stage_status["recover"] = manifest.backend_status
        else:
            stage_status["recover"] = f"skipped (unsupported format {rec_fmt or 'directory'})"

    deduped = dedupe_findings(findings)
    unique_endpoints = sorted(set(endpoints))
    by_sev, by_kind = _tally_findings(
        deduped,
        sort_key=lambda f: (
            _SEV_ORDER.get(f["severity"], 9),
            f.get("file", ""),
            f.get("rule", ""),
        ),
    )
    stats["duration_seconds"] = round(time.time() - t0, 2)

    out_report: dict[str, Any] = {
        "tool": TOOL,
        "report_id": report_id,
        "target": target,
        "stages_requested": stage_list,
        "stages_executed": executed_stages,
        "stage_status": stage_status,
        "binary": binary_meta,
        "artifacts": artifacts,
        "identification": identification,
        "recovered_strings": recovered_strings,
        "decompiled_functions": decompiled_functions,
        "pseudocode": pseudocode,
        "stats": stats,
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "endpoints": unique_endpoints,
        "findings": deduped,
    }
    if recovery_coverage is not None:
        out_report["recovery_coverage"] = recovery_coverage
        out_report["recovery_manifest"] = recovery_manifest_dict
    return out_report


def render_markdown(report: dict[str, Any]) -> str:
    b = report.get("binary", {})
    lines = [
        f"# Binary Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}` · stages: `{', '.join(report['stages_executed']) or 'none'}`",
        f"- format: `{b.get('format', 'unknown')}` · cfg builds: {report['stats'].get('cfg_builds', 0)} · "
        f"functions: {report['stats'].get('functions', 0)} · "
        f"duration: {report['stats'].get('duration_seconds', 0)}s",
        _sev_bullet(report["counts_by_severity"]),
        "",
        "> Static binary findings are candidates for review, not confirmed exploits.",
        "",
    ]
    lines += _render_findings_table(report["findings"], include_kind=True, include_location=True)
    cov = report.get("recovery_coverage")
    if cov:
        lines += [
            "",
            "## Recovery Coverage",
            "",
            f"- backend: `{cov['backend']}` · recovered: {cov['recovered_pct']}% · "
            f"partial: {cov['partial_pct']}% · failed: {cov['failed_pct']}% "
            f"({cov['units_recovered']}/{cov['units_total']} units)",
        ]
        if cov.get("scope_disclosure"):
            lines.append(f"- scope: {cov['scope_disclosure']}")
        if not cov.get("complete_enough_for_clean_verdict", True):
            lines.append(
                "- **INCOMPLETE COVERAGE — DO NOT TREAT AS CLEAN**: "
                + "; ".join(cov.get("coverage_warnings") or [])
            )
    lines += _render_endpoints_section(report.get("endpoints"))
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], out_dir: Path) -> dict[str, str]:
    sev_txt = _format_sev_counts(report["counts_by_severity"], sep=":", sort=False) or "clean"
    stages = ",".join(report.get("stages_executed", [])) or "none"
    return _write_weapon_reports(
        report,
        out_dir,
        render_markdown=render_markdown,
        txt_summary=(
            f"binary scan ({stages}) {report['report_id']} — {report['target']}\n"
            f"cfg_builds {report['stats'].get('cfg_builds', 0)} · "
            f"findings {len(report['findings'])} ({sev_txt})\n"
        ),
    )
