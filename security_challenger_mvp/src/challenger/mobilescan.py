"""Unified mobile application security scanning (.apk + .ipa).

Merges ``apk-scan`` (Android) and ``ipa-scan`` (iOS) behind one 4-lens
pipeline with per-platform extractors:
  1. metadata  — AndroidManifest.xml (APK) or Info.plist + provisioning (IPA)
  2. secrets   — challenger secrets engine over extracted strings/resources
  3. endpoints — hardcoded URLs / hosts / IPs
  4. api_sinks — platform dangerous API / weak crypto patterns

Analysis is fully static and offline; neither APKs nor IPAs are executed.
"""

from __future__ import annotations

import re
import shutil
import tempfile
import time
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from challenger import apkscan, ipascan
from challenger.reposcan import SourceFile, load_builtin_secret_rules, scan_secrets
from challenger.shared.reports import (
    SEV_ORDER as _SEV_ORDER,
    format_severity_counts as _format_sev_counts,
    render_endpoints_section as _render_endpoints_section,
    render_findings_table as _render_findings_table,
    severity_summary_bullet as _sev_bullet,
    tally_findings as _tally_findings,
    write_weapon_reports as _write_weapon_reports,
)

TOOL = "challenger-mobile-scan"
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)

_SECURITY_SENSITIVE_PKG_RE = re.compile(
    r"(?i)(?:bank|finance|wallet|pay|payment|insurance|crypto|broker|trading)"
)
_ROOT_DETECTION_PATTERNS_RE = re.compile(
    r'(?i)(?:Debug\.isDebuggerConnected|Build\.TAGS|test-keys|SafetyNetApi|RootBeer|isRooted|Magisk|superuser|"/system/bin/su"|"/system/xbin/su")'
)


class MobileScanError(Exception):
    """User-facing failure: bad input, unsupported format, or parse failure."""


@dataclass(frozen=True)
class PlatformPipeline:
    platform: str
    audit_metadata: Callable[[Any], list[dict]]
    extract_endpoints: Callable[[list[SourceFile]], tuple[list[dict], list[str]]]
    scan_api_sinks: Callable[[list[SourceFile]], list[dict]]
    api_sink_rules_count: int


def detect_mobile_platform(target: str) -> str:
    """Detect whether *target* is an Android APK or an iOS IPA."""
    stripped = target.strip()
    if _URL_RE.match(stripped):
        lower = stripped.split("?", 1)[0].lower()
        if lower.endswith(".ipa"):
            return "ios"
        if lower.endswith(".apk"):
            return "android"
        return "android"

    p = Path(target)
    if not p.is_file():
        raise MobileScanError(f"not a mobile package file (.apk/.ipa): {target!r}")

    suffix = p.suffix.lower()
    if suffix == ".apk":
        return "android"
    if suffix == ".ipa":
        return "ios"

    try:
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
    except zipfile.BadZipFile as exc:
        raise MobileScanError(f"not a valid .apk or .ipa archive: {target!r}") from exc

    if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
        return "android"
    if any(n.startswith("Payload/") and ".app/" in n for n in names) or any(
        n.endswith("Info.plist") for n in names
    ):
        return "ios"
    raise MobileScanError(f"cannot determine mobile platform (.apk/.ipa) for {target!r}")


def _extract_android(
    target: str,
    work_dir: Path,
    *,
    http_get: Callable[..., Any] | None = None,
) -> tuple[str, Path, dict[str, Any], Any, list[SourceFile], dict[str, Any]]:
    try:
        from loguru import logger as _loguru

        _loguru.disable("androguard")
    except Exception:
        pass
    try:
        kwargs = {"get": http_get} if http_get is not None else {}
        apk_path, source = apkscan.resolve_input(target, work_dir, **kwargs)
        facts, corpus, stats = apkscan.extract_facts(apk_path)
    except apkscan.ApkScanError as exc:
        raise MobileScanError(str(exc)) from exc

    app = {
        "package": facts.package,
        "version_name": facts.version_name,
        "version_code": facts.version_code,
        "min_sdk": facts.min_sdk,
        "target_sdk": facts.target_sdk,
        "permissions": facts.permissions,
    }
    return source, apk_path, app, facts, corpus, stats


def _extract_ios(
    target: str,
    work_dir: Path,  # noqa: ARG001 - kept uniform with extractor interface
    *,
    http_get: Callable[..., Any] | None = None,  # noqa: ARG001
) -> tuple[str, Path, dict[str, Any], Any, list[SourceFile], dict[str, Any]]:
    p = Path(target)
    if not p.is_file():
        raise MobileScanError(f"not an IPA file: {target!r}")
    try:
        facts, corpus, stats = ipascan.extract_facts(p)
    except ipascan.IpaScanError as exc:
        raise MobileScanError(str(exc)) from exc

    app = {
        "bundle_id": facts.bundle_id,
        "version": facts.version,
        "build": facts.build,
        "min_os": facts.min_os,
        "executable": facts.executable,
        "url_schemes": facts.url_schemes,
    }
    return str(p), p, app, facts, corpus, stats


_PLATFORMS: dict[str, PlatformPipeline] = {
    "android": PlatformPipeline(
        platform="android",
        audit_metadata=apkscan.audit_manifest,
        extract_endpoints=apkscan.extract_endpoints,
        scan_api_sinks=apkscan.scan_api_sinks,
        api_sink_rules_count=len(apkscan.API_SINK_RULES),
    ),
    "ios": PlatformPipeline(
        platform="ios",
        audit_metadata=ipascan.audit_plist,
        extract_endpoints=ipascan.extract_endpoints,
        scan_api_sinks=ipascan.scan_api_sinks,
        api_sink_rules_count=len(ipascan.IOS_SINK_RULES),
    ),
}


def _audit_root_detection_absence(package: str, rec_out: Path) -> dict[str, Any] | None:
    """Emit a candidate finding if a security-sensitive app has no root/emulator checks.

    Only runs over recovered app source (framework libraries are ignored). This is
    intentionally a low-confidence candidate: absence of a control is not proof of
    vulnerability, but it is worth review for banking/finance apps.
    """
    if not _SECURITY_SENSITIVE_PKG_RE.search(package):
        return None
    from challenger.reposcan import _JAVA_APP_FILES

    java_re = re.compile(_JAVA_APP_FILES)
    checked_any = False
    for p in rec_out.rglob("*.java"):
        if not java_re.search(str(p.relative_to(rec_out)).replace("\\", "/")):
            continue
        checked_any = True
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        if _ROOT_DETECTION_PATTERNS_RE.search(text):
            return None
    if not checked_any:
        return None
    return {
        "kind": "coverage",
        "rule": "mobile.recovery.root-detection-absent",
        "severity": "low",
        "confidence": "low",
        "description": "Security-sensitive app package shows no root/emulator-detection checks in recovered source (candidate — verify)",
        "file": package,
        "line": 0,
        "excerpt": f"package {package}: no Debug.isDebuggerConnected, SafetyNet, root-check library, or su/Superuser probes found in app source",
    }


def run_mobile_scan(
    target: str,
    *,
    platform: str | None = None,
    recover: bool = False,
    recovered_dir: Path | None = None,
    recovery_limits: Any = None,
    http_get: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Scan an Android ``.apk`` or iOS ``.ipa`` through the unified mobile pipeline."""
    t0 = time.time()
    resolved_platform = (platform or detect_mobile_platform(target)).strip().lower()
    if resolved_platform not in _PLATFORMS:
        raise MobileScanError(f"unsupported mobile platform: {resolved_platform!r}")
    pipeline = _PLATFORMS[resolved_platform]

    report_id = f"mobile-scan-{uuid.uuid4().hex[:12]}"
    tmp: Path | None = None
    try:
        work = Path(tempfile.mkdtemp(prefix="challenger-mobile-"))
        tmp = work
        if resolved_platform == "android":
            source, local_pkg, app, facts, corpus, stats = _extract_android(
                target, work, http_get=http_get
            )
        else:
            source, local_pkg, app, facts, corpus, stats = _extract_ios(
                target, work, http_get=http_get
            )

        meta_findings = pipeline.audit_metadata(facts)
        secret_findings = scan_secrets(corpus, load_builtin_secret_rules())
        endpoint_findings, endpoints = pipeline.extract_endpoints(corpus)
        sink_findings = pipeline.scan_api_sinks(corpus)

        findings = meta_findings + secret_findings + endpoint_findings + sink_findings
        recovery_coverage: dict[str, Any] | None = None
        recovery_manifest_dict: dict[str, Any] | None = None

        if recover and resolved_platform == "android":
            from challenger.recovery.base import build_coverage_summary, feed_recovered_tree
            from challenger.recovery.jadx_backend import recover_jadx

            rec_out = Path(recovered_dir) if recovered_dir else (Path("./data/recovered") / report_id)
            manifest = recover_jadx(local_pkg, rec_out, recovery_limits)
            recovery_manifest_dict = manifest.to_dict()
            recovery_coverage = build_coverage_summary(manifest)
            if manifest.units:
                rec_findings, rec_stats = feed_recovered_tree(
                    rec_out,
                    manifest,
                    target_label=source,
                    source_fidelity="source",
                    limits=recovery_limits,
                    intel=False,
                )
                findings.extend(rec_findings)
                stats["recovered_files_scanned"] = rec_stats["files_scanned"]
            root_absence = _audit_root_detection_absence(facts.package, rec_out)
            if root_absence is not None:
                findings.append(root_absence)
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
                        "file": source,
                        "line": 0,
                        "excerpt": (
                            f"recovered {recovery_coverage['recovered_pct']}% · "
                            f"partial {recovery_coverage['partial_pct']}% · "
                            f"failed {recovery_coverage['failed_pct']}%"
                        ),
                    }
                )

        by_sev, by_kind = _tally_findings(
            findings,
            sort_key=lambda f: (
                _SEV_ORDER.get(f["severity"], 9),
                f.get("file", ""),
                f.get("rule", ""),
            ),
        )
        out_report: dict[str, Any] = {
            "tool": TOOL,
            "platform": resolved_platform,
            "report_id": report_id,
            "target": source,
            "app": app,
            "stats": {
                **stats,
                "duration_seconds": round(time.time() - t0, 2),
                "api_sink_rules": pipeline.api_sink_rules_count,
            },
            "counts_by_severity": by_sev,
            "counts_by_kind": by_kind,
            "endpoints": endpoints,
            "findings": findings,
        }
        if recovery_coverage is not None:
            out_report["recovery_coverage"] = recovery_coverage
            out_report["recovery_manifest"] = recovery_manifest_dict
        return out_report
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


def render_markdown(report: dict[str, Any]) -> str:
    app = report["app"]
    platform = report["platform"]
    stats = report["stats"]
    if platform == "android":
        app_line = (
            f"- app: `{app.get('package', '')}` v{app.get('version_name', '')} "
            f"({app.get('version_code', '')}) · minSdk {app.get('min_sdk', '')} "
            f"· targetSdk {app.get('target_sdk', '')}"
        )
        size_line = (
            f"- size: {stats.get('apk_bytes', 0):,} bytes · "
            f"dex files: {stats.get('dex_files', 0)} · "
            f"dex strings: {stats.get('dex_strings', 0):,} · "
            f"duration: {stats.get('duration_seconds', 0)}s"
        )
    else:
        app_line = (
            f"- app: `{app.get('bundle_id', '')}` v{app.get('version', '')} "
            f"({app.get('build', '')}) · min iOS {app.get('min_os', '')}"
        )
        size_line = (
            f"- size: {stats.get('ipa_bytes', 0):,} bytes · "
            f"bundle files: {stats.get('bundle_files', 0)} · "
            f"duration: {stats.get('duration_seconds', 0)}s"
        )

    lines = [
        f"# Mobile Scan ({platform}) — {report['target']}",
        "",
        f"- tool: `{report['tool']}` · platform: `{platform}`",
        app_line,
        size_line,
        _sev_bullet(report["counts_by_severity"]),
        "",
        "> Static mobile findings are candidates for review, not confirmed exploits.",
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
    app = report["app"]
    app_id = app.get("package") or app.get("bundle_id") or "unknown"
    app_ver = app.get("version_name") or app.get("version") or ""
    return _write_weapon_reports(
        report,
        out_dir,
        render_markdown=render_markdown,
        txt_summary=(
            f"mobile scan ({report['platform']}) {report['report_id']} — {report['target']}\n"
            f"app {app_id} v{app_ver} · findings {len(report['findings'])} ({sev_txt})\n"
        ),
    )
