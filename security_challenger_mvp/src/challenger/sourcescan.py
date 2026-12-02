"""Unified source security scanning (working tree + git history).

Merges ``repo-scan`` (working tree secrets, dependency CVEs, dangerous sinks)
and ``git-scan`` (``--history`` mode walking git commits using the same
secrets engine underneath).
"""

from __future__ import annotations

import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from challenger.reposcan import RepoScanError, run_repo_scan
from challenger.secrets.githistory import (
    DEFAULT_MAX_COMMITS,
    GitHistoryError,
    clone_remote_git_repo,
    is_remote_git_url,
    scan_git_history,
)
from challenger.secrets.model import (
    builtin_secret_rules_directory,
    load_secret_rules,
)
from challenger.shared.reports import (
    SEV_ORDER as _SEV_ORDER,
    format_severity_counts as _format_sev_counts,
    render_findings_table as _render_findings_table,
    severity_summary_bullet as _sev_bullet,
    tally_findings as _tally_findings,
    write_weapon_reports as _write_weapon_reports,
)

TOOL = "challenger-source-scan"


class SourceScanError(Exception):
    """Raised when the target cannot be resolved or scanned."""


def _load_history_rules(config_path: Path | None) -> tuple[list[Any], list[Any]]:
    rule_paths: list[Path] = []
    use_builtin = True
    strict = False
    if config_path is not None:
        from challenger.config import load_config

        try:
            config = load_config(config_path)
        except Exception as exc:
            raise SourceScanError(f"Configuration error: {exc}") from exc
        secrets_cfg = config.checks.secrets
        use_builtin = secrets_cfg.use_builtin
        strict = secrets_cfg.strict
        rule_paths.extend(Path(p) for p in secrets_cfg.rule_paths)

    load_paths: list[Path] = []
    if use_builtin:
        load_paths.append(builtin_secret_rules_directory())
    load_paths.extend(rule_paths)
    rules, load_errors = load_secret_rules(load_paths)
    if load_errors and strict:
        details = "; ".join(f"{e.path}: {e.error}" for e in load_errors[:5])
        raise SourceScanError(f"Rule load errors (strict mode): {details}")
    return rules, load_errors


def _run_history_mode(
    target: str,
    *,
    max_commits: int,
    config_path: Path | None,
) -> dict[str, Any]:
    t0 = time.time()
    rules, load_errors = _load_history_rules(config_path)

    tmp_clone: Path | None = None
    try:
        if is_remote_git_url(target):
            tmp_clone = Path(tempfile.mkdtemp(prefix="challenger-source-git-"))
            clone_remote_git_repo(target, tmp_clone / "repo", max_commits=max_commits)
            hist_report = scan_git_history(tmp_clone / "repo", rules, max_commits=max_commits)
            resolved_target = target.strip()
        else:
            hist_report = scan_git_history(Path(target), rules, max_commits=max_commits)
            resolved_target = hist_report["repo"]
    except GitHistoryError as exc:
        raise SourceScanError(str(exc)) from exc
    finally:
        if tmp_clone is not None:
            shutil.rmtree(tmp_clone, ignore_errors=True)

    findings: list[dict[str, Any]] = []
    for hf in hist_report["findings"]:
        findings.append(
            {
                "kind": "secret",
                "rule": hf["rule_id"],
                "rule_id": hf["rule_id"],
                "severity": hf["severity"],
                "confidence": hf["confidence"],
                "status": "candidate",
                "file": hf["path"],
                "path": hf["path"],
                "line": 0,
                "description": (
                    f"{hf['description']} (found in {len(hf['commits'])} git commit(s))"
                ),
                "excerpt": hf["line_redacted"],
                "line_redacted": hf["line_redacted"],
                "preview": hf["preview"],
                "sha256": hf["sha256"],
                "length": hf["length"],
                "entropy": hf["entropy"],
                "commits": list(hf["commits"]),
                "references": list(hf.get("references", [])),
            }
        )

    by_sev, by_kind = _tally_findings(
        findings,
        sort_key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f.get("file", ""), f.get("rule", "")),
    )

    return {
        "tool": TOOL,
        "mode": "git_history",
        "report_id": f"source-scan-{uuid.uuid4().hex[:12]}",
        "target": resolved_target,
        "repo": resolved_target,
        "ref": None,
        "commits_scanned": hist_report["commits_scanned"],
        "commits_with_matches": hist_report["commits_with_matches"],
        "rules_loaded": hist_report["rules_loaded"],
        "rule_evaluations": hist_report["rule_evaluations"],
        "rule_load_warnings": len(load_errors),
        "stats": {
            "files_seen": 0,
            "files_scanned": 0,
            "dependencies": 0,
            "commits_scanned": hist_report["commits_scanned"],
            "commits_with_matches": hist_report["commits_with_matches"],
            "rules_loaded": hist_report["rules_loaded"],
            "duration_seconds": round(time.time() - t0, 2),
            "sink_rules": 0,
        },
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "dependency_inventory": [],
        "findings": findings,
    }


def run_source_scan(
    target: str,
    *,
    history: bool = False,
    ref: str | None = None,
    intel: bool = True,
    max_file_bytes: int = 512 * 1024,
    max_commits: int = DEFAULT_MAX_COMMITS,
    config_path: Path | None = None,
    osv_post: Callable[..., Any] | None = None,
    osv_get: Callable[..., Any] | None = None,
    http_get: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Scan a repository working tree or git commit history (``history=True``)."""
    if history:
        return _run_history_mode(target, max_commits=max_commits, config_path=config_path)

    try:
        report = run_repo_scan(
            target,
            ref=ref,
            intel=intel,
            max_file_bytes=max_file_bytes,
            osv_post=osv_post,
            osv_get=osv_get,
            http_get=http_get,
        )
    except RepoScanError as exc:
        raise SourceScanError(str(exc)) from exc

    report["tool"] = TOOL
    report["mode"] = "tree"
    report["report_id"] = f"source-scan-{uuid.uuid4().hex[:12]}"
    return report


def render_markdown(report: dict[str, Any]) -> str:
    mode = report.get("mode", "tree")
    stats = report.get("stats", {})
    lines = [
        f"# Source Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}` · mode: `{mode}` · ref: `{report.get('ref') or 'default'}`",
    ]
    if mode == "git_history":
        lines.append(
            f"- commits scanned: {report.get('commits_scanned', 0)} "
            f"(with matches: {report.get('commits_with_matches', 0)}) · "
            f"rules loaded: {report.get('rules_loaded', 0)} · "
            f"duration: {stats.get('duration_seconds', 0)}s"
        )
    else:
        lines.append(
            f"- files scanned: {stats.get('files_scanned', 0)} "
            f"(of {stats.get('files_seen', 0)} seen) · "
            f"dependencies: {stats.get('dependencies', 0)} · "
            f"duration: {stats.get('duration_seconds', 0)}s"
        )
    lines += [
        _sev_bullet(report.get("counts_by_severity", {})),
        "",
        "> Static findings are candidates for review, not confirmed exploits.",
        "",
    ]

    findings = report.get("findings", [])
    if mode == "tree" and any(f.get("kind") == "dependency" for f in findings):
        lines += ["| severity | kind | rule | location | detail |", "|---|---|---|---|---|"]
        for f in findings:
            loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
            detail = f["description"]
            if f.get("kind") == "dependency":
                detail = (
                    f"{f.get('package')}=={f.get('version')} — {f.get('vuln_id')} "
                    f"{', '.join(f.get('aliases', []))} "
                    f"(fixed: {', '.join(f.get('fixed_versions', [])) or '?'})"
                )
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} | {loc} | {detail} |")
    else:
        lines += _render_findings_table(findings)
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], out_dir: Path) -> dict[str, str]:
    sev_txt = _format_sev_counts(report.get("counts_by_severity", {}), sep=":", sort=False) or "clean"
    mode = report.get("mode", "tree")
    stats = report.get("stats", {})
    if mode == "git_history":
        detail_txt = f"commits {report.get('commits_scanned', 0)} · rules {report.get('rules_loaded', 0)}"
    else:
        detail_txt = f"files {stats.get('files_scanned', 0)} · deps {stats.get('dependencies', 0)}"
    return _write_weapon_reports(
        report,
        out_dir,
        render_markdown=render_markdown,
        txt_summary=(
            f"source scan ({mode}) {report['report_id']} — {report['target']}\n"
            f"{detail_txt} · findings {len(report.get('findings', []))} ({sev_txt})\n"
        ),
    )
