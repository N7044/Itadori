from pathlib import Path
import json
import shutil
import socket
import ssl
import sys
import urllib.parse
import uuid
import typer
import yaml
from pydantic import ValidationError

from challenger.benchmark import BENCHMARK_LABEL, run_benchmark
from challenger.checks.base import CheckContext
from challenger.config import AppConfig, apply_profile, load_config
from challenger.exitcodes import (
    EXIT_AUTHORIZATION_FAILURE,
    EXIT_INTERNAL_ERROR,
    EXIT_INVALID_CONFIG,
    AuthorizationError,
    compute_exit_code,
)
from challenger.killchain import is_phase_allowed, parse_kill_chain_phase
from challenger.net.resolver import SystemResolver
from challenger.net.transport import PinnedTransport, Target
from challenger.report import write_html, write_json, write_markdown, write_pdf, write_sarif, write_txt
from challenger.runner import run_scan
from challenger.storage import CURRENT_SCHEMA_VERSION, Storage

app = typer.Typer(
    name="challenger",
    help="Security Assessment Challenger - defensive HTTPS assessment tool",
    add_completion=False,
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Security Assessment Challenger root command callback."""
    pass


@app.command()
def scan(
    config_path: Path = typer.Argument(
        ...,
        help="Path to YAML configuration file",
        exists=False,
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write output reports (defaults to config storage.directory)",
    ),
    report_format: str | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Report output format ('json', 'html', 'sarif', 'pdf', or comma-separated). Defaults to config reporting.formats.",
    ),
    crawl: bool = typer.Option(
        False,
        "--crawl/--no-crawl",
        help="Enable bounded crawler for same-origin discovery",
    ),
    headless: bool = typer.Option(
        False,
        "--headless/--no-headless",
        help="Render pages in headless Chromium during crawling (requires the 'headless' extra)",
    ),
    max_pages: int | None = typer.Option(
        None,
        "--max-pages",
        help="Maximum pages for crawler to visit",
    ),
    max_depth: int | None = typer.Option(
        None,
        "--max-depth",
        help="Maximum depth for crawler traversal",
    ),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Scan profile preset ('quick', 'balanced', 'deep')",
    ),
    kill_chain_max_phase: str | None = typer.Option(
        None,
        "--kill-chain-max-phase",
        help="Maximum kill-chain phase to execute: reconnaissance, weaponization, delivery, exploitation_confirmation",
    ),
    concurrency: int | None = typer.Option(
        None,
        "--concurrency",
        help="Maximum targets scanned concurrently (1-64, overrides limits.max_concurrent_targets)",
    ),
    progress: bool = typer.Option(
        False,
        "--progress/--no-progress",
        help="Emit structured [PROGRESS] JSON event lines during the scan (used by the dashboard/UI for live progress)",
    ),
) -> None:
    """Execute an assessment scan according to the provided YAML configuration."""
    # 1. Load and validate configuration
    try:
        config = load_config(config_path)
    except (FileNotFoundError, yaml.YAMLError, ValidationError, ValueError) as exc:
        typer.echo(f"Configuration error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected error loading configuration: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    # Resolve report formats: explicit --format flag wins; otherwise the
    # config's reporting.formats drives output (previously dead config).
    if report_format is not None:
        requested_formats = [f.strip().lower() for f in report_format.split(",") if f.strip()]
        invalid_formats = [
            f for f in requested_formats if f not in ("json", "html", "sarif", "pdf", "markdown", "md", "txt")
        ]
        if invalid_formats or not requested_formats:
            typer.echo(
                f"Unsupported report format '{report_format}'. Supported formats: 'json', 'html', 'sarif', 'pdf', 'markdown', 'txt'.",
                err=True,
            )
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
    else:
        requested_formats = [f.lower() for f in config.reporting.formats]

    # Apply CLI profile override if requested
    if profile is not None:
        try:
            config = apply_profile(config, profile)
        except ValueError as exc:
            typer.echo(f"Profile error: {exc}", err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)

    # Apply CLI crawler overrides if requested
    if crawl or max_pages is not None or max_depth is not None or headless:
        crawler_updates = {"enabled": True if (crawl or headless) else config.crawler.enabled}
        if headless:
            crawler_updates["headless"] = True
        if max_pages is not None:
            crawler_updates["max_pages"] = max_pages
        if max_depth is not None:
            crawler_updates["max_depth"] = max_depth
        config = config.model_copy(update={"crawler": config.crawler.model_copy(update=crawler_updates)})

    # Apply CLI kill-chain phase boundary if requested
    if kill_chain_max_phase is not None:
        try:
            parsed_phase = parse_kill_chain_phase(kill_chain_max_phase)
        except ValueError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
        config = config.model_copy(
            update={"kill_chain": config.kill_chain.model_copy(update={"max_phase": parsed_phase})}
        )

    # Apply CLI concurrency override if requested (model_copy skips validation,
    # so bounds-check explicitly)
    if concurrency is not None:
        if not 1 <= concurrency <= 64:
            typer.echo(f"Invalid --concurrency {concurrency}: must be between 1 and 64.", err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
        config = config.model_copy(
            update={"limits": config.limits.model_copy(update={"max_concurrent_targets": concurrency})}
        )

    # 2. Override storage directory if requested via CLI option
    target_storage_dir = output_dir if output_dir is not None else config.storage.directory

    # Warning for active injection testing
    max_phase = config.kill_chain.max_phase
    xss_active = getattr(config.checks, "xss", None) and config.checks.xss.enabled and is_phase_allowed("xss", max_phase)
    sqli_active = getattr(config.checks, "sqli", None) and config.checks.sqli.enabled and is_phase_allowed("sqli", max_phase)
    if xss_active or sqli_active:
        typer.secho("ACTIVE INJECTION TESTING ENABLED — authorized targets only", fg=typer.colors.RED, bold=True)

    typer.echo(f"[*] Starting assessment scan against: {', '.join(config.targets)}")
    typer.echo("[*] Probing target(s) and running checks (rate-limited, approx. 30–45s)... please wait.")

    # 3. Create transport and execute scan
    resolver = SystemResolver()
    transport = PinnedTransport(config, resolver=resolver)

    progress_cb = None
    if progress:
        def progress_cb(event: dict) -> None:  # noqa: F811 — conditional definition
            print(f"[PROGRESS] {json.dumps(event, default=str)}", flush=True)

    try:
        report = run_scan(config, transport=transport, progress_cb=progress_cb)
    except AuthorizationError as exc:
        typer.echo(f"Authorization Error: {exc}", err=True)
        raise typer.Exit(code=EXIT_AUTHORIZATION_FAILURE)
    except Exception as exc:
        typer.echo(f"Fatal internal error during scan: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    # 4. Write reports inside storage directory
    written_paths: list[str] = []

    if "json" in requested_formats:
        report_filename = f"scan-{report.run_id}.json"
        report_dest = target_storage_dir / report_filename
        try:
            written_p = write_json(report, report_dest, storage_directory=target_storage_dir)
            written_paths.append(str(written_p))
        except Exception as exc:
            typer.echo(f"Error writing JSON report: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if "html" in requested_formats:
        report_html_filename = f"scan-{report.run_id}.html"
        report_html_dest = target_storage_dir / report_html_filename
        try:
            written_p = write_html(report, report_html_dest, storage_directory=target_storage_dir)
            written_paths.append(str(written_p))
        except Exception as exc:
            typer.echo(f"Error writing HTML report: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if "sarif" in requested_formats:
        report_sarif_filename = f"scan-{report.run_id}.sarif"
        report_sarif_dest = target_storage_dir / report_sarif_filename
        try:
            written_p = write_sarif(report, report_sarif_dest, storage_directory=target_storage_dir)
            written_paths.append(str(written_p))
        except Exception as exc:
            typer.echo(f"Error writing SARIF report: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if "pdf" in requested_formats:
        report_pdf_filename = f"scan-{report.run_id}.pdf"
        report_pdf_dest = target_storage_dir / report_pdf_filename
        try:
            written_p = write_pdf(report, report_pdf_dest, storage_directory=target_storage_dir)
            written_paths.append(str(written_p))
        except Exception as exc:
            typer.echo(f"Error writing PDF report: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if "markdown" in requested_formats or "md" in requested_formats:
        report_md_filename = f"scan-{report.run_id}.md"
        report_md_dest = target_storage_dir / report_md_filename
        try:
            written_p = write_markdown(report, report_md_dest, storage_directory=target_storage_dir)
            written_paths.append(str(written_p))
        except Exception as exc:
            typer.echo(f"Error writing Markdown report: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if "txt" in requested_formats:
        report_txt_filename = f"scan-{report.run_id}.txt"
        report_txt_dest = target_storage_dir / report_txt_filename
        try:
            written_p = write_txt(report, report_txt_dest, storage_directory=target_storage_dir)
            written_paths.append(str(written_p))
        except Exception as exc:
            typer.echo(f"Error writing TXT report: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    # 4b. Save to SQLite database if configured
    if config.storage.database:
        try:
            db_dest = (
                target_storage_dir / config.storage.database.name
                if output_dir is not None
                else config.storage.database
            )
            storage = Storage(db_dest, storage_directory=target_storage_dir)
            storage.save_report(report)
        except Exception as exc:
            typer.echo(f"Error saving to database: {exc}", err=True)

    # 5. Compute exit code
    exit_code = compute_exit_code(report, config)

    # 6. Print human-readable summary (strictly omitting cookie values or bodies)
    status_counts: dict[str, int] = {}
    confirmed_findings = []
    for f in report.findings:
        s_val = f.status.value
        status_counts[s_val] = status_counts.get(s_val, 0) + 1
        if f.status.value == "confirmed":
            confirmed_findings.append(f)

    typer.echo("=" * 60)
    typer.echo(" SECURITY ASSESSMENT CHALLENGER - SCAN SUMMARY")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report.run_id}")
    typer.echo(f"Targets Scanned: {len(report.targets_scanned)}")
    for t in report.targets_scanned:
        typer.echo(f"  - {t}")

    kill_chain = report.kill_chain or {}
    typer.echo(f"Kill Chain Max:  {kill_chain.get('max_phase', config.kill_chain.max_phase.value)}")
    if kill_chain.get("out_of_scope_phases"):
        typer.echo(f"Hard Stop After: {', '.join(kill_chain['out_of_scope_phases'])}")
    if kill_chain.get("phases"):
        typer.echo("Kill Chain Phases:")
        for phase_name, phase_data in kill_chain["phases"].items():
            run_count = len(phase_data.get("checks_run", []))
            skipped_count = len(phase_data.get("checks_skipped", []))
            finding_counts = phase_data.get("findings", {})
            finding_total = sum(finding_counts.values()) if isinstance(finding_counts, dict) else 0
            typer.echo(f"  {phase_name:<26} run={run_count} skipped={skipped_count} findings={finding_total}")

    typer.echo("\nFinding Counts by Status:")
    for status_name in ("confirmed", "candidate", "rejected", "inconclusive", "error"):
        typer.echo(f"  {status_name.capitalize():<14}: {status_counts.get(status_name, 0)}")

    if confirmed_findings:
        typer.echo("\nConfirmed Findings:")
        for cf in confirmed_findings:
            sev = cf.severity.value if cf.severity else "none"
            typer.echo(f"  - [{cf.check}] {sev.upper()} ({cf.confidence.value} conf): {cf.rationale}")

    if report.policy_blocks:
        typer.echo(f"\nPolicy Blocks ({len(report.policy_blocks)}):")
        for pb in report.policy_blocks:
            typer.echo(f"  - {pb.target}: {pb.reason}")

    if report.unsupported_checks:
        typer.echo(f"\nUnsupported Checks Configured: {', '.join(report.unsupported_checks)}")

    typer.echo(f"\nReport written to: {', '.join(written_paths)}")
    typer.echo(f"Process Exit Code: {exit_code}")
    typer.echo("=" * 60)

    raise typer.Exit(code=exit_code)


@app.command(name="git-scan")
def git_scan(
    repo_path: str = typer.Argument(
        ...,
        help="Path to a local git repository or https:// git repository URL",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Optional YAML config to reuse checks.secrets rule settings",
    ),
    max_commits: int = typer.Option(
        200,
        "--max-commits",
        help="Maximum commits to walk back from HEAD",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Where to write the JSON report (default: ./data/git-scan-<run_id>.json)",
    ),
) -> None:
    """Scan git history for secrets committed then removed from the tree."""
    import shutil
    import tempfile

    from challenger.secrets.githistory import (
        GitHistoryError,
        clone_remote_git_repo,
        is_remote_git_url,
        scan_git_history,
    )
    from challenger.secrets.model import (
        builtin_secret_rules_directory,
        load_secret_rules,
    )

    rule_paths: list[Path] = []
    use_builtin = True
    strict = False
    if config_path is not None:
        try:
            config = load_config(config_path)
        except Exception as exc:
            typer.echo(f"Configuration error: {exc}", err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
        secrets_cfg = config.checks.secrets
        use_builtin = secrets_cfg.use_builtin
        strict = secrets_cfg.strict
        rule_paths.extend(Path(p) for p in secrets_cfg.rule_paths)

    load_paths: list[Path] = []
    if use_builtin:
        load_paths.append(builtin_secret_rules_directory())
    load_paths.extend(rule_paths)
    rules, load_errors = load_secret_rules(load_paths)
    if load_errors:
        details = "; ".join(f"{e.path}: {e.error}" for e in load_errors[:5])
        if strict:
            typer.echo(f"Rule load errors (strict mode): {details}", err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
        typer.echo(f"Warning: {len(load_errors)} rule file(s) skipped: {details}", err=True)

    tmp_clone: Path | None = None
    try:
        if is_remote_git_url(repo_path):
            tmp_clone = Path(tempfile.mkdtemp(prefix="challenger-git-"))
            clone_remote_git_repo(repo_path, tmp_clone / "repo", max_commits=max_commits)
            report = scan_git_history(tmp_clone / "repo", rules, max_commits=max_commits)
            report["repo"] = repo_path.strip()
        else:
            report = scan_git_history(Path(repo_path), rules, max_commits=max_commits)
    except GitHistoryError as exc:
        typer.echo(f"Git history scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    finally:
        if tmp_clone is not None:
            shutil.rmtree(tmp_clone, ignore_errors=True)

    run_id = f"git-scan-{uuid.uuid4().hex[:12]}"
    report["run_id"] = run_id

    if output is None:
        data_dir = Path("./data")
        data_dir.mkdir(parents=True, exist_ok=True)
        output = data_dir / f"{run_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")

    finding_count = len(report["findings"])
    typer.echo("=" * 60)
    typer.echo(" GIT HISTORY SECRETS SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {run_id}")
    typer.echo(f"Repository:      {report['repo']}")
    typer.echo(f"Commits Scanned: {report['commits_scanned']}")
    typer.echo(f"Rules Loaded:    {report['rules_loaded']}")
    typer.echo(f"Findings:        {finding_count}")
    for f in report["findings"]:
        typer.echo(
            f"  - [{f['severity'].upper()}] {f['rule_id']} in {f['path']} "
            f"({len(f['commits'])} commit(s), sha256:{f['sha256'][:12]}...)"
        )
    typer.echo(f"\nReport written to: {output}")
    typer.echo("=" * 60)

    raise typer.Exit(code=1 if finding_count else 0)


@app.command(name="repo-scan")
def repo_scan(
    target: str = typer.Argument(
        ...,
        help="GitHub repository URL (https://github.com/<owner>/<repo>) or a local directory path",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
    ref: str | None = typer.Option(
        None,
        "--ref",
        help="Branch, tag, or commit to fetch (GitHub URLs only; default: repo default branch)",
    ),
    intel: bool = typer.Option(
        True,
        "--intel/--no-intel",
        help="Query OSV for known vulnerabilities in pinned dependencies",
    ),
    max_file_bytes: int = typer.Option(
        524288,
        "--max-file-bytes",
        help="Skip files larger than this (default 512 KiB)",
    ),
) -> None:
    """Scan a source repository: secrets, dependency CVEs, dangerous-sink rules."""
    from challenger.reposcan import RepoScanError, run_repo_scan, write_reports

    try:
        report = run_repo_scan(target, ref=ref, intel=intel, max_file_bytes=max_file_bytes)
    except RepoScanError as exc:
        typer.echo(f"Repo scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected repo scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" REPOSITORY SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"Ref:             {report.get('ref') or 'default'}")
    typer.echo(f"Files Scanned:   {stats['files_scanned']} (of {stats['files_seen']} seen)")
    typer.echo(f"Dependencies:    {stats['dependencies']}")
    typer.echo(f"Sink Rules:      {stats['sink_rules']}")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="source-scan")
def source_scan(
    target: str = typer.Argument(
        ...,
        help="GitHub repository URL, local directory, or https:// git repository URL",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
    history: bool = typer.Option(
        False,
        "--history",
        help="Scan git commit history for removed secrets instead of the working tree",
    ),
    ref: str | None = typer.Option(
        None,
        "--ref",
        help="Branch, tag, or commit to fetch (tree mode GitHub URLs only)",
    ),
    intel: bool = typer.Option(
        True,
        "--intel/--no-intel",
        help="Query OSV for known vulnerabilities in pinned dependencies (tree mode)",
    ),
    max_file_bytes: int = typer.Option(
        524288,
        "--max-file-bytes",
        help="Skip files larger than this in tree mode (default 512 KiB)",
    ),
    max_commits: int = typer.Option(
        200,
        "--max-commits",
        help="Maximum commits to walk back from HEAD (--history mode)",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Optional YAML config to reuse checks.secrets rule settings (--history mode)",
    ),
) -> None:
    """Unified source scan: working tree (repo-scan) or git commit history (--history)."""
    from challenger.sourcescan import SourceScanError, run_source_scan, write_reports

    try:
        report = run_source_scan(
            target,
            history=history,
            ref=ref,
            intel=intel,
            max_file_bytes=max_file_bytes,
            max_commits=max_commits,
            config_path=config_path,
        )
    except SourceScanError as exc:
        typer.echo(f"Source scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected source scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    mode = report["mode"]
    typer.echo("=" * 60)
    typer.echo(" SOURCE SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Mode:            {mode}")
    typer.echo(f"Target:          {report['target']}")
    if mode == "git_history":
        typer.echo(f"Commits Scanned: {report.get('commits_scanned', 0)}")
        typer.echo(f"Rules Loaded:    {report.get('rules_loaded', 0)}")
    else:
        typer.echo(f"Ref:             {report.get('ref') or 'default'}")
        typer.echo(f"Files Scanned:   {stats['files_scanned']} (of {stats['files_seen']} seen)")
        typer.echo(f"Dependencies:    {stats['dependencies']}")
        typer.echo(f"Sink Rules:      {stats['sink_rules']}")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    should_fail = bool(findings) if mode == "git_history" else worst >= sev_rank["high"]
    raise typer.Exit(code=1 if should_fail else 0)


@app.command(name="mobile-scan")
def mobile_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local .apk/.ipa file or an http(s) URL to an .apk",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
    platform: str | None = typer.Option(
        None,
        "--platform",
        help="Optional override: android or ios (auto-detected by default)",
    ),
    recover: bool = typer.Option(
        False,
        "--recover",
        help="Recover source with jadx and run repo-scan engines on the recovered tree",
    ),
) -> None:
    """Unified mobile scan: Android APK (apk-scan) + iOS IPA (ipa-scan)."""
    from challenger.mobilescan import MobileScanError, run_mobile_scan, write_reports

    out = output_dir or Path("./data")
    rec_dir = (out / "recovered") if recover else None
    try:
        report = run_mobile_scan(target, platform=platform, recover=recover, recovered_dir=rec_dir)
    except MobileScanError as exc:
        typer.echo(f"Mobile scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected mobile scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    try:
        paths = write_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    app_info = report["app"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" MOBILE SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Platform:        {report['platform']}")
    typer.echo(f"Target:          {report['target']}")
    if report["platform"] == "android":
        typer.echo(f"App:             {app_info['package']} v{app_info['version_name']} ({app_info['version_code']})")
    else:
        typer.echo(f"App:             {app_info['bundle_id']} v{app_info['version']} ({app_info['build']})")
    cov = report.get("recovery_coverage")
    if cov:
        typer.echo(
            f"Recovery:        {cov['recovered_pct']}% recovered / {cov['partial_pct']}% partial / "
            f"{cov['failed_pct']}% failed ({cov['backend']})"
        )
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="apk-scan")
def apk_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local .apk file or an http(s) URL to one",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Scan an Android APK: manifest audit, secrets, endpoints, dangerous-API sinks."""
    from challenger.apkscan import ApkScanError, run_apk_scan, write_reports as write_apk_reports

    try:
        report = run_apk_scan(target)
    except ApkScanError as exc:
        typer.echo(f"APK scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected APK scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_apk_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    app = report["app"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" ANDROID APK SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"App:             {app['package']} v{app['version_name']} ({app['version_code']})")
    typer.echo(f"SDK:             min {app['min_sdk']} · target {app['target_sdk']}")
    typer.echo(f"DEX Strings:     {stats['dex_strings']} (across {stats['dex_files']} dex files)")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="binary-scan")
def binary_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local PE (.exe/.dll), ELF, Mach-O binary, .asar, or Electron dir",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
    stage: list[str] | None = typer.Option(
        None,
        "--stage",
        help="Pipeline stage(s): triage, recover, static_analysis, or all",
    ),
    recover: bool = typer.Option(
        False,
        "--recover",
        help="Recover source/pseudocode and run repo-scan engines on recovered tree",
    ),
    no_floss: bool = typer.Option(
        False,
        "--no-floss",
        help="Skip FLOSS obfuscated string recovery during static_analysis",
    ),
    no_decompile: bool = typer.Option(
        False,
        "--no-decompile",
        help="Skip angr function decompilation during static_analysis",
    ),
    max_functions: int = typer.Option(
        12,
        "--functions",
        help="Max sink-adjacent functions to decompile (default 12)",
    ),
) -> None:
    """Unified binary scan: triage (desktop/rev surface) + optional recover + static_analysis."""
    from challenger.binaryscan import BinaryScanError, run_binary_scan, write_reports

    out = output_dir or Path("./data")
    rec_dir = (out / "recovered") if (recover or (stage and any("recover" in s for s in stage))) else None
    try:
        report = run_binary_scan(
            target,
            stages=stage,
            recover=recover,
            recovered_dir=rec_dir,
            no_floss=no_floss,
            no_decompile=no_decompile,
            max_functions=max_functions,
        )
    except BinaryScanError as exc:
        typer.echo(f"Binary scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected binary scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = out
    try:
        paths = write_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" BINARY SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"Stages Executed: {', '.join(report['stages_executed']) or 'none'}")
    typer.echo(f"CFG Builds:      {stats.get('cfg_builds', 0)}")
    cov = report.get("recovery_coverage")
    if cov:
        typer.echo(
            f"Recovery:        {cov['recovered_pct']}% recovered / {cov['partial_pct']}% partial / "
            f"{cov['failed_pct']}% failed ({cov['backend']})"
        )
    typer.echo(f"Findings:        {len(findings)}")
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="desktop-scan")
def desktop_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local .exe/.dll, an .asar archive, or an Electron app directory",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Scan a desktop artifact: PE hardening/imports, .NET strings, Electron asar config."""
    from challenger.desktopscan import (
        DesktopScanError,
        run_desktop_scan,
        write_reports as write_desktop_reports,
    )

    try:
        report = run_desktop_scan(target)
    except DesktopScanError as exc:
        typer.echo(f"Desktop scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected desktop scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_desktop_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" DESKTOP APPLICATION SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    for a in report["artifacts"]:
        if a["kind"] == "pe":
            typer.echo(
                f"Artifact:        PE {a['machine']} {a['bits']}-bit "
                f"{'(.NET)' if a['dotnet'] else '(native)'} · imports {a['imports']} — {a['path']}")
        else:
            typer.echo(
                f"Artifact:        asar · {a['files']} files — {a['path']}")
    typer.echo(f"Corpus Files:    {stats['corpus_files']}")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="deep-scan")
def deep_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local PE/ELF/Mach-O binary",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Depth-scan a binary: control-flow recovery + dangerous-call reachability."""
    from challenger.deepscan import (
        DeepScanError,
        run_deep_scan,
        write_reports as write_deep_reports,
    )

    try:
        report = run_deep_scan(target)
    except DeepScanError as exc:
        typer.echo(f"Deep scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected deep scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_deep_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" NATIVE BINARY DEPTH ANALYSIS")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"Binary:          {stats['format']} · {stats['arch']} · entry {stats['entry']}")
    typer.echo(f"Functions:       {stats['functions']} (cfg {stats['cfg_seconds']}s)")
    typer.echo(f"Sink Symbols:    {stats['sink_symbols_matched']} of {stats['symbols_seen']} seen")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {f.get('excerpt', '')[:120]}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="runtime-scan")
def runtime_scan(
    spawn: str | None = typer.Option(
        None, "--spawn", help="Command line to spawn under instrumentation (local process)"),
    pid: int | None = typer.Option(
        None, "--pid", help="Attach to a running local process"),
    package: str | None = typer.Option(
        None, "--package", help="Android package name (requires --device usb or host:port)"),
    device: str = typer.Option(
        "local", "--device", help="Instrumentation device: local | usb | host:port"),
    duration: float = typer.Option(
        20.0, "--duration", help="Seconds to observe (default 20)"),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", "-o", help="Directory to write reports (default: ./data)"),
) -> None:
    """[OPT-IN — executes the sample] Instrument a live process/app: observe real network and crypto behavior."""
    from challenger.runtimescan import (
        RuntimeScanError,
        run_runtime_scan,
        write_reports as write_runtime_reports,
    )

    try:
        report = run_runtime_scan(spawn_cmd=spawn, pid=pid, package=package,
                                  device=device, duration_s=duration)
    except RuntimeScanError as exc:
        typer.echo(f"Runtime scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected runtime scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_runtime_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" RUNTIME EVIDENCE SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"Events:          {stats['events']} (observed {stats['duration_seconds']}s)")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {f.get('excerpt', '')[:120]}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    if report.get("endpoints"):
        typer.echo(f"Observed endpoints: {len(report['endpoints'])} (see markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="emu-scan")
def emu_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local binary to emulate (PE .exe/.dll or Linux ELF)",
    ),
    rootfs: Path | None = typer.Option(
        None,
        "--rootfs",
        help="Emulation root filesystem (default: auto-prepared under ./data/emu-rootfs for PE targets)",
    ),
    timeout: float = typer.Option(
        30.0, "--timeout", help="Emulation wall-clock limit in seconds (default 30)",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Emulate a binary in a sandbox CPU: observe network/crypto/file/process behavior."""
    from challenger.emuscan import (
        EmuScanError,
        run_emu_scan,
        write_reports as write_emu_reports,
    )

    try:
        report = run_emu_scan(target, rootfs=str(rootfs) if rootfs else None,
                              timeout_s=timeout)
    except EmuScanError as exc:
        typer.echo(f"Emu scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected emu scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_emu_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" EMULATED EVIDENCE SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"Outcome:         {stats['outcome']}"
               + (f" (exit {report['session'].get('exit_code')})"
                  if report["session"].get("exit_code") is not None else ""))
    typer.echo(f"Events:          {stats['events']} (emulated {stats['duration_seconds']}s)")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {f.get('excerpt', '')[:120]}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    if report.get("endpoints"):
        typer.echo(f"Observed endpoints: {len(report['endpoints'])} (see markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="rev-scan")
def rev_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local binary to reverse-engineer (PE .exe/.dll, Linux ELF, or Mach-O)",
    ),
    no_floss: bool = typer.Option(
        False,
        "--no-floss",
        help="Skip obfuscated-string recovery (stack/tight/decoded strings)",
    ),
    no_decompile: bool = typer.Option(
        False,
        "--no-decompile",
        help="Skip angr pseudocode decompilation of sink-adjacent functions",
    ),
    functions: int = typer.Option(
        12,
        "--functions",
        help="Maximum functions to decompile (default 12, hard cap 24)",
    ),
    min_length: int = typer.Option(
        6,
        "--min-length",
        help="Minimum recovered-string length (default 6)",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Reverse-engineer a binary: identify, recover hidden strings, recognize
    crypto/anti-analysis, decompile security-relevant functions."""
    from challenger.revscan import (
        RevScanError,
        run_rev_scan,
        write_reports as write_rev_reports,
    )

    try:
        report = run_rev_scan(target, no_floss=no_floss, no_decompile=no_decompile,
                              max_functions=functions, min_length=min_length)
    except RevScanError as exc:
        typer.echo(f"Rev scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected rev scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_rev_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" REVERSE-ENGINEERING SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    b = report["binary"]
    typer.echo(f"Binary:          {b['format']} · {b.get('bits', '?')}-bit · {b['size_bytes']:,} bytes")
    if report["identification"]:
        typer.echo("Identified:      " + "; ".join(
            f"{v['name']} [{v['tier']}]" for v in report["identification"][:6]))
    lens_status = stats.get("lens_status", {})
    typer.echo("Lenses:          " + " · ".join(
        f"{k}={v.split(':')[0]}" for k, v in sorted(lens_status.items())))
    if "recover_counts" in stats:
        rc = stats["recover_counts"]
        typer.echo(f"Recovered:       {sum(rc.values())} strings "
                   f"(hidden: {rc['stack'] + rc['tight'] + rc['decoded']})")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {f.get('excerpt', '')[:120]}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    if report.get("endpoints"):
        typer.echo(f"Recovered endpoints: {len(report['endpoints'])} (see markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


@app.command(name="mission")
def mission_cmd(
    target: str = typer.Argument(
        ...,
        help="One target: http(s) URL, GitHub URL, local directory, .apk, .ipa, or binary",
    ),
    web: bool = typer.Option(
        False,
        "--web",
        help="Authorize the web DAST blade for URL targets (active testing — authorized hosts only)",
    ),
    emu: bool = typer.Option(
        False,
        "--emu",
        help="Add the emu-scan blade for binary targets (sandboxed emulation, slower)",
    ),
    probe: bool = typer.Option(
        False,
        "--probe",
        help="Fetch recovered http(s) endpoints once to corroborate reachability (opt-in)",
    ),
    probe_max: int = typer.Option(
        25,
        "--probe-max",
        help="Maximum endpoints to probe (default 25, hard cap 100)",
    ),
    max_commits: int = typer.Option(
        200,
        "--max-commits",
        help="Maximum commits for the git-scan blade (default 200)",
    ),
    no_intel: bool = typer.Option(
        False,
        "--no-intel",
        help="Skip OSV dependency lookups in the repo-scan blade",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Run every blade relevant to one target and fuse the results into a
    single corroborated report (dedupe, secret cross-matching, endpoint
    inventory)."""
    from challenger.mission import (
        MissionError,
        run_mission,
        worst_severity_rank,
        write_reports as write_mission_reports,
    )

    if not 1 <= probe_max <= 100:
        typer.echo("Invalid --probe-max: must be between 1 and 100.", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)

    try:
        report = run_mission(
            target,
            web=web,
            emu=emu,
            probe=probe,
            probe_max=probe_max,
            max_commits=max_commits,
            intel=not no_intel,
        )
    except MissionError as exc:
        typer.echo(f"Mission error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected mission error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_mission_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    typer.echo("=" * 60)
    typer.echo(" MISSION — FUSED MULTI-BLADE REPORT")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}  [{report['target_class']}]")
    for b in report["blades"]:
        line = f"  - {b['name']:<14} {b['status']}"
        if b["status"] == "ok":
            line += f" · {b['findings']} finding(s) · {b['duration_seconds']}s"
        else:
            line += f" · {b['error']}"
        typer.echo(line)
    findings = report["findings"]
    typer.echo(f"Fused findings:  {len(findings)}")
    by_sev = report["counts_by_severity"]
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    corroborated = report["corroborated_secrets"]
    if corroborated:
        typer.echo(f"Corroborated secrets: {len(corroborated)}")
        for s in corroborated[:10]:
            typer.echo(f"  - [{s['severity'].upper()}] {s['rule']} "
                       f"({s['exposure']}, blades: {', '.join(s['blades'])})")
    inventory = report["endpoint_inventory"]
    if inventory:
        probed = sum(1 for e in inventory if e.get("probe", {}).get("attempted"))
        typer.echo(f"Endpoint inventory: {len(inventory)}"
                   + (f" ({probed} probed)" if probed else ""))
    multi = [f for f in findings if len(f["corroborated_by"]) > 1]
    if multi:
        typer.echo(f"Cross-blade corroborated: {len(multi)} finding(s) seen by 2+ blades")
    for note in report["notes"]:
        typer.echo(f"Note: {note}")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    raise typer.Exit(code=1 if worst_severity_rank(report) >= sev_rank["high"] else 0)


@app.command(name="ipa-scan")
def ipa_scan(
    target: str = typer.Argument(
        ...,
        help="Path to a local .ipa file (iOS app archive)",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write reports (default: ./data)",
    ),
) -> None:
    """Scan an iOS IPA: plist/ATS audit, secrets, endpoints, dangerous-API sinks."""
    from challenger.ipascan import (
        IpaScanError,
        run_ipa_scan,
        write_reports as write_ipa_reports,
    )

    try:
        report = run_ipa_scan(target)
    except IpaScanError as exc:
        typer.echo(f"IPA scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Unexpected IPA scan error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    out = output_dir or Path("./data")
    try:
        paths = write_ipa_reports(report, out)
    except OSError as exc:
        typer.echo(f"Failed to write reports: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    stats = report["stats"]
    app = report["app"]
    findings = report["findings"]
    typer.echo("=" * 60)
    typer.echo(" iOS IPA SECURITY SCAN")
    typer.echo("=" * 60)
    typer.echo(f"Run ID:          {report['report_id']}")
    typer.echo(f"Target:          {report['target']}")
    typer.echo(f"App:             {app['bundle_id']} v{app['version']} ({app['build']})")
    typer.echo(f"Min iOS:         {app['min_os']}")
    typer.echo(f"Bundle Files:    {stats['bundle_files']} · corpus {stats['corpus_files']}")
    typer.echo(f"Findings:        {len(findings)}")
    by_kind = report["counts_by_kind"]
    if by_kind:
        typer.echo("  " + " · ".join(f"{k}: {v}" for k, v in sorted(by_kind.items())))
    by_sev = report["counts_by_severity"]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
    if by_sev:
        typer.echo("  " + " · ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -sev_rank.get(kv[0], 0))))
    for f in findings[:25]:
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        typer.echo(f"  - [{f['severity'].upper()}] {f['rule']} — {loc}")
    if len(findings) > 25:
        typer.echo(f"  ... and {len(findings) - 25} more (see the markdown report)")
    typer.echo(f"\nReports written to: {paths['json']}, {paths['markdown']}, {paths['txt']}")
    typer.echo("=" * 60)

    worst = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    raise typer.Exit(code=1 if worst >= sev_rank["high"] else 0)


def get_storage_instance(
    database_path: Path | None = None,
    config_path: Path | None = None,
) -> Storage:
    """Resolve storage configuration and return initialized Storage instance."""
    db_file: Path
    storage_dir: Path | None = None
    if database_path is not None:
        db_file = database_path
    elif config_path is not None:
        try:
            cfg = load_config(config_path)
            db_file = cfg.storage.database
            storage_dir = cfg.storage.directory
        except Exception as exc:
            typer.echo(f"Configuration error: {exc}", err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
    elif Path("config.yaml").exists():
        try:
            cfg = load_config(Path("config.yaml"))
            db_file = cfg.storage.database
            storage_dir = cfg.storage.directory
        except Exception:
            db_file = Path("./data/scans.sqlite3")
    else:
        db_file = Path("./data/scans.sqlite3")

    return Storage(db_file, storage_directory=storage_dir)


@app.command()
def enrich(
    scan_json: Path = typer.Argument(
        ..., help="Path to a saved scan-run JSON report to enrich"
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Use only the local intel cache (no network)"
    ),
    cache_dir: Path = typer.Option(
        Path("data/intel-cache"), "--cache-dir", help="Intel cache directory"
    ),
    api_key_env: str = typer.Option(
        "NVD_API_KEY", "--api-key-env", help="Env var holding the NVD API key"
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Where to write the enriched JSON (default: <input>.enriched.json)",
    ),
) -> None:
    """Attach threat-intel enrichment (CVE/KEV/EPSS/CWE/compliance) to a saved scan report."""
    import os

    from challenger.intel.enrich import Enricher
    from challenger.report import ScanReport

    try:
        report = ScanReport.model_validate_json(scan_json.read_text(encoding="utf-8"))
    except Exception as exc:
        typer.echo(f"Could not parse scan report: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)

    enricher = Enricher(
        cache_dir=cache_dir,
        offline=offline,
        api_key=os.environ.get(api_key_env) or None,
    )
    intel = enricher.run(report)
    report.enrichment = intel.model_dump()

    out = output or scan_json.with_suffix(".enriched.json")
    out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    typer.echo(
        f"Enrichment complete: {len(intel.tech_exposures)} tech exposures, "
        f"{len(intel.finding_enrichments)} findings enriched, "
        f"{len(intel.kev_hits)} known-exploited CVE hits. "
        f"Sources: {intel.sources}. Written: {out}"
    )


@app.command()
def runs(
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file (to locate database)",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
) -> None:
    """List saved scan runs from the SQLite database."""
    try:
        storage = get_storage_instance(database_path, config_path)
        if not storage.db_path.exists():
            typer.echo(f"Database not found at '{storage.db_path}'. No scan runs recorded.")
            raise typer.Exit(code=0)
        saved_runs = storage.list_runs()
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error accessing database: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if not saved_runs:
        typer.echo(f"No scan runs found in '{storage.db_path}'.")
        raise typer.Exit(code=0)

    typer.echo("=" * 80)
    typer.echo(" SAVED SCAN RUNS")
    typer.echo("=" * 80)
    for r in saved_runs:
        targets = ", ".join(r["targets_scanned"]) or "<none>"
        counts = r["counts_by_status"]
        counts_str = (
            f"conf: {counts['confirmed']}, cand: {counts['candidate']}, "
            f"rej: {counts['rejected']}, inc: {counts['inconclusive']}, err: {counts['error']}"
        )
        typer.echo(f"Run ID:     {r['run_id']}")
        typer.echo(f"Started:    {r['started_at']}")
        typer.echo(f"Targets:    {targets}")
        typer.echo(f"Findings:   {counts_str}")
        typer.echo("-" * 80)


@app.command()
def show(
    run_id: str = typer.Argument(
        ...,
        help="Run ID of the scan to inspect",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
    status_filter: str | None = typer.Option(
        None,
        "--status",
        "-s",
        help="Filter findings by status (confirmed, candidate, rejected, inconclusive, error)",
    ),
) -> None:
    """Show findings summary for a specific scan run. Never prints cookie values or bodies."""
    try:
        storage = get_storage_instance(database_path, config_path)
        if not storage.db_path.exists():
            typer.echo(f"Database not found at '{storage.db_path}'.", err=True)
            raise typer.Exit(code=1)
        run_data = storage.get_run(run_id)
        if not run_data:
            typer.echo(f"Scan run '{run_id}' not found in database.", err=True)
            raise typer.Exit(code=1)
        findings = storage.get_findings(run_id, status=status_filter)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error accessing database: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    typer.echo("=" * 80)
    typer.echo(f" SCAN RUN DETAILS: {run_id}")
    typer.echo("=" * 80)
    typer.echo(f"Tool Version:    {run_data['tool_version']}")
    typer.echo(f"Started At:      {run_data['started_at']}")
    typer.echo(f"Finished At:     {run_data['finished_at']}")
    typer.echo(f"Targets:         {', '.join(run_data['targets_scanned'])}")
    typer.echo(f"\nFindings ({len(findings)}):")
    for f in findings:
        sev_str = f" [{f['severity'].upper()}]" if f["severity"] else ""
        rc_str = f" (reason: {f['reason_code']})" if f["reason_code"] else ""
        typer.echo(f"  * [{f['check'].upper()}] {f['status'].upper()}{sev_str} ({f['confidence']} conf){rc_str}")
        typer.echo(f"    Rationale: {f['rationale']}")
        typer.echo(f"    Predicate: {f['verification_predicate']}")
        if f.get("fingerprint"):
            typer.echo(f"    Fingerprint: {f['fingerprint']}")
        if f.get("references"):
            refs = f["references"]
            if isinstance(refs, dict):
                cwe_str = ", ".join(str(c) for c in refs.get("cwe_ids", []))
                owasp_str = ", ".join(refs.get("owasp_2021", []))
                typer.echo(f"    Taxonomy: CWE [{cwe_str}], OWASP [{owasp_str}]")
            elif isinstance(refs, (list, tuple)):
                typer.echo(f"    Taxonomy: {', '.join(str(r) for r in refs)}")
    typer.echo("=" * 80)


baseline_app = typer.Typer(
    name="baseline",
    help="Manage accepted security baseline findings",
    no_args_is_help=True,
)
app.add_typer(baseline_app, name="baseline")


@baseline_app.command(name="accept")
def baseline_accept(
    run_id: str = typer.Argument(
        ...,
        help="Run ID whose confirmed findings will be accepted into baseline",
    ),
    reason: str | None = typer.Option(
        None,
        "--reason",
        "-r",
        help="Optional rationale for accepting baseline findings",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
) -> None:
    """Store confirmed findings from a scan run as the accepted baseline."""
    try:
        storage = get_storage_instance(database_path, config_path)
        accepted_fps = storage.accept_baseline(run_id, reason=reason)
        count = len(accepted_fps)
    except Exception as exc:
        typer.echo(f"Error accepting baseline: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    typer.echo("=" * 80)
    typer.echo(" BASELINE ACCEPTED")
    typer.echo("=" * 80)
    typer.echo(f"Run ID:             {run_id}")
    typer.echo(f"Findings Accepted:  {count}")
    if reason:
        typer.echo(f"Reason:             {reason}")
    typer.echo("=" * 80)


@app.command()
def diff(
    run_a: str = typer.Argument(
        ...,
        help="Base run ID (older / baseline)",
    ),
    run_b: str = typer.Argument(
        ...,
        help="Comparison run ID (newer)",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
    webhook: str | None = typer.Option(
        None,
        "--webhook",
        help="POST a regression alert to this webhook URL when new confirmed findings appear",
    ),
    webhook_format: str = typer.Option(
        "auto",
        "--webhook-format",
        help="Alert payload format: auto | generic | slack | discord",
    ),
    alert_on_resolved: bool = typer.Option(
        False,
        "--alert-on-resolved",
        help="Also alert when findings were resolved (fix-verification notifications)",
    ),
) -> None:
    """Compare confirmed findings between two scan runs (new, resolved, unchanged)."""
    try:
        storage = get_storage_instance(database_path, config_path)
        diff_res = storage.diff_runs(run_a, run_b)
    except Exception as exc:
        typer.echo(f"Error executing diff: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    typer.echo("=" * 80)
    typer.echo(f" FINDINGS DIFF: {run_a} -> {run_b}")
    typer.echo("=" * 80)
    typer.echo(f"New Confirmed Findings:       {len(diff_res['new'])}")
    typer.echo(f"Resolved Confirmed Findings:  {len(diff_res['resolved'])}")
    typer.echo(f"Unchanged Confirmed Findings: {len(diff_res['unchanged'])}")
    typer.echo("-" * 80)

    if diff_res["new"]:
        typer.echo("\n[+] NEW CONFIRMED FINDINGS:")
        for f in diff_res["new"]:
            sev = f["severity"].upper() if f.get("severity") else "NONE"
            typer.echo(f"  + [{f['check']}] {sev}: {f['rationale']}")
            if f.get("fingerprint"):
                typer.echo(f"    Fingerprint: {f['fingerprint']}")

    if diff_res["resolved"]:
        typer.echo("\n[-] RESOLVED CONFIRMED FINDINGS:")
        for f in diff_res["resolved"]:
            sev = f["severity"].upper() if f.get("severity") else "NONE"
            typer.echo(f"  - [{f['check']}] {sev}: {f['rationale']}")
            if f.get("fingerprint"):
                typer.echo(f"    Fingerprint: {f['fingerprint']}")

    if diff_res["unchanged"]:
        typer.echo(f"\n[=] UNCHANGED CONFIRMED FINDINGS ({len(diff_res['unchanged'])}):")
        for f in diff_res["unchanged"]:
            sev = f["severity"].upper() if f.get("severity") else "NONE"
            typer.echo(f"  = [{f['check']}] {sev}: {f['rationale']}")
    typer.echo("=" * 80)

    # Optional regression alert to a webhook (Slack/Discord/generic JSON).
    if webhook:
        from challenger.analysis import notify

        fmt = notify.detect_format(webhook) if webhook_format == "auto" else webhook_format
        if not notify.should_alert(diff_res, on_resolved=alert_on_resolved):
            typer.echo("Alert: no new confirmed findings — webhook not called.")
        else:
            payload = notify.build_webhook_payload(diff_res, run_a, run_b, fmt)
            delivered, detail = notify.post_webhook(webhook, payload)
            if delivered:
                typer.echo(f"Alert: webhook delivered ({detail}).")
            else:
                typer.echo(f"Alert: webhook delivery FAILED: {detail}", err=True)


@app.command(name="export-issues")
def export_issues_cmd(
    run_id: str = typer.Argument(
        ...,
        help="Run ID whose confirmed findings should be exported as tracker issues",
    ),
    repo: str = typer.Option(
        ...,
        "--repo",
        "-r",
        help="Target repository in 'owner/name' form",
    ),
    token_env: str = typer.Option(
        "GITHUB_TOKEN",
        "--token-env",
        help="Environment variable holding the tracker API token",
    ),
    label: list[str] = typer.Option(
        None,
        "--label",
        help="Label to attach to each created issue (repeatable)",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Print the issues that would be created without calling the API",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
) -> None:
    """Export confirmed findings from a run as issue-tracker tickets."""
    import os

    from challenger.analysis import issues_export

    try:
        storage = get_storage_instance(database_path, config_path)
        findings = storage.get_findings(run_id, status="confirmed")
    except Exception as exc:
        typer.echo(f"Error loading findings: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    if not findings:
        typer.echo(f"No confirmed findings for run '{run_id}'. Nothing to export.")
        raise typer.Exit(code=0)

    if dry_run:
        typer.echo("=" * 80)
        typer.echo(f" DRY RUN: {len(findings)} issue(s) would be created in {repo}")
        typer.echo("=" * 80)
        for f in findings:
            typer.echo(f"TITLE: {issues_export.build_issue_title(f)}")
            typer.echo(issues_export.build_issue_body(f))
            typer.echo("-" * 80)
        raise typer.Exit(code=0)

    token = os.environ.get(token_env)
    if not token:
        typer.echo(
            f"No API token found in environment variable '{token_env}'. "
            "Set it or pass --token-env with the correct variable name.",
            err=True,
        )
        raise typer.Exit(code=1)

    results = issues_export.export_issues(findings, repo, token, labels=label or [])

    typer.echo("=" * 80)
    typer.echo(f" ISSUE EXPORT: run {run_id} -> {repo}")
    typer.echo("=" * 80)
    failures = 0
    for res in results:
        if res["ok"]:
            typer.echo(f"  [OK]   {res['finding_id']}: {res.get('issue_url') or res['detail']}")
        else:
            failures += 1
            typer.echo(f"  [FAIL] {res['finding_id']}: {res['detail']}", err=True)
    typer.echo(f"Exported {len(results) - failures}/{len(results)} issue(s).")
    typer.echo("=" * 80)
    if failures:
        raise typer.Exit(code=1)


@app.command()
def gate(
    config_or_run: str = typer.Argument(
        ...,
        help="Path to YAML/TOML config file, report JSON file, or Run ID in database",
    ),
    fail_on: str = typer.Option(
        ...,
        "--fail-on",
        help="Fail quality gate on findings at or above this severity: low, medium, high, critical",
    ),
    new_only: bool = typer.Option(
        False,
        "--new-only",
        help="Only fail on new confirmed findings not present in accepted baseline",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
) -> None:
    """Evaluate quality gate against a run or fresh scan.

    Exit codes:
    0 - Quality gate passed (no findings meeting fail-on criteria)
    1 - Quality gate failed (findings found at or above fail-on severity)
    2 - Invalid arguments or configuration
    5 - Required checks encountered errors
    """
    valid_severities = {"low", "medium", "high", "critical"}
    fail_on_clean = fail_on.strip().lower()
    if fail_on_clean not in valid_severities:
        typer.echo(
            f"Invalid --fail-on value '{fail_on}'. Supported values: {', '.join(sorted(valid_severities))}",
            err=True,
        )
        raise typer.Exit(code=EXIT_INVALID_CONFIG)

    rank_map = {
        "informational": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
    fail_rank = rank_map[fail_on_clean]

    findings_list: list[dict[str, Any]] = []
    run_identifier: str = config_or_run

    target_path = Path(config_or_run)
    if target_path.exists() and target_path.suffix.lower() in (".yaml", ".yml", ".toml"):
        try:
            cfg = load_config(target_path)
            resolver = SystemResolver()
            transport = PinnedTransport(cfg, resolver=resolver)
            report = run_scan(cfg, transport=transport)
            run_identifier = report.run_id
            findings_list = [f.model_dump(mode="json") for f in report.findings]
            if cfg.storage.database:
                try:
                    storage = Storage(cfg.storage.database, storage_directory=cfg.storage.directory)
                    storage.save_report(report)
                except Exception:
                    pass
        except AuthorizationError as exc:
            typer.echo(f"Authorization Error: {exc}", err=True)
            raise typer.Exit(code=EXIT_AUTHORIZATION_FAILURE)
        except Exception as exc:
            typer.echo(f"Scan execution error: {exc}", err=True)
            raise typer.Exit(code=5)
    elif target_path.exists() and target_path.suffix.lower() == ".json":
        try:
            data = json.loads(target_path.read_text(encoding="utf-8"))
            run_identifier = data.get("run_id", target_path.name)
            findings_list = data.get("findings", [])
        except Exception as exc:
            typer.echo(f"Error loading report JSON: {exc}", err=True)
            raise typer.Exit(code=EXIT_INVALID_CONFIG)
    else:
        try:
            storage = get_storage_instance(database_path, config_path)
            run_data = storage.get_run(config_or_run)
            if not run_data:
                typer.echo(f"Run ID '{config_or_run}' not found in database.", err=True)
                raise typer.Exit(code=EXIT_INVALID_CONFIG)
            findings_list = run_data.get("findings", [])
        except typer.Exit:
            raise
        except Exception as exc:
            typer.echo(f"Error accessing database: {exc}", err=True)
            raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    # 1. Check for required check errors (Precedence: exit 5)
    required_checks = {"headers", "cookies", "cors", "tls_certificate", "open_redirect"}
    errored_required = [
        f for f in findings_list
        if f.get("status") == "error" and f.get("check") in required_checks
    ]
    if errored_required:
        typer.echo(f"Quality gate error: {len(errored_required)} required check(s) encountered execution errors.", err=True)
        for ef in errored_required:
            typer.echo(f"  - [{ef.get('check')}] {ef.get('rationale')}", err=True)
        raise typer.Exit(code=5)

    # 2. Extract confirmed findings
    confirmed = [f for f in findings_list if f.get("status") == "confirmed"]

    # 3. Apply baseline filtering if --new-only requested
    if new_only:
        try:
            storage = get_storage_instance(database_path, config_path)
            baseline_fps = storage.get_baseline_fingerprints()
            applicable_findings = [
                f for f in confirmed
                if f.get("fingerprint") not in baseline_fps
            ]
        except Exception as exc:
            typer.echo(f"Warning: Could not load baseline ({exc}). Evaluating all confirmed findings.", err=True)
            applicable_findings = confirmed
    else:
        applicable_findings = confirmed

    # 4. Check against severity threshold
    failing = [
        f for f in applicable_findings
        if f.get("severity") and rank_map.get(str(f.get("severity")).lower(), 0) >= fail_rank
    ]

    typer.echo("=" * 80)
    typer.echo(f" QUALITY GATE EVALUATION: {run_identifier}")
    typer.echo("=" * 80)
    typer.echo(f"Fail-on Threshold:     {fail_on_clean.upper()}")
    typer.echo(f"New-only Evaluation:   {new_only}")
    typer.echo(f"Confirmed Findings:    {len(confirmed)}")
    typer.echo(f"Applicable Findings:   {len(applicable_findings)}")
    typer.echo(f"Failing Findings:      {len(failing)}")
    typer.echo("-" * 80)

    if failing:
        typer.echo("\n[FAIL] QUALITY GATE FAILED: The following findings meet or exceed threshold:")
        for ff in failing:
            typer.echo(f"  * [{ff.get('check')}] {str(ff.get('severity')).upper()}: {ff.get('rationale')}")
            if ff.get("fingerprint"):
                typer.echo(f"    Fingerprint: {ff.get('fingerprint')}")
        typer.echo("=" * 80)
        raise typer.Exit(code=1)

    typer.echo("\n[PASS] QUALITY GATE PASSED: No findings meet or exceed threshold.")
    typer.echo("=" * 80)
    raise typer.Exit(code=0)


@app.command()
def verify(
    finding_id_or_fingerprint: str = typer.Argument(
        ...,
        help="Finding ID or Fingerprint SHA-256 to verify against target origin",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
) -> None:
    """Re-run only the relevant check for a finding's target origin to verify persistence."""
    try:
        storage = get_storage_instance(database_path, config_path)
        finding = storage.get_finding_by_id_or_fingerprint(finding_id_or_fingerprint)
        if not finding:
            typer.echo(f"Finding '{finding_id_or_fingerprint}' not found in database.", err=True)
            raise typer.Exit(code=1)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error accessing database: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    check_name = finding.get("check")
    target_origin = finding.get("target_origin")
    rule_id = finding.get("rule_id")
    stable_key = finding.get("stable_key")
    expected_fingerprint = finding.get("fingerprint")

    if not target_origin:
        typer.echo(f"Finding '{finding_id_or_fingerprint}' has no recorded target_origin; cannot re-verify.", err=True)
        raise typer.Exit(code=1)

    parsed_origin = urllib.parse.urlsplit(target_origin)
    scheme = parsed_origin.scheme or "https"
    hostname = parsed_origin.hostname or "localhost"
    port = parsed_origin.port or (443 if scheme == "https" else 80)

    # Build safe in-memory config for this origin
    verification_config = AppConfig(
        authorization={"acknowledged": True},
        scope={
            "allowed_hosts": [hostname],
            "allowed_schemes": [scheme],
            "allowed_ports_by_scheme": {scheme: [port]},
        },
        lab={
            "enabled": True,
            "allow_loopback": True,
            "allowed_hosts": [hostname],
            "allowed_ports_by_scheme": {scheme: [port]},
        },
        targets=[f"{scheme}://{hostname}:{port}/"],
    )

    resolver = SystemResolver()
    transport = PinnedTransport(verification_config, resolver=resolver)
    target = Target(scheme=scheme, hostname=hostname, port=port, path="/")

    typer.echo("=" * 80)
    typer.echo(f" VERIFYING FINDING: {finding_id_or_fingerprint}")
    typer.echo("=" * 80)
    typer.echo(f"Check:          {check_name}")
    typer.echo(f"Target Origin:  {target_origin}")
    typer.echo(f"Rule ID:        {rule_id}")
    typer.echo(f"Stable Key:     {stable_key}")
    typer.echo(f"Fingerprint:    {expected_fingerprint}")
    typer.echo(f"Initial Status: {finding.get('status')}")
    typer.echo("-" * 80)

    run_id = f"verify-{uuid.uuid4().hex[:8]}"
    initial_resp = None
    try:
        initial_resp = transport.request("GET", target)
    except Exception as exc:
        if check_name in ("headers", "cookies"):
            typer.echo(f"\n[ERROR] Verification request failed: {exc}", err=True)
            typer.echo("Never auto-promoting; verification status: error")
            typer.echo("=" * 80)
            raise typer.Exit(code=5)
        typer.echo(f"[WARN] Initial probe failed ({exc}); running check without a seed response.", err=True)

    ctx = CheckContext(
        run_id=run_id,
        target=target,
        response=initial_resp,
        config=verification_config,
        transport=transport,
    )

    from challenger.checks.registry import config_attr_for, load_check_class

    check_cls = load_check_class(check_name)
    if check_cls is None:
        typer.echo(f"Unknown check '{check_name}'; cannot verify.", err=True)
        raise typer.Exit(code=1)

    # Force-enable the finding's check for this verification run so a config
    # default of disabled cannot masquerade as "resolved".
    cfg_attr = config_attr_for(check_name)
    cfg_obj = getattr(verification_config.checks, cfg_attr, None) if cfg_attr else None
    if cfg_obj is not None and hasattr(cfg_obj, "enabled"):
        cfg_obj.enabled = True

    check_instance = check_cls()

    try:
        res = check_instance.run(ctx)
    except Exception as exc:
        typer.echo(f"\n[ERROR] Verification check execution failed: {exc}", err=True)
        typer.echo("=" * 80)
        raise typer.Exit(code=5)

    matched = None
    for f in res.findings:
        if f.fingerprint == expected_fingerprint:
            matched = f
            break
        if f.rule_id == rule_id and f.stable_key == stable_key:
            matched = f
            break

    if matched is None:
        typer.echo("\n[RESOLVED] Finding was NOT reproduced during verification.")
        typer.echo("Verification status: resolved / rejected")
        typer.echo("=" * 80)
        raise typer.Exit(code=0)

    matched_status = matched.status.value if hasattr(matched.status, "value") else str(matched.status)
    matched_sev = matched.severity.value if hasattr(matched.severity, "value") else str(matched.severity) if matched.severity else "none"

    if matched_status == "confirmed":
        typer.echo(f"\n[CONFIRMED] Finding REPRODUCED as CONFIRMED (Severity: {matched_sev.upper()}).")
        typer.echo(f"Rationale: {matched.rationale}")
        typer.echo("=" * 80)
        raise typer.Exit(code=1)
    elif matched_status == "rejected":
        typer.echo("\n[RESOLVED] Check evaluated and confirmed condition is now resolved (Status: REJECTED).")
        typer.echo(f"Rationale: {matched.rationale}")
        typer.echo("=" * 80)
        raise typer.Exit(code=0)
    else:
        typer.echo(f"\n[{matched_status.upper()}] Verification result: {matched_status.upper()}")
        typer.echo(f"Rationale: {matched.rationale}")
        typer.echo("=" * 80)
        raise typer.Exit(code=0 if matched_status != "error" else 5)


@app.command()
def doctor(
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file",
    ),
    database_path: Path | None = typer.Option(
        None,
        "--database",
        "-d",
        help="Direct path to SQLite database file",
    ),
) -> None:
    """Run environment, storage, database schema, and security diagnostics.

    Performs strictly zero 3rd-party network calls.
    """
    typer.echo("=" * 80)
    typer.echo(" SECURITY ASSESSMENT CHALLENGER - SYSTEM DIAGNOSTICS (DOCTOR)")
    typer.echo(" Strictly zero 3rd-party network calls")
    typer.echo("=" * 80)

    checks_passed = 0
    checks_total = 0

    def record_check(name: str, passed: bool, details: str) -> None:
        nonlocal checks_passed, checks_total
        checks_total += 1
        if passed:
            checks_passed += 1
            typer.echo(f" [PASS] {name:<28} : {details}")
        else:
            typer.echo(f" [FAIL] {name:<28} : {details}")

    # 1. Python version >= 3.12
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 12)
    record_check("Python Version", py_ok, f"{py_ver} (>= 3.12 required)")

    # 2. Core dependencies
    deps = ["pydantic", "jinja2", "typer", "yaml", "httpx", "cryptography"]
    missing_deps = []
    for dep in deps:
        try:
            __import__(dep)
        except ImportError:
            missing_deps.append(dep)
    record_check(
        "Core Dependencies",
        len(missing_deps) == 0,
        "All required packages present" if not missing_deps else f"Missing: {', '.join(missing_deps)}",
    )

    # 3. Configuration check
    cfg_ok = False
    cfg_details = ""
    target_storage_dir = Path("./data")
    target_db_path = Path("./data/scans.sqlite3")
    if config_path is not None:
        try:
            cfg = load_config(config_path)
            target_storage_dir = cfg.storage.directory
            target_db_path = cfg.storage.database
            cfg_ok = True
            cfg_details = f"Loaded successfully from {config_path}"
        except Exception as exc:
            cfg_details = f"Error loading {config_path}: {exc}"
    elif Path("config.yaml").exists():
        try:
            cfg = load_config(Path("config.yaml"))
            target_storage_dir = cfg.storage.directory
            target_db_path = cfg.storage.database
            cfg_ok = True
            cfg_details = "Default config.yaml loaded successfully"
        except Exception as exc:
            cfg_details = f"Error loading config.yaml: {exc}"
    else:
        try:
            cfg = AppConfig(
                authorization={"acknowledged": True},
                scope={"allowed_hosts": ["localhost"]},
                targets=["https://localhost/"],
            )
            cfg_ok = True
            cfg_details = "Valid in-memory default configuration verified"
        except Exception as exc:
            cfg_details = f"Default config validation failed: {exc}"

    if database_path is not None:
        target_db_path = database_path
        target_storage_dir = database_path.parent

    record_check("Configuration", cfg_ok, cfg_details)

    # 4. Storage write permissions
    try:
        target_storage_dir.mkdir(parents=True, exist_ok=True)
        test_file = target_storage_dir / f".doctor_test_{uuid.uuid4().hex[:8]}.tmp"
        test_file.write_text("challenger-doctor-test", encoding="utf-8")
        read_back = test_file.read_text(encoding="utf-8")
        test_file.unlink()
        storage_ok = (read_back == "challenger-doctor-test")
        record_check("Storage Directory Write", storage_ok, f"Writable ({target_storage_dir})")
    except Exception as exc:
        record_check("Storage Directory Write", False, f"Failed: {exc}")

    # 5. Database schema
    try:
        storage = Storage(target_db_path, storage_directory=target_storage_dir)
        with storage._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT version FROM schema_version ORDER BY version DESC LIMIT 1;")
            row = cursor.fetchone()
            current_ver = row["version"] if row else None
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables = {r["name"] for r in cursor.fetchall()}
            required_tables = {"schema_version", "scan_runs", "observations", "findings", "audit_events", "policy_blocks", "baselines"}
            missing_tables = required_tables - tables
            if missing_tables:
                db_details = f"Missing tables: {missing_tables}"
                db_ok = False
            elif current_ver != CURRENT_SCHEMA_VERSION:
                db_details = f"Schema version is {current_ver}, expected {CURRENT_SCHEMA_VERSION}"
                db_ok = False
            else:
                db_ok = True
                db_details = f"Version {current_ver} verified with all {len(required_tables)} tables ({target_db_path})"
        record_check("Database Schema", db_ok, db_details)
    except Exception as exc:
        record_check("Database Schema", False, f"Failed: {exc}")

    # 6. Trust store inspection
    try:
        ctx = ssl.create_default_context()
        ca_certs = ctx.get_ca_certs()
        ssl_ok = True
        record_check("Trust Store", ssl_ok, f"Default SSL context loaded ({len(ca_certs)} CA certs in memory)")
    except Exception as exc:
        record_check("Trust Store", False, f"Failed: {exc}")

    # 7. Localhost DNS resolution (strictly loopback, zero 3rd-party calls)
    try:
        resolver = SystemResolver()
        resolved_ips = resolver.resolve("localhost", 443)
        is_loopback = all(a in ("127.0.0.1", "::1") or a.startswith("127.") for a in resolved_ips)
        dns_ok = len(resolved_ips) > 0 and is_loopback
        record_check("Localhost DNS", dns_ok, f"Resolved strictly to loopback: {', '.join(set(resolved_ips))}")
    except Exception as exc:
        record_check("Localhost DNS", False, f"Failed: {exc}")

    # 8. Config schema version compatibility
    try:
        schema_compatible = hasattr(AppConfig, "model_fields") and "checks" in AppConfig.model_fields
        record_check("Config Schema Version", schema_compatible, f"Compatible (v{CURRENT_SCHEMA_VERSION} storage & config schema active)")
    except Exception as exc:
        record_check("Config Schema Version", False, f"Failed: {exc}")

    # 9. Storage disk space check
    try:
        usage = shutil.disk_usage(target_storage_dir)
        free_gb = usage.free / (1024 ** 3)
        disk_ok = usage.free >= 50 * 1024 * 1024  # At least 50 MB required
        record_check("Storage Disk Space", disk_ok, f"{free_gb:.2f} GB free available on storage partition")
    except Exception as exc:
        record_check("Storage Disk Space", False, f"Failed: {exc}")

    # 10. Summary of enabled optional checks
    try:
        opt_checks = []
        checks_cfg = cfg.checks
        if getattr(checks_cfg, "open_redirect", None) and checks_cfg.open_redirect.enabled:
            opt_checks.append("open_redirect")
        if getattr(checks_cfg, "ssrf", None) and checks_cfg.ssrf.enabled:
            opt_checks.append("ssrf")
        if getattr(checks_cfg, "xss", None) and checks_cfg.xss.enabled:
            opt_checks.append("xss")
        if getattr(checks_cfg, "sqli", None) and checks_cfg.sqli.enabled:
            opt_checks.append("sqli")
        if getattr(cfg, "crawler", None) and cfg.crawler.enabled:
            opt_checks.append("crawler")
        if getattr(checks_cfg, "fingerprint_tech", None) and checks_cfg.fingerprint_tech.enabled:
            opt_checks.append("fingerprint_tech")
        if getattr(checks_cfg, "plugins", None) and checks_cfg.plugins.enabled_plugins:
            opt_checks.append(f"plugins({len(checks_cfg.plugins.enabled_plugins)})")

        summary_str = f"Active: {', '.join(opt_checks)}" if opt_checks else "None (default baseline only)"
        record_check("Optional Checks", True, summary_str)
    except Exception as exc:
        record_check("Optional Checks", False, f"Failed: {exc}")

    typer.echo("-" * 80)
    typer.echo(f"Results: {checks_passed}/{checks_total} checks passed.")
    typer.echo("=" * 80)

    if checks_passed == checks_total:
        typer.echo("Doctor diagnostic status: ALL SYSTEMS HEALTHY")
        raise typer.Exit(code=0)
    else:
        typer.echo(f"Doctor diagnostic status: {checks_total - checks_passed} CHECK(S) FAILED", err=True)
        raise typer.Exit(code=1)


@app.command()
def benchmark(
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        "-o",
        help="Directory to write output benchmark report JSON (defaults to config storage.directory)",
    ),
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to YAML configuration file (optional)",
    ),
) -> None:
    """Execute the regression benchmark suite against local fixture server."""
    target_output_dir = output_dir
    if target_output_dir is None:
        if config_path is not None:
            try:
                cfg = load_config(config_path)
                target_output_dir = cfg.storage.directory
            except Exception as exc:
                typer.echo(f"Configuration error: {exc}", err=True)
                raise typer.Exit(code=EXIT_INVALID_CONFIG)
        elif Path("config.yaml").exists():
            try:
                cfg = load_config(Path("config.yaml"))
                target_output_dir = cfg.storage.directory
            except Exception:
                target_output_dir = Path("./data")
        else:
            target_output_dir = Path("./data")

    try:
        res = run_benchmark(output_dir=target_output_dir)
    except Exception as exc:
        typer.echo(f"Fatal benchmark error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)

    typer.echo("=" * 86)
    typer.echo(" SECURITY ASSESSMENT CHALLENGER - REGRESSION BENCHMARK")
    typer.echo("=" * 86)
    typer.echo(f"\n{res['label']}\n")
    typer.echo("=" * 86)

    # Print cases summary table
    typer.echo(f"{'Case Name':<32} {'Check':<16} {'Expected':<14} {'Actual':<14} {'Result':<6}")
    typer.echo("-" * 86)
    for c in res["cases"]:
        res_str = "PASS" if c["matched"] else "FAIL"
        typer.echo(f"{c['name']:<32} {c['check']:<16} {c['expected_status']:<14} {c['actual_status']:<14} {res_str:<6}")

    # Print confusion metrics table
    typer.echo("\n" + "=" * 86)
    typer.echo(" CONFUSION METRICS & ACCURACY SUMMARY")
    typer.echo("=" * 86)
    typer.echo(f"{'Check':<18} {'Total':<6} {'TP':<5} {'FP':<5} {'FN':<5} {'TN':<5} {'Inc':<5} {'Err':<5} {'Precision':<10} {'Recall':<10}")
    typer.echo("-" * 86)
    for chk, m in res["metrics_by_check"].items():
        prec_str = f"{m['precision']:.4f}" if isinstance(m["precision"], float) else str(m["precision"])
        rec_str = f"{m['recall']:.4f}" if isinstance(m["recall"], float) else str(m["recall"])
        typer.echo(
            f"{chk:<18} {m['total']:<6} {m['tp']:<5} {m['fp']:<5} {m['fn']:<5} {m['tn']:<5} "
            f"{m['inconclusive']:<5} {m['error']:<5} {prec_str:<10} {rec_str:<10}"
        )
    typer.echo("-" * 86)
    ov = res["overall_metrics"]
    ov_prec = f"{ov['precision']:.4f}" if isinstance(ov["precision"], float) else str(ov["precision"])
    ov_rec = f"{ov['recall']:.4f}" if isinstance(ov["recall"], float) else str(ov["recall"])
    typer.echo(
        f"{'OVERALL':<18} {ov['total_cases']:<6} {ov['tp']:<5} {ov['fp']:<5} {ov['fn']:<5} {ov['tn']:<5} "
        f"{ov['inconclusive']:<5} {ov['error']:<5} {ov_prec:<10} {ov_rec:<10}"
    )

    typer.echo("\n" + "=" * 86)
    typer.echo(f"Runtime:         {res['runtime_seconds']:.2f}s")
    typer.echo(f"Report written:  {res['json_path']}")

    if res["all_matched"]:
        typer.echo("Benchmark Result: PASSED (All fixture expectations matched)")
        typer.echo("=" * 86)
        raise typer.Exit(code=0)
    else:
        typer.echo(f"Benchmark Result: FAILED ({ov['failed_cases']} case(s) mismatched expectation)", err=True)
        typer.echo("=" * 86)
        raise typer.Exit(code=1)


@app.command()
def dashboard(
    port: int = typer.Option(8000, "--port", "-p", help="Port to bind dashboard server (default 8000)"),
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="Host address to bind (default 127.0.0.1)"),
    database: Path | None = typer.Option(None, "--database", "-d", help="Path to SQLite database file"),
    storage_dir: Path | None = typer.Option(None, "--storage-dir", help="Path to storage directory containing reports/benchmarks"),
    allow_remote: bool = typer.Option(False, "--allow-remote", help="Allow non-loopback binds"),
    token: str | None = typer.Option(None, "--token", help="Optional static admin API token (prefer user/admin login)"),
    ui_dir: Path | None = typer.Option(None, "--ui-dir", help="Optional built React frontend dist directory to serve"),
    hosted: bool | None = typer.Option(None, "--hosted/--local", help="Enforce hosted safety guards (disable local paths and runtime-scan)"),
    no_auth: bool = typer.Option(False, "--no-auth", help="Disable user/admin login gate for open local dev"),
    jwt_secret: str | None = typer.Option(None, "--jwt-secret", help="HMAC-SHA256 secret for dashboard JWTs (or CHALLENGER_JWT_SECRET)"),
    admin_password: str | None = typer.Option(None, "--admin-password", help="Bootstrap password for the initial admin user"),
    user_password: str | None = typer.Option(None, "--user-password", help="Bootstrap password for the initial standard user"),
) -> None:
    """Start the local or hosted dashboard web server."""
    from challenger.dashboard import run_dashboard

    resolved_ui = ui_dir
    if resolved_ui is None and (allow_remote or hosted):
        cand = Path(__file__).resolve().parents[3] / "frontend" / "dist"
        if (cand / "index.html").is_file():
            resolved_ui = cand

    try:
        run_dashboard(
            host=host,
            port=port,
            database=database,
            storage_dir=storage_dir,
            allow_remote=allow_remote,
            auth_token=token,
            ui_dir=resolved_ui,
            hosted=hosted,
            require_auth=not no_auth,
            jwt_secret=jwt_secret,
            admin_password=admin_password,
            user_password=user_password,
        )
    except ValueError as exc:
        typer.echo(f"Dashboard startup error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INVALID_CONFIG)
    except Exception as exc:
        typer.echo(f"Dashboard error: {exc}", err=True)
        raise typer.Exit(code=EXIT_INTERNAL_ERROR)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8001, "--port"),
    database: Path = typer.Option(Path("data/scans.sqlite3"), "--database"),
    identity_db: Path = typer.Option(Path("data/saas.sqlite3"), "--identity-db"),
    storage_dir: Path | None = typer.Option(None, "--storage-dir"),
) -> None:
    """Start the multi-tenant SaaS API (auth, workspaces, RBAC, scan jobs)."""
    from challenger.dashboard import ScanJobManager
    from challenger.saas.server import make_saas_server
    from challenger.storage import Storage

    storage = Storage(database, storage_directory=storage_dir)
    scan_jobs = ScanJobManager(cwd=Path.cwd(), log_dir=Path("data"))
    server = make_saas_server(host, port, str(identity_db), storage, scan_jobs)
    typer.echo(f"SaaS API listening on http://{host}:{server.server_address[1]}")
    typer.echo("Register the first user (becomes global admin): POST /api/auth/register")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("Shutting down.")
    finally:
        server.server_close()


if __name__ == "__main__":
    app()
