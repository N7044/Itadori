"""Phase 2a tests for unified source-scan (repo-scan + git-scan --history)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from challenger.cli import app
from challenger.sourcescan import run_source_scan, write_reports

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"
runner = CliRunner()


def test_source_scan_tree_mode(tmp_path: Path):
    target = FIXTURES / "repo"
    report = run_source_scan(str(target), intel=False)
    assert report["tool"] == "challenger-source-scan"
    assert report["mode"] == "tree"
    assert report["report_id"].startswith("source-scan-")
    rules = {f["rule"] for f in report["findings"]}
    assert {"github-token", "sink.py.subprocess-shell", "sink.py.pickle-loads", "sink.js.innerhtml"} <= rules
    paths = write_reports(report, tmp_path)
    assert Path(paths["json"]).is_file()
    assert Path(paths["markdown"]).is_file()
    assert Path(paths["txt"]).is_file()


def test_source_scan_history_mode(tmp_path: Path):
    cloned = tmp_path / "repo"
    proc = subprocess.run(
        ["git", "clone", "--quiet", str((FIXTURES / "git_repo.bundle").resolve()), str(cloned)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    report = run_source_scan(str(cloned), history=True, max_commits=50)
    assert report["tool"] == "challenger-source-scan"
    assert report["mode"] == "git_history"
    assert report["commits_scanned"] == 2
    assert len(report["findings"]) == 1
    f = report["findings"][0]
    assert f["kind"] == "secret"
    assert f["rule"] == "aws-access-key-id"
    assert f["file"] == "config.py"
    assert "AKIAX7Q2M9RZ4BCD8WYP" not in json.dumps(report)


def test_cli_source_scan_and_old_aliases(tmp_path: Path):
    res_tree = runner.invoke(
        app, ["source-scan", str(FIXTURES / "repo"), "--no-intel", "-o", str(tmp_path / "tree")]
    )
    assert res_tree.exit_code == 1
    assert "SOURCE SECURITY SCAN" in res_tree.output

    cloned = tmp_path / "git_repo"
    subprocess.run(
        ["git", "clone", "--quiet", str((FIXTURES / "git_repo.bundle").resolve()), str(cloned)],
        check=True,
    )
    res_hist = runner.invoke(
        app, ["source-scan", str(cloned), "--history", "-o", str(tmp_path / "hist")]
    )
    assert res_hist.exit_code == 1
    assert "git_history" in res_hist.output

    # Legacy aliases continue working unchanged
    res_repo_alias = runner.invoke(
        app, ["repo-scan", str(FIXTURES / "repo"), "--no-intel", "-o", str(tmp_path / "repo_alias")]
    )
    assert res_repo_alias.exit_code == 1
    assert list((tmp_path / "repo_alias").glob("repo-scan-*.json"))

    res_git_alias = runner.invoke(
        app, ["git-scan", str(cloned), "-o", str(tmp_path / "git_alias.json")]
    )
    assert res_git_alias.exit_code == 1
    assert (tmp_path / "git_alias.json").is_file()
