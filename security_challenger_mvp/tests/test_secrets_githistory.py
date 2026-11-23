"""Git-history secrets mode: patch extraction, redaction, dedupe, bounds."""

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.secrets.githistory import (
    GitHistoryError,
    iter_added_lines,
    list_commits,
    normalize_repo_path,
    scan_git_history,
)
from challenger.secrets.model import parse_secret_rules

runner = CliRunner()

FAKE_AWS_KEY = "AKIA" + "X7Q2M9RZ4BCD8WYP"

AWS_RULE = """
id: aws-access-key-id
description: AWS access key ID exposed
severity: high
regex: '\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b'
secret_group: 1
references: [CWE-798]
"""

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=GIT_ENV,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def _commit_file(repo: Path, name: str, content: str, message: str) -> str:
    (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", message)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init")
    return r


def _rules():
    return parse_secret_rules(AWS_RULE)


def test_secret_committed_then_removed_is_found(repo):
    leak_sha = _commit_file(repo, "config.py", f'AWS_KEY = "{FAKE_AWS_KEY}"\n', "add config")
    _commit_file(repo, "config.py", 'AWS_KEY = ""\n', "scrub secret")

    # Current tree is clean — only history holds the secret.
    assert FAKE_AWS_KEY not in (repo / "config.py").read_text()

    report = scan_git_history(repo, _rules())
    assert report["commits_scanned"] == 2
    assert len(report["findings"]) == 1

    finding = report["findings"][0]
    assert finding["rule_id"] == "aws-access-key-id"
    assert finding["path"] == "config.py"
    assert leak_sha in finding["commits"]
    assert finding["preview"].startswith("AKIA")
    assert finding["length"] == len(FAKE_AWS_KEY)

    # Leak-proofing: the raw secret appears NOWHERE in the serialized report.
    blob = json.dumps(report)
    assert FAKE_AWS_KEY not in blob
    assert "[REDACTED]" in finding["line_redacted"]


def test_clean_history_reports_no_findings(repo):
    _commit_file(repo, "app.py", "x = 1\n", "init")
    report = scan_git_history(repo, _rules())
    assert report["findings"] == []
    assert report["commits_scanned"] == 1


def test_placeholder_not_reported(repo):
    _commit_file(repo, "cfg.py", 'key = "your_api_key_here"\n', "placeholder")
    report = scan_git_history(repo, _rules())
    assert report["findings"] == []


def test_same_secret_across_commits_deduped_into_one_finding(repo):
    sha1 = _commit_file(repo, "a.py", f'k = "{FAKE_AWS_KEY}"\n', "leak in a")
    sha2 = _commit_file(repo, "b.py", f'k = "{FAKE_AWS_KEY}"\n', "same leak in b")
    report = scan_git_history(repo, _rules())
    # Same rule + same path? No — different files, so two findings...
    paths = sorted(f["path"] for f in report["findings"])
    assert paths == ["a.py", "b.py"]
    # ...but the same secret added again in the SAME file dedupes to one
    # finding with both introducing commits recorded:
    sha3 = _commit_file(repo, "a.py", f'k = "{FAKE_AWS_KEY}"\nk2 = "{FAKE_AWS_KEY}"\n', "second copy in a")
    report = scan_git_history(repo, _rules())
    a_findings = [f for f in report["findings"] if f["path"] == "a.py"]
    assert len(a_findings) == 1
    assert sha1 in a_findings[0]["commits"] and sha3 in a_findings[0]["commits"]


def test_max_commits_bound(repo):
    for i in range(3):
        _commit_file(repo, "f.py", f"x = {i}\n", f"commit {i}")
    report = scan_git_history(repo, _rules(), max_commits=2)
    assert report["commits_scanned"] == 2


def test_not_a_repo_raises(tmp_path):
    with pytest.raises(GitHistoryError):
        scan_git_history(tmp_path, _rules())


def test_msys_path_normalized():
    converted = normalize_repo_path(Path("/d/Nayan/openhuman"))
    assert str(converted).replace("\\", "/") == "D:/Nayan/openhuman"
    # Real existing paths and plain drive paths are untouched
    untouched = normalize_repo_path(Path("D:/Nayan/openhuman"))
    assert str(untouched).replace("\\", "/") == "D:/Nayan/openhuman"


def test_iter_added_lines_only_additions(repo):
    _commit_file(repo, "f.py", "keep = 1\nold = 2\n", "init")
    sha = _commit_file(repo, "f.py", "keep = 1\nnew = 3\n", "change")
    added = list(iter_added_lines(repo, sha))
    assert added == [("f.py", "new = 3")]


def test_list_commits_newest_first(repo):
    sha1 = _commit_file(repo, "f.py", "x = 1\n", "one")
    sha2 = _commit_file(repo, "f.py", "x = 2\n", "two")
    assert list_commits(repo, 10) == [sha2, sha1]


def test_cli_git_scan_end_to_end(repo, tmp_path):
    _commit_file(repo, "config.py", f'AWS_KEY = "{FAKE_AWS_KEY}"\n', "leak")
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["git-scan", str(repo), "-o", str(out)])
    assert result.exit_code == 1
    assert "GIT HISTORY SECRETS SCAN" in result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert len(report["findings"]) == 1
    assert FAKE_AWS_KEY not in out.read_text(encoding="utf-8")


def test_cli_git_scan_clean_repo_exit_0(repo, tmp_path):
    _commit_file(repo, "app.py", "x = 1\n", "init")
    result = runner.invoke(app, ["git-scan", str(repo), "-o", str(tmp_path / "r.json")])
    assert result.exit_code == 0


def test_cli_git_scan_not_a_repo_exits_2(tmp_path):
    result = runner.invoke(app, ["git-scan", str(tmp_path), "-o", str(tmp_path / "r.json")])
    assert result.exit_code == 2
    assert "Git history scan error" in result.output


def test_include_paths_gates_which_files_are_scanned(repo):
    npmrc_rule = """
id: npmrc-auth-token
description: npmrc auth token
severity: high
regex: '_authToken=([A-Za-z0-9]{36})'
secret_group: 1
keywords: [_authtoken]
include_paths: ['\\.npmrc$']
"""
    token = "Ab3dEf6gH9jK2mN4pQ6rS8tU0vW2xY5z7B9d"
    _commit_file(repo, "notes.txt", f"_authToken={token}\n", "token in txt")
    _commit_file(repo, ".npmrc", f"_authToken={token}\n", "token in npmrc")
    report = scan_git_history(repo, parse_secret_rules(npmrc_rule))
    assert {f["path"] for f in report["findings"]} == {".npmrc"}
