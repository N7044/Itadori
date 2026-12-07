"""Git-history secrets mode: scan commit patches for secrets that were
committed and later removed from the working tree but remain alive in
history.

Mechanics: enumerate commits with `git rev-list`, extract per-commit patches
with `git show --patch`, and run the shared secrets verification pipeline
(engine.collect_rule_matches) over the ADDED lines of each file diff. Only
added lines are scanned: context lines describe pre-existing content, not
content the commit introduced.

Evidence is redacted always: preview edges + SHA-256 + length, never the raw
value. Findings are deduplicated by (rule, file, secret sha256) across the
whole history walk — one finding per unique leaked secret per file, with the
commit list proving where it lived.
"""

from collections.abc import Iterator
import os
from pathlib import Path
from typing import Any
import re
import subprocess
from urllib.parse import urlsplit

from challenger.secrets.engine import collect_rule_matches
from challenger.secrets.model import SecretRule, rule_applies_to_path
from challenger.secrets.redact import redact_line_multi

DEFAULT_MAX_COMMITS = 200
_MAX_ADDED_LINES_PER_COMMIT = 200_000
_GIT_TIMEOUT_SECONDS = 60.0

_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")
_MSYS_PATH_RE = re.compile(r"^/([a-zA-Z])/(.*)$")


def normalize_repo_path(path: Path) -> Path:
    """Map MSYS/Git-Bash style paths (/d/foo) to Windows drive paths (D:/foo).

    Python on Windows resolves '/d/...' as root-relative on the current drive
    (D:\\d\\...), which does not exist. Only rewrites when the literal path
    does not exist and the MSYS pattern matches.
    """
    s = str(path).replace("\\", "/")
    match = _MSYS_PATH_RE.match(s)
    if match and not path.exists():
        return Path(f"{match.group(1).upper()}:/{match.group(2)}")
    return path


class GitHistoryError(Exception):
    """Raised when the git binary or the repository cannot be read."""


def _run_git(repo: Path, args: list[str]) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as exc:
        raise GitHistoryError("git executable not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitHistoryError(f"git {' '.join(args)} timed out") from exc
    if proc.returncode != 0:
        raise GitHistoryError(f"git {' '.join(args)} failed: {proc.stderr.strip()[:200]}")
    return proc.stdout


def verify_git_repo(repo: Path) -> None:
    """Raise GitHistoryError unless repo is inside a git work tree."""
    out = _run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if out.strip() != "true":
        raise GitHistoryError(f"'{repo}' is not inside a git work tree")


def is_remote_git_url(value: str) -> bool:
    return bool(re.match(r"^https?://", value.strip(), re.IGNORECASE))


def clone_remote_git_repo(url: str, dest: Path, *, max_commits: int = DEFAULT_MAX_COMMITS) -> Path:
    """Shallow-clone a remote http(s) Git repository into dest without checking out files."""
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise GitHistoryError(f"invalid git URL: {url!r}")
    if parsed.username or parsed.password:
        raise GitHistoryError("git URL must not contain credentials")
    if any(ch.isspace() for ch in cleaned):
        raise GitHistoryError("git URL must not contain whitespace")

    depth = max(1, min(int(max_commits), 10000))
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "clone", "--no-checkout", "--quiet", f"--depth={depth}", "--", cleaned, str(dest)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=120.0,
            env=env,
        )
    except FileNotFoundError as exc:
        raise GitHistoryError("git executable not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitHistoryError("git clone timed out") from exc
    if proc.returncode != 0:
        raise GitHistoryError(f"git clone failed: {proc.stderr.strip()[:240]}")
    return dest


def list_commits(repo: Path, max_commits: int) -> list[str]:
    """Return commit SHAs reachable from HEAD, newest first, bounded."""
    out = _run_git(repo, ["rev-list", f"--max-count={max_commits}", "HEAD"])
    return [line.strip() for line in out.splitlines() if line.strip()]


def iter_added_lines(repo: Path, sha: str) -> Iterator[tuple[str, str]]:
    """Yield (file_path, added_line) for every added line in a commit patch."""
    patch = _run_git(repo, ["show", "--format=", "--no-color", "--patch", sha])
    current_path: str | None = None
    count = 0
    for line in patch.splitlines():
        header = _DIFF_GIT_RE.match(line)
        if header:
            current_path = header.group(2)
            continue
        if line.startswith("+++"):
            continue
        if line.startswith("+") and current_path:
            yield current_path, line[1:]
            count += 1
            if count >= _MAX_ADDED_LINES_PER_COMMIT:
                return


def scan_git_history(
    repo: Path,
    rules: list[SecretRule],
    *,
    max_commits: int = DEFAULT_MAX_COMMITS,
) -> dict[str, Any]:
    """Scan git history for secrets. Returns a JSON-serializable report dict.

    The report contains ONLY redacted evidence. Raw secrets exist in memory
    transiently inside collect_rule_matches and are masked via the same
    two-pass discipline as the web-surface engine.
    """
    repo = normalize_repo_path(repo).resolve()
    verify_git_repo(repo)
    commits = list_commits(repo, max_commits)

    # keyed by (rule_id, path, secret sha256) -> finding accumulator
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    mask_set: set[str] = set()
    raw_lines: dict[tuple[str, str, str], list[str]] = {}
    rules_evaluated = 0
    commits_with_matches = 0

    for sha in commits:
        # Group added lines per file so multi-line patterns keep their context.
        per_file: dict[str, list[str]] = {}
        for path, added in iter_added_lines(repo, sha):
            per_file.setdefault(path, []).append(added)
        commit_matched = False
        for path, lines in per_file.items():
            text = "\n".join(lines)
            text_lower = text.lower()
            for rule in rules:
                if not rule_applies_to_path(rule, path):
                    continue
                if rule.keywords and not any(k.lower() in text_lower for k in rule.keywords):
                    continue
                rules_evaluated += 1
                for m in collect_rule_matches(rule, text):
                    key = (rule.id, path, m["sha256"])
                    mask_set.add(m["_raw"])
                    raw_lines.setdefault(key, []).append(m["line_redacted"])
                    entry = found.setdefault(
                        key,
                        {
                            "rule_id": rule.id,
                            "description": rule.description,
                            "severity": rule.severity,
                            "confidence": rule.confidence,
                            "references": list(rule.references),
                            "path": path,
                            "preview": m["preview"],
                            "sha256": m["sha256"],
                            "length": m["length"],
                            "entropy": m["entropy"],
                            "commits": [],
                        },
                    )
                    if sha not in entry["commits"]:
                        entry["commits"].append(sha)
                    commit_matched = True
        if commit_matched:
            commits_with_matches += 1

    # Pass 2: mask every known secret on each evidence line, then attach.
    findings: list[dict[str, Any]] = []
    for key, entry in found.items():
        lines = raw_lines.get(key, [])
        entry["line_redacted"] = redact_line_multi(lines[0], mask_set) if lines else "[REDACTED]"
        entry["commits"].sort()
        findings.append(entry)

    findings.sort(key=lambda f: (f["rule_id"], f["path"], f["sha256"]))

    return {
        "mode": "git_history",
        "repo": str(repo),
        "commits_scanned": len(commits),
        "commits_with_matches": commits_with_matches,
        "rules_loaded": len(rules),
        "rule_evaluations": rules_evaluated,
        "findings": findings,
    }
