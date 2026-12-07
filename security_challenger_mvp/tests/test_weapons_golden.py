"""Phase 0 golden characterization tests across the 9 non-DAST weapons.

Captures baseline findings (rule ids, kinds, severities, confidences, statuses,
counts, normalized relative files) before any Phase 1/2 refactoring or merges.

Safety invariant: no analyzed sample binary is ever executed natively.
  - `emu-scan` runs inside Qiling/Unicorn CPU emulation on a static ELF64.
  - `runtime-scan` live execution (`run_runtime_scan`) spawns/attaches to a live
    process via Frida and would execute the sample, so Phase 0 fixtures only its
    offline lens/report stage (`runtime_events.json` -> `build_report`).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from challenger.apkscan import run_apk_scan
from challenger.deepscan import run_deep_scan
from challenger.desktopscan import run_desktop_scan
from challenger.emuscan import run_emu_scan
from challenger.ipascan import run_ipa_scan
from challenger.reposcan import run_repo_scan
from challenger.revscan import run_rev_scan
from challenger.runtimescan import Event, build_report as runtime_build_report
from challenger.secrets.githistory import scan_git_history
from challenger.secrets.model import builtin_secret_rules_directory, load_secret_rules

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"
GOLDEN = FIXTURES / "golden"


def _norm_path(val: str | None, *, strip_prefixes: tuple[str, ...] = ()) -> str:
    if not val:
        return ""
    s = str(val).replace("\\", "/")
    for p in strip_prefixes:
        p_norm = str(p).replace("\\", "/").rstrip("/")
        if s.startswith(p_norm + "/"):
            s = s[len(p_norm) + 1:]
        elif s == p_norm:
            s = Path(p_norm).name
    if "tests/fixtures/weapons/" in s:
        s = s.split("tests/fixtures/weapons/", 1)[1]
    return s


def _normalize_report(report: dict, *, strip_prefixes: tuple[str, ...] = ()) -> dict:
    findings = []
    for f in report.get("findings", []):
        item = {
            "rule": f.get("rule") or f.get("rule_id") or "",
            "kind": f.get("kind") or "",
            "severity": f.get("severity") or "",
            "confidence": f.get("confidence") or "",
            "status": f.get("status") or "candidate",
            "file": _norm_path(f.get("file") or f.get("path"), strip_prefixes=strip_prefixes),
            "line": f.get("line", 0),
        }
        if "cwe" in f:
            item["cwe"] = f["cwe"]
        findings.append(item)
    findings.sort(key=lambda x: (x["rule"], x["kind"], x["severity"], x["file"], x["line"]))
    out = {
        "tool": report.get("tool") or "",
        "counts_by_severity": report.get("counts_by_severity", {}),
        "findings": findings,
        "finding_count": len(findings),
    }
    if "counts_by_kind" in report:
        out["counts_by_kind"] = report["counts_by_kind"]
    if "commits_scanned" in report:
        out["commits_scanned"] = report["commits_scanned"]
    return out


def _assert_matches_golden(actual: dict, golden_name: str) -> None:
    expected = json.loads((GOLDEN / f"{golden_name}.json").read_text(encoding="utf-8"))
    assert actual == expected


def test_golden_repo_scan():
    target = FIXTURES / "repo"
    rep = run_repo_scan(str(target.resolve()), intel=False)
    actual = _normalize_report(rep, strip_prefixes=(str(target.resolve()), str(target)))
    _assert_matches_golden(actual, "repo_scan")


def test_golden_git_scan(tmp_path: Path):
    cloned = tmp_path / "cloned"
    proc = subprocess.run(
        ["git", "clone", "--quiet", str((FIXTURES / "git_repo.bundle").resolve()), str(cloned)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    rules, _ = load_secret_rules([builtin_secret_rules_directory()])
    rep = scan_git_history(cloned, rules)
    actual = _normalize_report(
        {
            "tool": "challenger-git-scan",
            "commits_scanned": rep["commits_scanned"],
            "counts_by_severity": {
                sev: sum(1 for f in rep["findings"] if f.get("severity") == sev)
                for sev in sorted({f.get("severity", "") for f in rep["findings"]})
            },
            "findings": rep["findings"],
        },
        strip_prefixes=(str(cloned.resolve()), str(cloned)),
    )
    _assert_matches_golden(actual, "git_scan")


def test_golden_apk_scan():
    target = FIXTURES / "sample.apk"
    rep = run_apk_scan(str(target.resolve()))
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "apk_scan")


def test_golden_ipa_scan():
    target = FIXTURES / "sample.ipa"
    rep = run_ipa_scan(str(target.resolve()))
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "ipa_scan")


def test_golden_desktop_scan_pe():
    target = FIXTURES / "sample_win.exe"
    rep = run_desktop_scan(str(target.resolve()))
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "desktop_scan_pe")


def test_golden_desktop_scan_asar():
    target = FIXTURES / "sample_app.asar"
    rep = run_desktop_scan(str(target.resolve()))
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "desktop_scan_asar")


def test_golden_deep_scan():
    target = FIXTURES / "sample_win.exe"
    rep = run_deep_scan(str(target.resolve()))
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "deep_scan")


def test_golden_rev_scan():
    target = FIXTURES / "sample_win.exe"
    rep = run_rev_scan(str(target.resolve()), max_functions=4)
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "rev_scan")


def test_golden_emu_scan():
    target = FIXTURES / "sample_net.elf"
    rep = run_emu_scan(str(target.resolve()), timeout_s=15)
    actual = _normalize_report(rep, strip_prefixes=(str(FIXTURES.resolve()), str(FIXTURES)))
    _assert_matches_golden(actual, "emu_scan")


def test_golden_runtime_scan_lenses():
    raw_events = json.loads((FIXTURES / "runtime_events.json").read_text(encoding="utf-8"))
    events = [Event(kind=e["kind"], data=e["data"]) for e in raw_events]
    rep = runtime_build_report(
        target="synthetic-events",
        session={"mode": "offline_events"},
        events=events,
        duration_s=0.1,
    )
    actual = _normalize_report(rep)
    _assert_matches_golden(actual, "runtime_scan_lenses")
