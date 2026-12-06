"""Standing phase regression gate for Itadori / Security Challenger.

Enforces the standing rule before ANY future phase is declared complete:
  1. Run the FULL backend test suite (never a targeted subset).
  2. Run a live benchmark against all current Docker benchmark targets
     (crapi, dvwa, juiceshop, vampi), reporting discovered-URL counts,
     confirmed-finding counts, and precision against bench/benchmark_baseline.json.

If ANY target metric drops without an explicit stated reason
(--allow-drop-reason target:metric=reason), the gate fails (exit code 1).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any, Callable


_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_BASELINE = _REPO_ROOT / "bench" / "benchmark_baseline.json"
_DEFAULT_TEMPLATE = _REPO_ROOT / "bench" / "benchmark_template.yaml"


@dataclass
class TargetEvaluation:
    name: str
    docker_port: int
    baseline_urls: int
    discovered_urls: int
    baseline_confirmed: int
    confirmed_count: int
    baseline_precision: float
    precision: float
    false_positives: int
    new_findings: list[str] = field(default_factory=list)
    regressions: list[str] = field(default_factory=list)
    waived_drops: list[str] = field(default_factory=list)
    passed: bool = True
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_baseline(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _finding_sig(item: dict[str, Any]) -> str:
    check = str(item.get("check") or "").strip()
    rule_id = str(item.get("rule_id") or "").strip()
    return f"{check}/{rule_id}" if rule_id else check


def evaluate_target_metrics(
    name: str,
    baseline_target: dict[str, Any],
    current_metrics: dict[str, Any],
    *,
    allow_drop_reasons: dict[str, str] | None = None,
) -> TargetEvaluation:
    """Compare one benchmark target's live metrics against the previous sprint baseline."""
    reasons = allow_drop_reasons or {}
    base_urls = int(baseline_target.get("discovered_urls", 0))
    base_confirmed = int(baseline_target.get("confirmed_findings", 0))
    base_precision = float(baseline_target.get("precision", 1.0))
    port = int(baseline_target.get("docker_port", current_metrics.get("docker_port", 0)))

    cur_urls = int(current_metrics.get("distinct_urls_scanned", 0))
    confirmed_items = list(current_metrics.get("confirmed_findings") or [])
    cur_confirmed = len(confirmed_items)

    # Count false positives from explicit overrides or known catch-all negative paths.
    fp_substrings = [
        s.lower() for s in (baseline_target.get("known_fp_path_substrings") or []) if s
    ]
    matched_fp = 0
    for f in confirmed_items:
        target_url = str(f.get("target_url") or "").lower()
        if any(sub in target_url for sub in fp_substrings) or bool(f.get("false_positive")):
            matched_fp += 1
    explicit_fp = int(current_metrics.get("false_positives", 0))
    fp_count = max(matched_fp, explicit_fp)

    if cur_confirmed > 0:
        precision = round(max(0, cur_confirmed - fp_count) / cur_confirmed, 4)
    else:
        precision = 1.0 if fp_count == 0 else 0.0

    baseline_sigs = set(baseline_target.get("baseline_signatures") or [])
    new_findings: list[str] = []
    for f in confirmed_items:
        sig = _finding_sig(f)
        if sig and sig not in baseline_sigs and sig not in new_findings:
            new_findings.append(sig)

    regressions: list[str] = []
    waived_drops: list[str] = []

    checks = [
        ("discovered_urls", cur_urls, base_urls),
        ("confirmed_findings", cur_confirmed, base_confirmed),
        ("precision", precision, base_precision),
    ]
    for metric_key, cur_val, base_val in checks:
        if cur_val < base_val:
            reason_key = f"{name}:{metric_key}"
            stated = (reasons.get(reason_key) or "").strip()
            if stated:
                waived_drops.append(f"{reason_key}: {stated}")
            else:
                regressions.append(
                    f"{metric_key} dropped from {base_val} to {cur_val} without an explicit stated reason"
                )

    return TargetEvaluation(
        name=name,
        docker_port=port,
        baseline_urls=base_urls,
        discovered_urls=cur_urls,
        baseline_confirmed=base_confirmed,
        confirmed_count=cur_confirmed,
        baseline_precision=base_precision,
        precision=precision,
        false_positives=fp_count,
        new_findings=new_findings,
        regressions=regressions,
        waived_drops=waived_drops,
        passed=not regressions,
    )


def run_full_test_suite(python_exe: Path, repo_root: Path) -> tuple[bool, str]:
    """Execute the FULL backend pytest suite (never a targeted subset)."""
    cmd = [str(python_exe), "-m", "pytest", "-q"]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    output_lines = [
        ln.strip()
        for ln in f"{proc.stdout}\n{proc.stderr}".splitlines()
        if ln.strip()
    ]
    tail = output_lines[-1] if output_lines else f"pytest exited {proc.returncode}"
    return proc.returncode == 0, tail


def _check_tcp_port(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_live_target(
    name: str,
    port: int,
    out_dir: Path,
    *,
    template_path: Path = _DEFAULT_TEMPLATE,
    python_exe: Path | None = None,
    repo_root: Path = _REPO_ROOT,
) -> dict[str, Any]:
    """Run scripts/bench_runner.py against one live Docker HTTP target."""
    if not _check_tcp_port("127.0.0.1", port):
        raise RuntimeError(
            f"Docker target '{name}' is not reachable on 127.0.0.1:{port}. "
            "Start all benchmark containers before running the phase gate."
        )
    py = str(python_exe or Path(sys.executable))
    target_out = out_dir / name
    target_out.mkdir(parents=True, exist_ok=True)
    cmd = [
        py,
        str(repo_root / "scripts" / "bench_runner.py"),
        "--name",
        name,
        "--port",
        str(port),
        "--out-dir",
        str(target_out),
        "--config-template",
        str(template_path),
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"bench_runner.py failed for '{name}' (exit {proc.returncode}): {proc.stderr[-400:]}"
        )
    metrics_path = target_out / "bench_metrics.json"
    if not metrics_path.exists():
        raise RuntimeError(f"Missing {metrics_path} after running benchmark for '{name}'")
    return json.loads(metrics_path.read_text(encoding="utf-8"))


def _render_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        f"# Phase Gate Report ({report['timestamp']})",
        "",
        f"- **Baseline Sprint:** `{report['baseline_sprint']}`",
        f"- **Full Backend Test Suite:** `{'PASS' if report['tests_passed'] else 'FAIL'}` — {report['tests_summary']}",
        f"- **Overall Gate Verdict:** `{'PASS' if report['passed'] else 'FAIL'}`",
        "",
        "| Target | URLs (Prev -> Cur) | Confirmed (Prev -> Cur) | Precision (Prev -> Cur) | Status | Notes |",
        "|---|---|---|---|---|---|",
    ]
    for name, item in report["targets"].items():
        if item.get("error"):
            lines.append(
                f"| `{name}` | `{item['baseline_urls']} -> ERR` | `{item['baseline_confirmed']} -> ERR` | "
                f"`{item['baseline_precision']:.2f} -> ERR` | `FAIL` | {item['error']} |"
            )
            continue
        notes = "; ".join([*item.get("regressions", []), *item.get("waived_drops", [])]) or (
            f"new: {', '.join(item['new_findings'])}" if item.get("new_findings") else "ok"
        )
        status = "PASS" if item["passed"] else "FAIL"
        lines.append(
            f"| `{name}` | `{item['baseline_urls']} -> {item['discovered_urls']}` | "
            f"`{item['baseline_confirmed']} -> {item['confirmed_count']}` | "
            f"`{item['baseline_precision']:.2f} -> {item['precision']:.2f}` | `{status}` | {notes} |"
        )
    return "\n".join(lines) + "\n"


def run_phase_gate(
    *,
    baseline_path: Path = _DEFAULT_BASELINE,
    out_dir: Path,
    template_path: Path = _DEFAULT_TEMPLATE,
    python_exe: Path | None = None,
    repo_root: Path = _REPO_ROOT,
    allow_drop_reasons: dict[str, str] | None = None,
    test_runner: Callable[[], tuple[bool, str]] | None = None,
    target_runner: Callable[[str, int, Path], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run full backend tests and all live Docker benchmark targets, enforcing zero unstated drops."""
    baseline = load_baseline(baseline_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    py = python_exe or Path(sys.executable)

    if test_runner is not None:
        tests_passed, tests_summary = test_runner()
    else:
        tests_passed, tests_summary = run_full_test_suite(py, repo_root)

    run_target = target_runner or (
        lambda name, port, d: run_live_target(
            name, port, d, template_path=template_path, python_exe=py, repo_root=repo_root
        )
    )

    target_results: dict[str, dict[str, Any]] = {}
    all_targets_passed = True

    for name, b_target in (baseline.get("targets") or {}).items():
        port = int(b_target.get("docker_port", 0))
        try:
            metrics = run_target(name, port, out_dir)
            eval_res = evaluate_target_metrics(
                name,
                b_target,
                metrics,
                allow_drop_reasons=allow_drop_reasons,
            )
            target_results[name] = eval_res.to_dict()
            if not eval_res.passed:
                all_targets_passed = False
        except Exception as exc:
            all_targets_passed = False
            target_results[name] = TargetEvaluation(
                name=name,
                docker_port=port,
                baseline_urls=int(b_target.get("discovered_urls", 0)),
                discovered_urls=0,
                baseline_confirmed=int(b_target.get("confirmed_findings", 0)),
                confirmed_count=0,
                baseline_precision=float(b_target.get("precision", 1.0)),
                precision=0.0,
                false_positives=0,
                regressions=[str(exc)],
                passed=False,
                error=str(exc),
            ).to_dict()

    overall_passed = bool(tests_passed and all_targets_passed and target_results)
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "baseline_sprint": baseline.get("baseline_sprint", "unknown"),
        "tests_passed": bool(tests_passed),
        "tests_summary": tests_summary,
        "targets": target_results,
        "passed": overall_passed,
    }
    (out_dir / "gate_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = _render_markdown_summary(report)
    (out_dir / "gate_report.md").write_text(md, encoding="utf-8")
    return report


def _parse_drop_reasons(items: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ValueError(f"Expected target:metric=reason, got {raw!r}")
        key, reason = raw.split("=", 1)
        parsed[key.strip()] = reason.strip()
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standing regression gate: full pytest suite + live 4-target Docker benchmark."
    )
    parser.add_argument("--baseline", type=Path, default=_DEFAULT_BASELINE)
    parser.add_argument("--template", type=Path, default=_DEFAULT_TEMPLATE)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=_REPO_ROOT / "bench" / "latest_gate",
    )
    parser.add_argument(
        "--allow-drop-reason",
        action="append",
        default=[],
        help="Explicit waiver formatted as '<target>:<metric>=<reason>' (e.g. juiceshop:confirmed_findings=removed FP).",
    )
    args = parser.parse_args(argv)

    reasons = _parse_drop_reasons(args.allow_drop_reason)
    report = run_phase_gate(
        baseline_path=args.baseline,
        out_dir=args.out_dir,
        template_path=args.template,
        allow_drop_reasons=reasons,
    )
    print(_render_markdown_summary(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
