"""Scoring harness for head-to-head comparison.

Normalizes scanner findings to (target, check, found yes/no/inconclusive/error),
evaluates against compare/expected.json, and computes:
- TP, FP, FN, TN, Inconclusive, Error/Unsupported
- Precision, Recall ("undefined" if denominator is zero)
- Runtime
- Evidence presence per finding
"""

import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_PATH = REPO_ROOT / "compare" / "expected.json"
OURS_SUMMARY_PATH = REPO_ROOT / "compare" / "results" / "ours" / "summary.json"
SUKUNA_LOG_PATH = REPO_ROOT / "compare" / "results" / "sukuna" / "error.log"
SCORES_OUTPUT_PATH = REPO_ROOT / "compare" / "scores.json"

CHECKS = ["headers", "cookies", "cors", "tls_certificate", "open_redirect"]


def load_expected() -> dict:
    with open(EXPECTED_PATH, "r", encoding="utf-8") as f:
        return json.load(f)["targets"]


def evaluate_ours(expected: dict) -> tuple[dict, dict]:
    with open(OURS_SUMMARY_PATH, "r", encoding="utf-8") as f:
        ours_data = json.load(f)

    target_results = ours_data["target_results"]
    total_runtime = ours_data.get("total_runtime_seconds", 0.0)

    eval_table = []
    tp, fp, fn, tn, inc, err = 0, 0, 0, 0, 0, 0
    evidence_counts = {"with_evidence": 0, "total_findings": 0}

    for target, check_map in expected.items():
        t_data = target_results.get(target)
        t_findings = t_data.get("findings", []) if t_data else []

        for check, exp in check_map.items():
            expected_outcome = exp["expected"]
            if expected_outcome in ("not_compared", "not testable (TLS failure)", "not_testable"):
                eval_table.append({
                    "target": target,
                    "check": check,
                    "expected": expected_outcome,
                    "actual": "not_testable" if "not testable" in expected_outcome else "not_compared",
                    "outcome": "SKIPPED",
                    "reason": exp["reason"],
                })
                continue

            # Find findings for this check on this target
            matching = [f for f in t_findings if f["check"] == check]
            has_error = any(f["status"] == "error" for f in matching)
            has_confirmed = any(f["status"] == "confirmed" for f in matching)
            has_inconclusive = any(f["status"] == "inconclusive" for f in matching)

            for f in matching:
                evidence_counts["total_findings"] += 1
                if f.get("has_evidence"):
                    evidence_counts["with_evidence"] += 1

            if has_error:
                actual = "error"
                outcome = "ERROR"
                err += 1
            elif has_confirmed:
                actual = "yes"
                if expected_outcome == "vulnerable":
                    outcome = "TP"
                    tp += 1
                else:
                    outcome = "FP"
                    fp += 1
            elif has_inconclusive:
                actual = "inconclusive"
                outcome = "INCONCLUSIVE"
                inc += 1
            else:
                # All rejected or no findings -> not found
                actual = "no"
                if expected_outcome == "not_vulnerable":
                    outcome = "TN"
                    tn += 1
                else:
                    outcome = "FN"
                    fn += 1

            eval_table.append({
                "target": target,
                "check": check,
                "expected": expected_outcome,
                "actual": actual,
                "outcome": outcome,
                "reason": exp["reason"],
            })

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else "undefined"
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else "undefined"
    evidence_rate = (
        f"{round((evidence_counts['with_evidence'] / evidence_counts['total_findings']) * 100, 1)}%"
        if evidence_counts["total_findings"] > 0
        else "N/A"
    )

    metrics = {
        "status": "completed",
        "runtime_seconds": total_runtime,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "inconclusive": inc,
        "error_unsupported": err,
        "precision": precision,
        "recall": recall,
        "findings_with_evidence": f"{evidence_counts['with_evidence']}/{evidence_counts['total_findings']} ({evidence_rate})",
        "eval_table": eval_table,
    }
    return metrics, ours_data


def evaluate_sukuna(expected: dict) -> dict:
    error_content = ""
    if SUKUNA_LOG_PATH.exists():
        error_content = SUKUNA_LOG_PATH.read_text(encoding="utf-8").strip()

    eval_table = []
    total_evaluable = 0
    for target, check_map in expected.items():
        for check, exp in check_map.items():
            if exp["expected"] in ("not_compared", "not testable (TLS failure)", "not_testable"):
                continue
            total_evaluable += 1
            eval_table.append({
                "target": target,
                "check": check,
                "expected": exp["expected"],
                "actual": "not run",
                "outcome": "NOT_RUN",
                "reason": "Sukuna was not run (repository missing/clone error: HTTP 404).",
            })

    return {
        "status": "not run",
        "runtime_seconds": 0.0,
        "error_reason": error_content or "Repository not found at https://github.com/OpenScanAI/Sukuna (fatal: repository 'https://github.com/OpenScanAI/Sukuna/' not found)",
        "tp": "not run",
        "fp": "not run",
        "fn": "not run",
        "tn": "not run",
        "inconclusive": "not run",
        "error_unsupported": "not run",
        "precision": "not run",
        "recall": "not run",
        "findings_with_evidence": "not run (clone error: repository not found)",
        "eval_table": eval_table,
    }


def main():
    expected = load_expected()
    ours_metrics, _ = evaluate_ours(expected)
    sukuna_metrics = evaluate_sukuna(expected)

    scores = {
        "label": "Small controlled comparison on locally built targets. Not evidence of real-world accuracy.",
        "tools": {
            "security_challenger": {
                "version": "0.1.0",
                "metrics": ours_metrics,
            },
            "sukuna": {
                "version": "could not run",
                "commit": "UNAVAILABLE",
                "metrics": sukuna_metrics,
            },
        },
    }

    SCORES_OUTPUT_PATH.write_text(json.dumps(scores, indent=2), encoding="utf-8")
    print(f"Scores written to: {SCORES_OUTPUT_PATH}\n")

    print("=" * 86)
    print(" HEAD-TO-HEAD COMPARISON MATRIX")
    print("=" * 86)
    print(f"{'Metric':<28} {'Security Challenger (Ours)':<30} {'Sukuna':<26}")
    print("-" * 86)
    print(f"{'Status':<28} {ours_metrics['status']:<30} {sukuna_metrics['status']:<26}")
    rt_str = f"{ours_metrics['runtime_seconds']:.3f}s"
    print(f"{'Runtime':<28} {rt_str:<30} {'N/A':<26}")
    print(f"{'True Positives (TP)':<28} {str(ours_metrics['tp']):<30} {str(sukuna_metrics['tp']):<26}")
    print(f"{'False Positives (FP)':<28} {str(ours_metrics['fp']):<30} {str(sukuna_metrics['fp']):<26}")
    print(f"{'False Negatives (FN)':<28} {str(ours_metrics['fn']):<30} {str(sukuna_metrics['fn']):<26}")
    print(f"{'True Negatives (TN)':<28} {str(ours_metrics['tn']):<30} {str(sukuna_metrics['tn']):<26}")
    print(f"{'Inconclusive':<28} {str(ours_metrics['inconclusive']):<30} {str(sukuna_metrics['inconclusive']):<26}")
    print(f"{'Errors / Unsupported':<28} {str(ours_metrics['error_unsupported']):<30} {str(sukuna_metrics['error_unsupported']):<26}")
    print(f"{'Precision':<28} {str(ours_metrics['precision']):<30} {str(sukuna_metrics['precision']):<26}")
    print(f"{'Recall':<28} {str(ours_metrics['recall']):<30} {str(sukuna_metrics['recall']):<26}")
    print(f"{'Evidence per Finding':<28} {str(ours_metrics['findings_with_evidence']):<30} {str(sukuna_metrics['findings_with_evidence']):<26}")
    print("=" * 86)


if __name__ == "__main__":
    main()
