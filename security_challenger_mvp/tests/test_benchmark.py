from pathlib import Path
import pytest
from typer.testing import CliRunner

from challenger.benchmark import (
    BENCHMARK_LABEL,
    BenchmarkCase,
    EXPECTED_CASES,
    run_benchmark,
)
from challenger.cli import app

runner = CliRunner()


def test_benchmark_runs_under_60_seconds_and_all_match(tmp_path: Path):
    res = run_benchmark(output_dir=tmp_path)
    assert res["all_matched"] is True
    assert res["runtime_seconds"] < 60.0
    assert len(res["cases"]) == 79
    assert res["overall_metrics"]["failed_cases"] == 0
    assert BENCHMARK_LABEL in res["label"]

    json_path = Path(res["json_path"])
    assert json_path.exists()
    assert json_path.stat().st_size > 0


def test_benchmark_injected_wrong_expectation_fails(tmp_path: Path):
    # Inject a deliberately wrong expected status for headers_csp_present (expect confirmed instead of rejected)
    tampered_cases = []
    for c in EXPECTED_CASES:
        if c.name == "headers_csp_present":
            tampered_cases.append(
                BenchmarkCase(
                    name=c.name,
                    check=c.check,
                    rule=c.rule,
                    variant=c.variant,
                    expected_status="confirmed",  # Wrong expectation!
                    expected_reason_code=c.expected_reason_code,
                    description=c.description,
                )
            )
        else:
            tampered_cases.append(c)

    res = run_benchmark(output_dir=tmp_path, cases_table=tampered_cases)
    assert res["all_matched"] is False
    assert res["overall_metrics"]["failed_cases"] == 1

    # Verify failed case is listed first
    assert res["cases"][0]["name"] == "headers_csp_present"
    assert res["cases"][0]["matched"] is False


def test_benchmark_cli_command_exit_codes(tmp_path: Path):
    # Test successful benchmark CLI run exits 0
    result = runner.invoke(app, ["benchmark", "--output-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "BENCHMARK" in result.output
    assert BENCHMARK_LABEL in result.output
    assert "Benchmark Result: PASSED" in result.output
