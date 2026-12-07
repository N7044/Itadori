"""Phase 1 tests for scripts/phase_gate.py standing regression gate."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import yaml

from challenger.config import AppConfig


def _sample_baseline() -> dict:
    return {
        "baseline_sprint": "sprint2_p4",
        "targets": {
            "crapi": {
                "docker_port": 8888,
                "discovered_urls": 1,
                "confirmed_findings": 7,
                "precision": 1.0,
                "baseline_signatures": ["headers/content_security_policy"],
                "known_fp_path_substrings": ["#/administration"],
            },
            "dvwa": {
                "docker_port": 8081,
                "discovered_urls": 2,
                "confirmed_findings": 11,
                "precision": 1.0,
                "baseline_signatures": ["cookies/cookie_secure"],
                "known_fp_path_substrings": [],
            },
            "juiceshop": {
                "docker_port": 3000,
                "discovered_urls": 7,
                "confirmed_findings": 8,
                "precision": 1.0,
                "baseline_signatures": ["cors/cors_preflight"],
                "known_fp_path_substrings": ["#/administration"],
            },
            "vampi": {
                "docker_port": 5000,
                "discovered_urls": 1,
                "confirmed_findings": 9,
                "precision": 1.0,
                "baseline_signatures": ["rule_engine/werkzeug-console-exposure"],
                "known_fp_path_substrings": [],
            },
        },
    }


def _sample_metrics(name: str, urls: int, confirmed_count: int, *, fp_path: str | None = None, explicit_fp: int = 0) -> dict:
    findings = [
        {
            "check": "headers",
            "rule_id": f"rule_{i}",
            "severity": "low",
            "confidence": "high",
            "target_url": fp_path if (fp_path and i == 0) else "https://localhost:3000/",
        }
        for i in range(confirmed_count)
    ]
    payload: dict = {
        "name": name,
        "distinct_urls_scanned": urls,
        "confirmed_findings": findings,
    }
    if explicit_fp:
        payload["false_positives"] = explicit_fp
    return payload


def test_benchmark_baseline_and_template_files_are_valid():
    root = Path(__file__).resolve().parent.parent
    baseline_path = root / "bench" / "benchmark_baseline.json"
    template_path = root / "bench" / "benchmark_template.yaml"
    assert baseline_path.exists()
    assert template_path.exists()

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert set(baseline["targets"].keys()) == {"crapi", "dvwa", "juiceshop", "vampi"}
    cfg = AppConfig.model_validate(yaml.safe_load(template_path.read_text(encoding="utf-8")))
    assert cfg.crawler.headless is True
    assert cfg.verification.timing_reverify_enabled is True


def test_evaluate_target_metrics_passes_on_parity_or_improvement():
    from scripts.phase_gate import evaluate_target_metrics

    baseline = _sample_baseline()["targets"]["juiceshop"]
    cur = _sample_metrics("juiceshop", urls=14, confirmed_count=10)
    res = evaluate_target_metrics("juiceshop", baseline, cur)

    assert res.passed is True
    assert res.discovered_urls == 14
    assert res.confirmed_count == 10
    assert res.precision == 1.0
    assert res.regressions == []


def test_evaluate_target_metrics_blocks_url_or_finding_or_precision_drop():
    from scripts.phase_gate import evaluate_target_metrics

    baseline = _sample_baseline()["targets"]["juiceshop"]

    drop_urls = evaluate_target_metrics(
        "juiceshop", baseline, _sample_metrics("juiceshop", urls=1, confirmed_count=8)
    )
    assert drop_urls.passed is False
    assert any("discovered_urls" in r for r in drop_urls.regressions)

    drop_findings = evaluate_target_metrics(
        "juiceshop", baseline, _sample_metrics("juiceshop", urls=7, confirmed_count=6)
    )
    assert drop_findings.passed is False
    assert any("confirmed_findings" in r for r in drop_findings.regressions)

    drop_precision = evaluate_target_metrics(
        "juiceshop",
        baseline,
        _sample_metrics("juiceshop", urls=7, confirmed_count=8, fp_path="https://localhost:3000/#/administration"),
    )
    assert drop_precision.passed is False
    assert drop_precision.precision < 1.0
    assert any("precision" in r for r in drop_precision.regressions)


def test_evaluate_target_metrics_allows_drop_only_with_explicit_stated_reason():
    from scripts.phase_gate import evaluate_target_metrics

    baseline = _sample_baseline()["targets"]["juiceshop"]
    cur = _sample_metrics("juiceshop", urls=6, confirmed_count=8)

    # Unmatched key still fails
    blocked = evaluate_target_metrics(
        "juiceshop",
        baseline,
        cur,
        allow_drop_reasons={"juiceshop:confirmed_findings": "other reason"},
    )
    assert blocked.passed is False

    # Matching explicit reason passes and records waiver
    waived = evaluate_target_metrics(
        "juiceshop",
        baseline,
        cur,
        allow_drop_reasons={"juiceshop:discovered_urls": "Removed duplicate noise route"},
    )
    assert waived.passed is True
    assert waived.waived_drops == [
        "juiceshop:discovered_urls: Removed duplicate noise route"
    ]


def test_run_full_test_suite_invokes_unfiltered_pytest(monkeypatch, tmp_path):
    from scripts.phase_gate import run_full_test_suite

    seen_cmds: list[list[str]] = []

    class _Proc:
        returncode = 0
        stdout = "1200 passed in 40.0s"
        stderr = ""

    def _fake_run(cmd, cwd=None, capture_output=False, text=False, check=False):
        seen_cmds.append(list(cmd))
        return _Proc()

    monkeypatch.setattr("scripts.phase_gate.subprocess.run", _fake_run)
    ok, summary = run_full_test_suite(Path(sys.executable), tmp_path)

    assert ok is True
    assert len(seen_cmds) == 1
    assert seen_cmds[0][:3] == [sys.executable, "-m", "pytest"]
    # Must NOT pass -k or a targeted test path subset
    assert "-k" not in seen_cmds[0]
    assert not any(arg.startswith("tests/") for arg in seen_cmds[0])
    assert "1200 passed" in summary


def test_run_phase_gate_requires_both_full_tests_and_all_docker_targets(tmp_path):
    from scripts.phase_gate import run_phase_gate

    baseline = _sample_baseline()
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps(baseline), encoding="utf-8")

    # 1. Fail when full test suite fails
    res_fail_tests = run_phase_gate(
        baseline_path=baseline_file,
        out_dir=tmp_path / "out1",
        test_runner=lambda: (False, "2 failed"),
        target_runner=lambda name, port, out: _sample_metrics(name, 10, 12),
    )
    assert res_fail_tests["passed"] is False
    assert res_fail_tests["tests_passed"] is False

    # 2. Fail when any Docker benchmark target fails / is unreachable
    def _flaky_target(name: str, port: int, out: Path) -> dict:
        if name == "vampi":
            raise RuntimeError("Docker target vampi (127.0.0.1:5000) unreachable")
        t = baseline["targets"][name]
        return _sample_metrics(name, t["discovered_urls"], t["confirmed_findings"])

    res_fail_docker = run_phase_gate(
        baseline_path=baseline_file,
        out_dir=tmp_path / "out2",
        test_runner=lambda: (True, "1200 passed"),
        target_runner=_flaky_target,
    )
    assert res_fail_docker["passed"] is False
    assert "vampi" in res_fail_docker["targets"]
    assert res_fail_docker["targets"]["vampi"]["passed"] is False

    # 3. Pass only when full suite passes AND all 4 Docker targets run without unreasoned drops
    seen_targets: list[str] = []

    def _ok_target(name: str, port: int, out: Path) -> dict:
        seen_targets.append(name)
        t = baseline["targets"][name]
        return _sample_metrics(name, t["discovered_urls"], t["confirmed_findings"])

    res_pass = run_phase_gate(
        baseline_path=baseline_file,
        out_dir=tmp_path / "out3",
        test_runner=lambda: (True, "1200 passed"),
        target_runner=_ok_target,
    )
    assert res_pass["passed"] is True
    assert set(seen_targets) == {"crapi", "dvwa", "juiceshop", "vampi"}
    assert (tmp_path / "out3" / "gate_report.json").exists()


def test_bench_runner_does_not_override_global_ssl_cert_file(monkeypatch, tmp_path):
    """bench_runner must keep the test CA scoped to PinnedTransport so outbound NVD/KEV calls work."""
    import os
    from scripts import bench_runner

    monkeypatch.setenv("SSL_CERT_FILE", "/sentinel/system/cacert.pem")
    seen_env: list[str | None] = []

    def _fake_run_scan(cfg, *, transport=None):
        seen_env.append(os.environ.get("SSL_CERT_FILE"))
        # Simulate local CA on transport while global env remains untouched
        assert transport is not None and transport.ssl_context_factory is not None
        from challenger.report import ScanReport
        return ScanReport(
            run_id="bench-ssl-check",
            tool_version="0.1.0",
            started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:01+00:00",
            config_summary={},
            targets_scanned=list(cfg.targets),
            unsupported_checks=[],
            policy_blocks=[],
            kill_chain={},
            findings=[],
            observations=[],
            audit_events=[],
            limitations=[],
        )

    class _DummyBridge:
        def __init__(self, *args, **kwargs):
            self.port = 54321

        def close(self):
            pass

    monkeypatch.setattr(bench_runner, "_LocalTLSBridge", _DummyBridge)
    monkeypatch.setattr(bench_runner, "run_scan", _fake_run_scan)

    tpl = Path(__file__).resolve().parent.parent / "bench" / "benchmark_template.yaml"
    rc = bench_runner.main([
        "--name", "ssl-check",
        "--port", "8080",
        "--out-dir", str(tmp_path / "out"),
        "--config-template", str(tpl),
    ])
    assert rc == 0
    assert seen_env == ["/sentinel/system/cacert.pem"]
    assert os.environ.get("SSL_CERT_FILE") == "/sentinel/system/cacert.pem"
