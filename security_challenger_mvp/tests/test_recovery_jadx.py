"""Tests for Android jadx recovery backend and mobile-scan --recover hook."""

from __future__ import annotations

import sys
from pathlib import Path

from typer.testing import CliRunner

from challenger.apkscan import run_apk_scan
from challenger.cli import app
from challenger.mobilescan import run_mobile_scan
from challenger.recovery.base import BackendStatus, RecoveryLimits, feed_recovered_tree
from challenger.recovery.jadx_backend import probe_jadx, recover_jadx

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"
runner = CliRunner()


def test_jadx_missing_reports_needs_setup(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("shutil.which", lambda _name: None)
    status = probe_jadx()
    assert status.available is False
    assert status.status == "needs_setup"
    assert status.install_hint == "needs setup: install jadx"

    out_dir = tmp_path / "rec_missing"
    manifest = recover_jadx(FIXTURES / "sample.apk", out_dir, RecoveryLimits(), explicit_tool=None)
    assert manifest.backend_status == "needs_setup"
    assert manifest.install_hint == "needs setup: install jadx"
    cov = manifest.to_dict()["coverage"]
    assert cov["complete_enough_for_clean_verdict"] is False
    assert any("needs setup: install jadx" in w for w in cov["coverage_warnings"])


def test_jadx_backend_recovers_java_units_and_proves_delta_over_baseline(monkeypatch, tmp_path: Path):
    # Fake jadx executable (a small python script invoked via sandboxed subprocess)
    stub = tmp_path / "fake_jadx.cmd" if sys.platform == "win32" else tmp_path / "fake_jadx.sh"
    py_script = tmp_path / "fake_jadx.py"
    py_script.write_text(
        """
import sys, pathlib
args = sys.argv[1:]
if "--version" in args:
    print("1.5.0")
    sys.exit(0)
out_dir = pathlib.Path(args[args.index("-d") + 1])
src = out_dir / "sources" / "com" / "example" / "goldendemo"
src.mkdir(parents=True, exist_ok=True)
(src / "ExecHelper.java").write_text(
    "package com.example.goldendemo;\\n"
    "public class ExecHelper {\\n"
    "  public void run(String cmd, java.sql.Statement st) throws Exception {\\n"
    "    Runtime.getRuntime().exec(cmd);\\n"
    "    st.executeQuery(\\"SELECT * FROM t WHERE a=\\" + cmd);\\n"
    "  }\\n"
    "}\\n",
    encoding="utf-8",
)
(src / "PartialService.java").write_text(
    "package com.example.goldendemo;\\n"
    "public class PartialService {\\n"
    "  /* JADX: method processing error */\\n"
    "  void broken() {}\\n"
    "}\\n",
    encoding="utf-8",
)
print("INFO - done")
""",
        encoding="utf-8",
    )
    if sys.platform == "win32":
        stub.write_text(f'@echo off\n"{sys.executable}" "{py_script}" %*\n', encoding="utf-8")
    else:
        stub.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8")
        stub.chmod(0o755)

    out_dir = tmp_path / "jadx_out"
    manifest = recover_jadx(
        FIXTURES / "sample.apk",
        out_dir,
        RecoveryLimits(timeout_s=15.0),
        explicit_tool=stub,
    )
    assert manifest.backend_status == "ready"
    assert manifest.backend_name == "jadx"
    assert "1.5.0" in manifest.backend_version

    units = {u.unit_id: u for u in manifest.units}
    assert units["com.example.goldendemo.ExecHelper"].status == "recovered"
    assert units["com.example.goldendemo.PartialService"].status == "partial"

    rec_findings, _stats = feed_recovered_tree(
        out_dir, manifest, target_label="sample.apk", source_fidelity="source", intel=False
    )
    rec_rules = {f["rule"] for f in rec_findings}
    assert "sink.java.runtime-exec" in rec_rules
    assert "sink.java.statement-concat" in rec_rules

    # Baseline apk-scan lacks Java AST/source sink rules
    base_rules = {f["rule"] for f in run_apk_scan(str(FIXTURES / "sample.apk"))["findings"]}
    assert "sink.java.runtime-exec" not in base_rules


def test_mobile_scan_recover_hook_graceful_without_jadx(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        "challenger.recovery.jadx_backend.probe_jadx",
        lambda explicit_tool=None: BackendStatus(
            backend="jadx",
            available=False,
            status="needs_setup",
            tool_name="jadx",
            tool_version=None,
            install_hint="needs setup: install jadx",
        ),
    )
    report = run_mobile_scan(
        str(FIXTURES / "sample.apk"),
        recover=True,
        recovered_dir=tmp_path / "run_rec",
    )
    assert report["tool"] == "challenger-mobile-scan"
    assert report["platform"] == "android"
    assert "recovery_coverage" in report
    cov = report["recovery_coverage"]
    assert cov["complete_enough_for_clean_verdict"] is False
    assert any("needs setup: install jadx" in w for w in cov["coverage_warnings"])

    res = runner.invoke(
        app,
        ["mobile-scan", str(FIXTURES / "sample.apk"), "--recover", "-o", str(tmp_path / "cli_out")],
    )
    assert res.exit_code == 1
    assert "Recovery:" in res.output
