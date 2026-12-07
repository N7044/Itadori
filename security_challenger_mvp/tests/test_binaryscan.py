"""Phase 2c tests for unified binary-scan (desktop-scan + deep-scan + rev-scan)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from challenger.binaryscan import BinaryScanError, run_binary_scan, write_reports
from challenger.cli import app

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"
runner = CliRunner()


def test_binary_scan_pe_shares_single_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    import angr.analyses.cfg.cfg_fast as cfg_fast_mod

    cfg_calls = 0
    orig_init = cfg_fast_mod.CFGFast.__init__

    def _counting_init(self, *args, **kwargs):
        nonlocal cfg_calls
        cfg_calls += 1
        return orig_init(self, *args, **kwargs)

    monkeypatch.setattr(cfg_fast_mod.CFGFast, "__init__", _counting_init)

    target = FIXTURES / "sample_win.exe"
    report = run_binary_scan(str(target), no_floss=True)

    assert report["tool"] == "challenger-binary-scan"
    assert report["report_id"].startswith("binary-scan-")
    assert report["stages_executed"] == ["triage", "static_analysis"]
    assert cfg_calls == 1, f"expected single shared CFGFast build, got {cfg_calls}"
    assert report["stats"]["cfg_builds"] == 1

    rules = {f["rule"] for f in report["findings"]}
    # From triage (desktop/rev surface)
    assert any(r.startswith("desktop.pe.") or r.startswith("desktop.imports.") for r in rules)
    # From static_analysis (deep CFG + rev decompile)
    assert any(r.startswith("deep.") for r in rules)
    assert "rev.decompile.pseudocode" in rules

    paths = write_reports(report, tmp_path)
    assert Path(paths["json"]).is_file()
    assert Path(paths["markdown"]).is_file()
    assert Path(paths["txt"]).is_file()


def test_binary_scan_triage_only_skips_cfg(monkeypatch: pytest.MonkeyPatch):
    import angr.analyses.cfg.cfg_fast as cfg_fast_mod

    cfg_calls = 0
    orig_init = cfg_fast_mod.CFGFast.__init__

    def _counting_init(self, *args, **kwargs):
        nonlocal cfg_calls
        cfg_calls += 1
        return orig_init(self, *args, **kwargs)

    monkeypatch.setattr(cfg_fast_mod.CFGFast, "__init__", _counting_init)

    report = run_binary_scan(str(FIXTURES / "sample_win.exe"), stages=("triage",))
    assert report["stages_executed"] == ["triage"]
    assert report["stats"]["cfg_builds"] == 0
    assert cfg_calls == 0


def test_binary_scan_asar_triage_gracefully_skips_static():
    report = run_binary_scan(str(FIXTURES / "sample_app.asar"))
    assert report["tool"] == "challenger-binary-scan"
    assert report["stages_executed"] == ["triage"]
    assert "skipped" in report["stage_status"]["static_analysis"]
    rules = {f["rule"] for f in report["findings"]}
    assert "desktop.electron.node-integration" in rules


def test_binary_scan_rejects_invalid_stage_or_missing(tmp_path: Path):
    with pytest.raises(BinaryScanError):
        run_binary_scan(str(tmp_path / "missing.exe"))
    with pytest.raises(BinaryScanError):
        run_binary_scan(str(FIXTURES / "sample_win.exe"), stages=("emu",))


def test_cli_binary_scan_and_legacy_aliases(tmp_path: Path):
    res = runner.invoke(
        app,
        [
            "binary-scan",
            str(FIXTURES / "sample_win.exe"),
            "--stage",
            "triage",
            "-o",
            str(tmp_path / "bin"),
        ],
    )
    assert res.exit_code == 1
    assert "BINARY SECURITY SCAN" in res.output
    assert list((tmp_path / "bin").glob("binary-scan-*.json"))

    # Legacy aliases continue working unchanged
    res_desk = runner.invoke(
        app, ["desktop-scan", str(FIXTURES / "sample_win.exe"), "-o", str(tmp_path / "desk")]
    )
    assert res_desk.exit_code == 1
    assert list((tmp_path / "desk").glob("desktop-scan-*.json"))

    res_deep = runner.invoke(
        app, ["deep-scan", str(FIXTURES / "sample_win.exe"), "-o", str(tmp_path / "deep")]
    )
    assert res_deep.exit_code == 1
    assert list((tmp_path / "deep").glob("deep-scan-*.json"))

    res_rev = runner.invoke(
        app,
        ["rev-scan", str(FIXTURES / "sample_win.exe"), "--no-floss", "--no-decompile", "-o", str(tmp_path / "rev")],
    )
    assert res_rev.exit_code == 0
    assert list((tmp_path / "rev").glob("rev-scan-*.json"))
