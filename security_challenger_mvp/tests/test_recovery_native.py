"""Tests for Native PE/ELF/Mach-O pseudocode recovery, C SinkRules, and deep-scan reachability."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from challenger.binaryscan import run_binary_scan
from challenger.recovery.base import RecoveryLimits, feed_recovered_tree
from challenger.recovery.native_backend import (
    apply_reachability,
    probe_ghidra,
    recover_native,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"


def test_ghidra_missing_falls_back_to_angr_and_reports_needs_setup(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("shutil.which", lambda _name: None)
    status = probe_ghidra()
    assert status.available is False
    assert status.status == "needs_setup"
    assert status.install_hint == "needs setup: install ghidra"

    out_dir = tmp_path / "rec_angr"
    manifest = recover_native(
        FIXTURES / "sample_win.exe",
        out_dir,
        RecoveryLimits(timeout_s=30.0),
        explicit_tool=None,
    )
    assert manifest.input_format == "native"
    assert manifest.fallback_used is True
    assert manifest.install_hint == "needs setup: install ghidra"
    cov = manifest.to_dict()["coverage"]
    assert "C-LIKE PSEUDOCODE ONLY" in cov["scope_disclosure"]
    assert any("needs setup: install ghidra" in w for w in cov["coverage_warnings"])


def test_ghidra_stub_and_c_pseudocode_rules_wired_to_reachability(tmp_path: Path):
    stub = tmp_path / ("analyzeHeadless.cmd" if sys.platform == "win32" else "analyzeHeadless.sh")
    py_script = tmp_path / "fake_ghidra.py"
    # Note the postscript/out_dir env injected by recover_native: CHALLENGER_PSEUDO_OUT
    py_script.write_text(
        """
import json, os, pathlib, sys
if "--version" in sys.argv or "-help" in sys.argv:
    print("Ghidra Version 11.3 PUBLIC")
    sys.exit(0)
out_dir = pathlib.Path(os.environ["CHALLENGER_PSEUDO_OUT"])
decomp = out_dir / "decompiled"
decomp.mkdir(parents=True, exist_ok=True)
(decomp / "vuln_handler_0x401100.pseudo.c").write_text(
    "/* C-LIKE PSEUDOCODE ONLY */\\n"
    "void vuln_handler(char *user_str) {\\n"
    "  char buf[32];\\n"
    "  char api_key_hex[] = {0x41, 0x42, 0x43, 0x44};\\n"
    "  strcpy(buf, user_str);\\n"
    "  printf(user_str);\\n"
    "  MD5_Init(buf);\\n"
    "}\\n",
    encoding="utf-8",
)
(decomp / "dead_helper_0x401200.pseudo.c").write_text(
    "/* C-LIKE PSEUDOCODE ONLY */\\n"
    "void dead_helper(char *s) {\\n"
    "  char d[16];\\n"
    "  sprintf(d, s);\\n"
    "}\\n",
    encoding="utf-8",
)
(out_dir / "ghidra_manifest.json").write_text(
    json.dumps([
        {"function": "vuln_handler", "address": "0x401100", "relpath": "decompiled/vuln_handler_0x401100.pseudo.c", "status": "recovered"},
        {"function": "dead_helper", "address": "0x401200", "relpath": "decompiled/dead_helper_0x401200.pseudo.c", "status": "recovered"},
    ]),
    encoding="utf-8",
)
""",
        encoding="utf-8",
    )
    if sys.platform == "win32":
        stub.write_text(f'@echo off\n"{sys.executable}" "{py_script}" %*\n', encoding="utf-8")
    else:
        stub.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8")
        stub.chmod(0o755)

    out_dir = tmp_path / "rec_ghidra"
    manifest = recover_native(
        FIXTURES / "sample_win.exe",
        out_dir,
        RecoveryLimits(timeout_s=15.0),
        explicit_tool=stub,
    )
    assert manifest.backend_status == "ready"
    assert manifest.fallback_used is False
    assert "ghidra" in manifest.backend_name

    findings, _ = feed_recovered_tree(
        out_dir, manifest, target_label="sample_win.exe", source_fidelity="pseudocode", intel=False
    )
    reach_map = {0x401100: True, 0x401200: False}
    apply_reachability(findings, reach_map)

    rules = {f["rule"] for f in findings}
    assert {
        "sink.c.unchecked-buffer-copy",
        "sink.c.format-string-nonliteral",
        "sink.c.hardcoded-key-literal",
        "sink.c.weak-crypto-call",
    } <= rules

    reachable_hits = [f for f in findings if f["origin"]["unit"] == "vuln_handler"]
    unreachable_hits = [f for f in findings if f["origin"]["unit"] == "dead_helper"]
    assert reachable_hits and all(f["reachability"] == "reachable" and f["confidence"] == "high" for f in reachable_hits)
    assert unreachable_hits and all(
        f["reachability"] == "unreachable" and f["confidence"] == "low" and f["severity"] == "medium"
        for f in unreachable_hits
    )


def test_compiled_c_binary_binary_scan_reuses_single_cfg_and_recovers_pseudocode(
    monkeypatch, tmp_path: Path
):
    gcc = None
    for cand in ("gcc", "clang"):
        import shutil as _sh
        if _sh.which(cand):
            gcc = cand
            break
    if not gcc:
        pytest.skip("no C compiler available")

    c_src = tmp_path / "vuln.c"
    c_src.write_text(
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "void dead_unused(const char *s) { char tmp[16]; strcpy(tmp, s); }\n"
        "void copy_input(const char *s) { char buf[32]; strcpy(buf, s); puts(buf); }\n"
        "int main(int argc, char **argv) { if (argc > 1) copy_input(argv[1]); return 0; }\n",
        encoding="utf-8",
    )
    bin_out = tmp_path / "vuln_test.exe"
    subprocess.run([gcc, "-O0", str(c_src), "-o", str(bin_out)], check=True, capture_output=True)

    import angr.analyses.cfg.cfg_fast as cfg_fast_mod
    cfg_calls = 0
    orig_init = cfg_fast_mod.CFGFast.__init__

    def _counting_init(self, *args, **kwargs):
        nonlocal cfg_calls
        cfg_calls += 1
        return orig_init(self, *args, **kwargs)

    monkeypatch.setattr(cfg_fast_mod.CFGFast, "__init__", _counting_init)

    report = run_binary_scan(
        str(bin_out),
        stages=("triage", "static_analysis", "recover"),
        no_floss=True,
        recovered_dir=tmp_path / "rec_bin",
    )
    assert cfg_calls == 1
    assert report["stats"]["cfg_builds"] == 1
    assert "recover" in report["stages_executed"]
    assert "recovery_coverage" in report
    assert "C-LIKE PSEUDOCODE ONLY" in report["recovery_coverage"]["scope_disclosure"]
