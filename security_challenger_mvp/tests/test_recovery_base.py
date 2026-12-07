"""Tests for Phase 4 Step 1: code-recovery base contracts, sandbox, coverage & export gate."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

import pytest

from challenger.recovery.base import (
    ExportAuthorizationError,
    RecoveryLimits,
    RecoveryManifest,
    RecoveredUnit,
    RecoverySandboxError,
    build_coverage_summary,
    detect,
    export_recovered_tree,
    feed_recovered_tree,
    probe_tool,
    run_sandboxed_subprocess,
    safe_extract_zip,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"


def test_detect_input_formats(tmp_path: Path):
    assert detect(FIXTURES / "sample.apk") == "apk"
    assert detect(FIXTURES / "sample_app.asar") == "asar"
    assert detect(FIXTURES / "sample_win.exe") == "native"
    assert detect(FIXTURES / "sample_net.elf") == "native"

    dex = tmp_path / "classes.dex"
    dex.write_bytes(b"dex\n035\x00" + b"\x00" * 32)
    assert detect(dex) == "dex"

    jar = tmp_path / "lib.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    assert detect(jar) == "jar"

    pyinst = tmp_path / "frozen.exe"
    pyinst.write_bytes(b"MZ" + b"\x00" * 128 + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"\x00" * 80)
    assert detect(pyinst) == "pyinstaller"


def test_probe_tool_missing_and_present():
    missing = probe_tool("definitely_missing_decompiler_xyz", install_hint="jadx")
    assert missing.available is False
    assert missing.status == "needs_setup"
    assert missing.install_hint == "needs setup: install jadx"

    present = probe_tool(
        Path(sys.executable).name,
        install_hint="python",
        explicit_path=Path(sys.executable),
        version_args=("--version",),
    )
    assert present.available is True
    assert present.status == "ready"
    assert present.tool_version


def test_sandbox_subprocess_enforces_timeout_and_stdout_cap(tmp_path: Path):
    with pytest.raises(RecoverySandboxError, match="timed out"):
        run_sandboxed_subprocess(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            cwd=tmp_path,
            timeout_s=0.3,
        )

    with pytest.raises(RecoverySandboxError, match="output cap"):
        run_sandboxed_subprocess(
            [sys.executable, "-c", "print('A' * 4096)"],
            cwd=tmp_path,
            timeout_s=5.0,
            max_output_bytes=256,
        )


def test_safe_extract_zip_blocks_zip_slip_and_zip_bomb(tmp_path: Path):
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../escape.txt", "pwned")
    with pytest.raises(RecoverySandboxError, match="path traversal"):
        safe_extract_zip(slip_zip, tmp_path / "out_slip", RecoveryLimits())

    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.txt", b"A" * (2 * 1024 * 1024))
    with pytest.raises(RecoverySandboxError, match="ratio|size"):
        safe_extract_zip(
            bomb_zip,
            tmp_path / "out_bomb",
            RecoveryLimits(max_output_bytes=512 * 1024, max_archive_ratio=20),
        )


def test_feed_recovered_tree_preserves_provenance_and_candidate_status(tmp_path: Path):
    rec_dir = tmp_path / "recovered"
    src_file = rec_dir / "sources" / "com" / "acme" / "Runner.java"
    src_file.parent.mkdir(parents=True)
    src_text = (
        "package com.acme;\n"
        "public class Runner {\n"
        "  static String TOKEN = \"ghp_1234567890abcdefghij1234567890abcdef\";\n"
        "  void go(String c) throws Exception { Runtime.getRuntime().exec(c); }\n"
        "}\n"
    )
    src_file.write_text(src_text, encoding="utf-8")

    manifest = RecoveryManifest(
        input_format="apk",
        input_sha256="a" * 64,
        backend_name="jadx",
        backend_version="1.5.0",
        backend_status="ready",
        output_dir=str(rec_dir),
        units=[
            RecoveredUnit(
                unit_id="com.acme.Runner",
                kind="class",
                status="recovered",
                relpath="sources/com/acme/Runner.java",
                sha256="b" * 64,
                original_source_hint="Runner.java",
            )
        ],
    )

    findings, stats = feed_recovered_tree(
        rec_dir,
        manifest,
        target_label="sample.apk",
        source_fidelity="source",
        intel=False,
    )
    rules = {f["rule"] for f in findings}
    assert "github-token" in rules
    assert "sink.java.runtime-exec" in rules
    assert stats["files_scanned"] == 1
    for f in findings:
        assert f["status"] == "candidate"
        assert f["file"] == "sources/com/acme/Runner.java"
        assert f["line"] > 0
        assert f["origin"]["unit"] == "com.acme.Runner"
        assert f["origin"]["recovered_from"] == "sample.apk"
        assert f["origin"]["backend"] == "jadx 1.5.0"
        assert f["origin"]["source_fidelity"] == "source"
        assert len(f["context_excerpt"]) > 0


def test_coverage_honesty_never_clean_on_failed_recovery(tmp_path: Path):
    manifest = RecoveryManifest(
        input_format="native",
        input_sha256="0" * 64,
        backend_name="ghidra",
        backend_version="none",
        backend_status="needs_setup",
        install_hint="needs setup: install ghidra",
        output_dir=str(tmp_path),
        units=[
            RecoveredUnit(unit_id="f1", kind="function", status="recovered"),
            RecoveredUnit(unit_id="f2", kind="function", status="failed", reason="timeout"),
            RecoveredUnit(unit_id="f3", kind="function", status="failed", reason="packed"),
        ],
    )
    cov = build_coverage_summary(manifest)
    assert cov["units_total"] == 3
    assert cov["units_recovered"] == 1
    assert cov["units_failed"] == 2
    assert cov["complete_enough_for_clean_verdict"] is False
    assert any("needs setup: install ghidra" in w for w in cov["coverage_warnings"])


def test_export_recovered_tree_requires_explicit_authorization(tmp_path: Path):
    rec_dir = tmp_path / "recovered"
    rec_dir.mkdir()
    (rec_dir / "main.py").write_text("print('hi')\n", encoding="utf-8")
    out_zip = tmp_path / "export.zip"

    with pytest.raises(ExportAuthorizationError, match="authorized|authorization"):
        export_recovered_tree(rec_dir, out_zip, acknowledged=False)
    assert not out_zip.exists()

    written = export_recovered_tree(rec_dir, out_zip, acknowledged=True)
    assert written.is_file()
    with zipfile.ZipFile(written) as zf:
        assert "main.py" in zf.namelist()
