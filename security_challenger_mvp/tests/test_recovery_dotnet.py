"""Tests for .NET ilspycmd recovery backend, C# SinkRules, and binary-scan recover stage."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from typer.testing import CliRunner

from challenger.binaryscan import VALID_STAGES, run_binary_scan
from challenger.cli import app
from challenger.desktopscan import run_desktop_scan
from challenger.recovery.base import BackendStatus, RecoveryLimits, detect, feed_recovered_tree
from challenger.recovery.dotnet_backend import probe_ilspy, recover_dotnet

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"
runner = CliRunner()


def _make_synthetic_dotnet_pe(dest: Path) -> Path:
    # Minimal PE with CLR DataDirectory[14] VirtualAddress=0x2000 & BSJB signature at file offset 0x200
    raw = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    raw.extend(b"\x00" * (0x80 - len(raw)))
    # PE\0\0 + COFF Header (20 bytes)
    raw.extend(b"PE\x00\x00")
    raw.extend(struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102))
    # PE32 OptionalHeader (224 bytes): magic 0x10B at 0x98, NumberOfRvaAndSizes=16 at +92, DataDir[14] at +208
    opt_start = len(raw)
    raw.extend(b"\x00" * 0xE0)
    struct.pack_into("<H", raw, opt_start, 0x010B)
    struct.pack_into("<I", raw, opt_start + 92, 16)
    struct.pack_into("<II", raw, opt_start + 96 + 14 * 8, 0x2000, 0x48)
    # 1 Section header (40 bytes): .text VA=0x2000, RawOffset=0x200, RawSize=0x200
    sec_start = len(raw)
    raw.extend(b"\x00" * 40)
    raw[sec_start:sec_start + 5] = b".text"
    struct.pack_into("<IIII", raw, sec_start + 8, 0x200, 0x2000, 0x200, 0x200)
    raw.extend(b"\x00" * (0x200 - len(raw)))
    # CLR header + BSJB metadata signature
    clr = bytearray(0x200)
    struct.pack_into("<II", clr, 8, 0x2050, 0x40)
    clr[0x50:0x54] = b"BSJB"
    clr[0x90:0x9B] = b"mscoree.dll"
    raw.extend(clr)
    dest.write_bytes(bytes(raw))
    return dest


def test_dotnet_missing_reports_needs_setup(monkeypatch, tmp_path: Path):
    pe = _make_synthetic_dotnet_pe(tmp_path / "app.dll")
    assert detect(pe) == "dotnet"

    monkeypatch.setattr("shutil.which", lambda _name: None)
    status = probe_ilspy()
    assert status.available is False
    assert status.status == "needs_setup"
    assert status.install_hint == "needs setup: install ilspycmd"

    manifest = recover_dotnet(pe, tmp_path / "rec", RecoveryLimits(), explicit_tool=None)
    assert manifest.backend_status == "needs_setup"
    assert manifest.install_hint == "needs setup: install ilspycmd"
    assert manifest.to_dict()["coverage"]["complete_enough_for_clean_verdict"] is False


def test_ilspycmd_backend_and_csharp_sink_rules_prove_delta(tmp_path: Path):
    pe = _make_synthetic_dotnet_pe(tmp_path / "service.dll")
    stub = tmp_path / ("fake_ilspy.cmd" if sys.platform == "win32" else "fake_ilspy.sh")
    py_script = tmp_path / "fake_ilspy.py"
    py_script.write_text(
        """
import sys, pathlib
args = sys.argv[1:]
if "--version" in args:
    print("8.2.0.7535")
    sys.exit(0)
out_dir = pathlib.Path(args[args.index("-o") + 1])
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "service.csproj").write_text("<Project Sdk=\\"Microsoft.NET.Sdk\\"></Project>", encoding="utf-8")
(out_dir / "VulnerableService.cs").write_text(
    "using System.Diagnostics;\\n"
    "using System.Data.SqlClient;\\n"
    "using System.Net;\\n"
    "using System.Runtime.Serialization.Formatters.Binary;\\n"
    "using System.Security.Cryptography;\\n"
    "namespace Demo {\\n"
    "  public class VulnerableService {\\n"
    "    private const string ApiKey = \\"ghp_1234567890abcdefghij1234567890abcdef\\";\\n"
    "    public void Run(string cmd, string userId, System.IO.Stream s) {\\n"
    "      Process.Start(\\"cmd.exe\\", \\"/c \\" + cmd);\\n"
    "      var sql = new SqlCommand(\\"SELECT * FROM Users WHERE Id = \\" + userId);\\n"
    "      var fmt = new BinaryFormatter(); fmt.Deserialize(s);\\n"
    "      ServicePointManager.ServerCertificateValidationCallback += (a, b, c, d) => true;\\n"
    "      var md5 = MD5.Create();\\n"
    "    }\\n"
    "  }\\n"
    "}\\n",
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

    out_dir = tmp_path / "ilspy_out"
    manifest = recover_dotnet(pe, out_dir, RecoveryLimits(timeout_s=15.0), explicit_tool=stub)
    assert manifest.backend_status == "ready"
    assert manifest.backend_name == "ilspycmd"
    assert "8.2.0" in manifest.backend_version
    assert any(u.kind == "assembly_type" and u.status == "recovered" for u in manifest.units)

    rec_findings, _stats = feed_recovered_tree(
        out_dir, manifest, target_label=str(pe), source_fidelity="source", intel=False
    )
    rules = {f["rule"] for f in rec_findings}
    assert {
        "github-token",
        "sink.cs.process-start",
        "sink.cs.sql-concat",
        "sink.cs.insecure-deserialization",
        "sink.cs.tls-validation-disabled",
        "sink.cs.weak-crypto",
    } <= rules

    # Baseline desktop-scan on this minimal CLR PE cannot discover C# SQL concat / lambda TLS
    base_rules = {f["rule"] for f in run_desktop_scan(str(pe))["findings"]}
    assert "sink.cs.sql-concat" not in base_rules
    assert "sink.cs.tls-validation-disabled" not in base_rules


def test_binary_scan_slots_recover_stage_for_asar_and_cli(tmp_path: Path):
    assert "recover" in VALID_STAGES
    report = run_binary_scan(
        str(FIXTURES / "sample_app.asar"),
        stages=("triage", "recover"),
        recovered_dir=tmp_path / "rec",
    )
    assert report["stages_executed"] == ["triage", "recover"]
    assert "recovery_coverage" in report
    assert report["recovery_coverage"]["recovered_pct"] >= 50.0

    res = runner.invoke(
        app,
        ["binary-scan", str(FIXTURES / "sample_app.asar"), "--recover", "-o", str(tmp_path / "cli")],
    )
    assert res.exit_code == 1
    assert "Recovery:" in res.output
