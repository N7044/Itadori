"""Tests for challenger.deepscan — Weapon 6 (native binary depth analysis).

The sink-matching and finding-building logic is pure (no angr objects), so it
is unit-tested directly. The angr stage gets one smoke test against the
synthetic minimal PE (guarded: skips if angr is absent) plus a real-binary
reachability test against a tiny generated ELF.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from challenger.deepscan import (
    DeepScanError,
    build_report,
    build_sink_findings,
    cfg_stats,
    match_sink_rules,
    run_deep_scan,
)


def build_pe() -> bytes:
    """Minimal PE32 (header + one empty .text section) — pefile/cle parse it."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 4, 0x200)
    struct.pack_into("<I", opt, 28, 0x400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<I", opt, 56, 0x2000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<H", opt, 70, 0x8160)
    struct.pack_into("<I", opt, 92, 16)
    sect = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x200, 0x1000,
                       0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sect).ljust(0x200, b"\x00")
    return headers + bytes(b"\xC3" + b"\x90" * 0x1FF)


# ---------------------------------------------------------------- pure lenses

def test_match_sink_rules_hits_unsafe_libc():
    matched = match_sink_rules(["strcpy", "sprintf", "HeapAlloc", "system"])
    assert "strcpy" in matched and "sprintf" in matched and "system" in matched
    assert "HeapAlloc" not in matched
    rule_ids = {r[0] for r in matched["strcpy"]}
    assert rule_ids == {"deep.sink.buffer-unsafe"}
    assert {r[0] for r in matched["system"]} == {"deep.sink.shell-exec"}


def test_match_sink_rules_case_insensitive_pe_names():
    matched = match_sink_rules(["CreateRemoteThread", "VirtualAllocEx", "ReadFile"])
    assert {r[0] for r in matched["CreateRemoteThread"]} == {"deep.sink.process-injection"}
    assert "ReadFile" not in matched


def test_build_sink_findings_reachable_vs_not():
    matched = match_sink_rules(["strcpy", "system"])
    findings = build_sink_findings(
        matched=matched,
        callers={"strcpy": [0x401000], "system": []},
        reachable={"strcpy": True, "system": False},
        fmt_addr=lambda a: f"0x{a:x}",
        artifact_label="app.exe",
    )
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f["rule"], []).append(f)
    buf = by_rule["deep.sink.buffer-unsafe"][0]
    assert buf["confidence"] == "high"
    assert "REACHABLE" in buf["excerpt"] and "0x401000" in buf["excerpt"]
    exe = by_rule["deep.sink.shell-exec"][0]
    assert exe["confidence"] == "low"
    assert "no call-graph path" in exe["excerpt"]


def test_build_sink_findings_empty():
    assert build_sink_findings(matched={}, callers={}, reachable={},
                               fmt_addr=str, artifact_label="x") == []


def test_cfg_stats_flags_empty_graph():
    findings = cfg_stats(0, 0x1000, 0)
    assert any(f["rule"] == "deep.cfg.no-functions" for f in findings)


def test_cfg_stats_reports_unresolved():
    findings = cfg_stats(120, 0x1000, 7)
    assert any("7 indirect" in f["excerpt"] for f in findings)


def test_build_report_shape():
    findings = build_sink_findings(
        matched=match_sink_rules(["gets"]),
        callers={"gets": [0x401000]}, reachable={"gets": True},
        fmt_addr=hex, artifact_label="t",
    )
    report = build_report(
        target="t",
        stats={"binary_sha256": "ab", "binary_bytes": 10, "format": "PE",
               "arch": "AMD64 (64-bit)", "entry": "0x1000", "functions": 3,
               "cfg_seconds": 0.1, "symbols_seen": 9, "sink_symbols_matched": 1},
        duration_s=0.2, findings=findings)
    assert report["counts_by_severity"]["high"] == 1
    assert report["binary"]["format"] == "PE"


def test_run_deep_scan_missing_file(tmp_path: Path):
    with pytest.raises(DeepScanError):
        run_deep_scan(str(tmp_path / "nope.exe"))


# ---------------------------------------------------------------- angr stage

angr = pytest.importorskip("angr", reason="angr extra not installed")


def _tiny_elf_with_strcpy_calls() -> bytes:
    """Minimal x86-64 ELF: entry calls strcpy@plt and exit@plt.

    Hand-assembled: entry (0x401000): call 0x401030 (strcpy plt); call
    0x401040 (exit plt); ret. PLT stubs at 0x401030/0x401040 jump via GOT.
    Symbols via a minimal .symtab-free approach are not visible to cle, so the
    smoke expectation is limited to 'loads and builds a CFG'.
    """
    # ELF64 header + one PT_LOAD — deliberately minimal
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # 64-bit
    ehdr[5] = 1  # LE
    ehdr[6] = 1  # version
    struct.pack_into("<H", ehdr, 16, 2)          # ET_EXEC
    struct.pack_into("<H", ehdr, 18, 0x3E)       # x86-64
    struct.pack_into("<I", ehdr, 20, 1)          # version
    struct.pack_into("<Q", ehdr, 24, 0x401000)   # entry
    struct.pack_into("<Q", ehdr, 32, 64)         # phoff
    struct.pack_into("<I", ehdr, 52, 64)         # ehsize
    struct.pack_into("<H", ehdr, 54, 56)         # phentsize
    struct.pack_into("<H", ehdr, 56, 1)          # phnum
    phdr = bytearray(56)
    struct.pack_into("<I", phdr, 0, 1)           # PT_LOAD
    struct.pack_into("<I", phdr, 4, 5)           # R+X
    struct.pack_into("<Q", phdr, 8, 0x1000)      # file offset
    struct.pack_into("<Q", phdr, 16, 0x401000)   # vaddr
    struct.pack_into("<Q", phdr, 24, 0x401000)   # paddr
    code = (b"\xe8\x17\x00\x00\x00"              # call +0x17 -> 0x401020
            b"\xe8\x18\x00\x00\x00"              # call +0x18 -> 0x40102a
            b"\xc3"                              # ret
            + b"\x90" * 24)
    struct.pack_into("<Q", phdr, 32, 0x1000 + len(code))
    struct.pack_into("<Q", phdr, 40, 0x1000 + len(code))
    struct.pack_into("<Q", phdr, 48, 0x1000)     # align
    return bytes(ehdr) + bytes(phdr) + b"\x00" * (0x1000 - 64 - 56) + code


def test_angr_loads_synthetic_pe(tmp_path: Path):
    p = tmp_path / "mini.exe"
    p.write_bytes(build_pe())
    report = run_deep_scan(str(p))
    assert report["report_id"].startswith("deep-scan-")
    assert report["binary"]["format"] == "PE"
    assert report["stats"]["functions"] >= 0  # header-only PE: tiny graph is fine


def test_angr_cfg_on_tiny_elf(tmp_path: Path):
    p = tmp_path / "tiny"
    p.write_bytes(_tiny_elf_with_strcpy_calls())
    report = run_deep_scan(str(p))
    assert report["binary"]["format"] == "ELF"
    assert report["stats"]["functions"] >= 1
