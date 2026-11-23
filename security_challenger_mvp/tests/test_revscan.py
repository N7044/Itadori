"""Tests for challenger.revscan — Weapon 10 (reverse-engineering analysis).

The signature tables, byte-pattern matchers, corpus builders, and finding
builders are pure (no floss/angr objects), so they are unit-tested directly.
The floss and angr stages get guarded integration tests against synthetic
binaries (skip when the 'rev'/'deep' extras are absent).
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from challenger.revscan import (
    RevScanError,
    build_report,
    detect_format,
    identify_signatures,
    pseudocode_corpus,
    recover_obfuscated_strings,
    recovered_corpus,
    recovery_findings,
    render_markdown,
    run_rev_scan,
    scan_anti_analysis,
    scan_crypto_constants,
    write_reports,
)


def build_pe(*, section_name: bytes = b".text\x00\x00\x00",
             payload: bytes | None = None) -> bytes:
    """Minimal PE32 (header + one section) — pefile/cle/vivisect parse it."""
    body = payload if payload is not None else bytes(b"\xC3" + b"\x90" * 0x1FF)
    body = body[:0x200].ljust(0x200, b"\x90")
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
    sect = struct.pack("<8sIIIIIIHHI", section_name, 0x200, 0x1000,
                       0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sect).ljust(0x200, b"\x00")
    return headers + body


# ---------------------------------------------------------------- format

def test_detect_format_pe_elf_macho_unknown():
    assert detect_format(b"MZ" + b"\x00" * 64) == "PE"
    assert detect_format(b"\x7fELF" + b"\x00" * 64) == "ELF"
    assert detect_format(b"\xfe\xed\xfa\xcf" + b"\x00" * 64) == "Mach-O"
    assert detect_format(b"\xca\xfe\xba\xbe" + b"\x00" * 64) == "Mach-O-fat"
    assert detect_format(b"\x00" * 64) == "unknown"


# ---------------------------------------------------------------- identify

def test_identify_upx_section_signature():
    verdicts, findings = identify_signatures(
        raw=b"\x00" * 1024, fmt="PE",
        section_names=["UPX0", "UPX1", ".rsrc"],
        section_entropies=[7.9, 7.8, 4.0],
        imports=["kernel32.dll!loadlibrarya"],
        strings_blob=b"")
    packed = [v for v in verdicts if v["id"] == "packed-upx"]
    assert packed and packed[0]["tier"] == "signature"
    assert "upx0" in packed[0]["evidence"].lower()
    f = next(f for f in findings if f["rule"] == "rev.identify.packed-upx")
    assert f["severity"] == "medium" and f["confidence"] == "high"
    assert "emu-scan" in f["description"]  # cross-weapon handoff


def test_identify_go_string_signature():
    verdicts, _ = identify_signatures(
        raw=b"\x00" * 64, fmt="PE",
        section_names=[".text"], section_entropies=[5.0],
        imports=[], strings_blob=b"Go build ID: abc123\x00")
    assert any(v["id"] == "toolchain-go" and v["tier"] == "signature"
               for v in verdicts)


def test_identify_msvc_import_hint_is_heuristic():
    verdicts, _ = identify_signatures(
        raw=b"\x00" * 64, fmt="PE",
        section_names=[".text"], section_entropies=[5.0],
        imports=["msvcp140.dll!??1streambuf@@ueaa@xz", "vcruntime140.dll!memset"],
        strings_blob=b"")
    msvc = [v for v in verdicts if v["id"].startswith("toolchain-")]
    assert msvc and msvc[0]["tier"] == "heuristic"


def test_identify_entropy_heuristic_only_without_signature():
    verdicts, findings = identify_signatures(
        raw=os_urandom_stub(), fmt="PE",
        section_names=[".text"], section_entropies=[7.8],
        imports=["kernel32.dll!loadlibrarya"],
        strings_blob=b"")
    assert any(v["id"] == "packed-heuristic" and v["tier"] == "heuristic"
               for v in verdicts)
    assert any(f["rule"] == "rev.identify.packed-heuristic" for f in findings)


def os_urandom_stub() -> bytes:
    return bytes(range(256)) * 4


def test_identify_clean_binary_no_verdicts():
    verdicts, findings = identify_signatures(
        raw=b"\x90" * 2048, fmt="PE",
        section_names=[".text", ".rdata"], section_entropies=[4.5, 3.9],
        imports=[f"kernel32.dll!func{i}" for i in range(30)],
        strings_blob=b"")
    assert verdicts == [] and findings == []


# ---------------------------------------------------------------- recognize

def test_crypto_aes_sbox_detected():
    buf = b"\x90" * 100 + bytes.fromhex("637c777bf26b6fc53001672bfed7ab76") + b"\x90" * 100
    findings = scan_crypto_constants(buf)
    aes = [f for f in findings if f["rule"] == "rev.crypto.aes"]
    assert aes and aes[0]["confidence"] == "high"
    assert "0x64" in aes[0]["excerpt"]  # offset 100


def test_crypto_md5_sha1_flagged_weak():
    md5 = struct.pack("<IIII", 0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210)
    sha1 = struct.pack("<IIIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE,
                       0x10325476, 0xC3D2E1F0)
    findings = scan_crypto_constants(md5 + b"\x00" * 64 + sha1)
    rules = {f["rule"] for f in findings}
    assert "rev.crypto.md5" in rules and "rev.crypto.sha1" in rules
    assert all(f["severity"] == "medium" for f in findings)


def test_crypto_clean_buffer_empty():
    assert scan_crypto_constants(b"\x90" * 4096) == []


def test_antidebug_rdtsc_and_peb():
    buf = (b"\x90" * 16 + b"\x0f\x31" + b"\x90" * 16 +
           b"\x64\xa1\x30\x00\x00\x00" + b"\x90" * 16)
    findings = scan_anti_analysis(buf)
    rules = {f["rule"] for f in findings}
    assert "rev.antidebug.rdtsc" in rules
    assert "rev.antidebug.peb-read-x86" in rules
    assert all(f["confidence"] == "medium" for f in findings)


def test_antidebug_clean_empty():
    assert scan_anti_analysis(b"\x90" * 4096) == []


# ---------------------------------------------------------------- recover (pure parts)

def test_recovered_corpus_only_hidden_kinds():
    corpus = recovered_corpus([
        {"string": "visible", "kind": "static", "address": 1, "decoded_at": None},
        {"string": "http://evil.example/c2", "kind": "decoded", "address": 2,
         "decoded_at": 0x401000},
        {"string": "stacksecret", "kind": "stack", "address": 3, "decoded_at": None},
    ])
    assert {c.relpath for c in corpus} == {"floss-decoded", "floss-stack"}
    text = "\n".join(c.text for c in corpus)
    assert "evil.example" in text and "visible" not in text


def test_recovery_findings_flags_hidden_strings():
    stats = {"counts": {"static": 50, "stack": 3, "tight": 0, "decoded": 2}}
    recovered = [{"string": "hid", "kind": "stack", "address": 1, "decoded_at": None}]
    findings = recovery_findings(recovered, stats)
    assert len(findings) == 1
    assert findings[0]["rule"] == "rev.recover.obfuscated-strings"
    assert "5 runtime-constructed" in findings[0]["description"]


def test_recovery_findings_silent_when_nothing_hidden():
    stats = {"counts": {"static": 100, "stack": 0, "tight": 0, "decoded": 0}}
    assert recovery_findings([], stats) == []


# ---------------------------------------------------------------- decompile (pure parts)

def test_pseudocode_corpus_names_files():
    corpus = pseudocode_corpus([
        {"function": "sub_401000", "address": "0x401000", "pseudocode": "int x;"}])
    assert corpus[0].relpath == "pseudo:sub_401000"
    assert "int x;" in corpus[0].text


# ---------------------------------------------------------------- report

def _report_fixture() -> dict:
    return build_report(
        target="t.exe", fmt="PE", bin_info={"bits": 32},
        sha256="ab" * 32,
        verdicts=[{"id": "toolchain-go", "name": "Go", "tier": "signature",
                   "evidence": "Go build ID:"}],
        stats={"binary_bytes": 1234, "secret_rules": 10, "lens_status": {"identify": "ok"}},
        duration_s=1.5,
        findings=[
            {"kind": "crypto", "rule": "rev.crypto.md5", "severity": "medium",
             "confidence": "high", "description": "md5", "file": "", "line": 0,
             "excerpt": "x"},
            {"kind": "identify", "rule": "rev.identify.packed-upx",
             "severity": "medium", "confidence": "high", "description": "upx",
             "file": "", "line": 0, "excerpt": "y"},
            {"kind": "crypto", "rule": "rev.crypto.aes", "severity": "informational",
             "confidence": "high", "description": "aes", "file": "", "line": 0,
             "excerpt": "z"},
        ],
        recovered=[{"string": "s3cr3t", "kind": "stack", "address": 1,
                    "decoded_at": 0x401000}],
        blocks=[{"function": "sub_401000", "address": "0x401000",
                 "pseudocode": "void f() {}"}],
        endpoints=["http://a.example"])


def test_build_report_shape_and_sort():
    report = _report_fixture()
    assert report["tool"] == "challenger-rev-scan"
    assert report["counts_by_severity"] == {"medium": 2, "informational": 1}
    assert report["counts_by_kind"]["crypto"] == 2
    severities = [f["severity"] for f in report["findings"]]
    assert severities == ["medium", "medium", "informational"]
    assert report["binary"]["format"] == "PE"
    assert report["pseudocode"]["sub_401000"] == "void f() {}"


def test_render_markdown_sections():
    md = render_markdown(_report_fixture())
    assert "# Reverse-Engineering Scan" in md
    assert "identification: Go (signature" in md
    assert "## Recovered hidden strings" in md and "s3cr3t" in md
    assert "## Decompiled functions" in md and "void f() {}" in md
    assert "## Hardcoded endpoints" in md


def test_write_reports(tmp_path: Path):
    report = _report_fixture()
    report["report_id"] = "rev-scan-test123"
    paths = write_reports(report, tmp_path)
    for key in ("json", "markdown", "txt"):
        assert Path(paths[key]).is_file()
    import json
    loaded = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert loaded["report_id"] == "rev-scan-test123"


# ---------------------------------------------------------------- orchestrate guards

def test_run_rev_scan_missing_file(tmp_path: Path):
    with pytest.raises(RevScanError):
        run_rev_scan(str(tmp_path / "nope.exe"))


def test_run_rev_scan_rejects_unknown_format(tmp_path: Path):
    p = tmp_path / "data.bin"
    p.write_bytes(b"\x00" * 512)
    with pytest.raises(RevScanError, match="unrecognized binary format"):
        run_rev_scan(str(p))


def test_run_rev_scan_rejects_tiny_file(tmp_path: Path):
    p = tmp_path / "tiny.exe"
    p.write_bytes(b"MZ")
    with pytest.raises(RevScanError, match="too small"):
        run_rev_scan(str(p))


# ---------------------------------------------------------------- orchestrate (real runs)

def test_run_rev_scan_fast_lenses_on_pe(tmp_path: Path):
    """identify+recognize over a synthetic PE with embedded constants."""
    sha256_k = struct.pack("<IIII", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
    payload = b"\x90" * 64 + sha256_k + b"\x0f\x31" + b"\x90" * 100
    p = tmp_path / "mini.exe"
    p.write_bytes(build_pe(payload=payload))
    report = run_rev_scan(str(p), no_floss=True, no_decompile=True)
    assert report["report_id"].startswith("rev-scan-")
    assert report["binary"]["format"] == "PE"
    rules = {f["rule"] for f in report["findings"]}
    assert "rev.crypto.sha256" in rules
    assert "rev.antidebug.rdtsc" in rules
    assert report["stats"]["lens_status"]["recover"] == "skipped (--no-floss)"


def test_run_rev_scan_upx_section_verdict(tmp_path: Path):
    p = tmp_path / "packed.exe"
    p.write_bytes(build_pe(section_name=b"UPX0\x00\x00\x00\x00"))
    report = run_rev_scan(str(p), no_floss=True, no_decompile=True)
    ids = {v["id"] for v in report["identification"]}
    assert "packed-upx" in ids


# ---------------------------------------------------------------- floss stage

floss = pytest.importorskip("floss.main", reason="rev extra not installed")


def test_floss_recovers_on_synthetic_pe(tmp_path: Path):
    payload = b"http://c2-static-string.example/beacon\x00" + b"\x90" * 100
    p = tmp_path / "mini.exe"
    p.write_bytes(build_pe(payload=payload))
    recovered, stats = recover_obfuscated_strings(p)
    assert "counts" in stats and set(stats["counts"]) == {"static", "stack", "tight", "decoded"}
    strings = {r["string"] for r in recovered}
    assert any("c2-static-string.example" in s for s in strings)


# ---------------------------------------------------------------- angr stage

angr = pytest.importorskip("angr", reason="deep extra not installed")


def test_full_pipeline_synthetic_pe(tmp_path: Path):
    p = tmp_path / "mini.exe"
    p.write_bytes(build_pe())
    report = run_rev_scan(str(p), max_functions=2)
    assert report["stats"]["lens_status"]["recover"] == "ok"
    assert report["stats"]["lens_status"]["decompile"] == "ok"
    assert report["stats"]["recover_counts"]["static"] >= 0
