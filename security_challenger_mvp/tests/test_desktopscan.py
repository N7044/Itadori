"""Tests for challenger.desktopscan — Weapon 5 (desktop static analysis).

Fixtures are fully synthetic: a minimal PE32 is hand-built with struct, the
.NET metadata root + #US heap is assembled byte-by-byte, and asar archives are
written in the real Pickle layout. No external tool or sample binary is needed.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from challenger.desktopscan import (
    DesktopScanError,
    audit_electron_prefs,
    audit_hardening,
    extract_endpoints,
    load_artifacts,
    parse_asar,
    parse_us_heap,
    run_desktop_scan,
    scan_dotnet_sinks,
    scan_import_sinks,
    PeFacts,
    SectionFacts,
)
from challenger.reposcan import SourceFile


# ---------------------------------------------------------------- builders

def build_us_heap(strings: list[str]) -> bytes:
    out = bytearray(b"\x00")  # reserved first entry
    for s in strings:
        blob = s.encode("utf-16-le") + b"\x01"  # trailing kind byte
        assert len(blob) < 0x80
        out.append(len(blob))
        out += blob
    return bytes(out)


def build_metadata(us_strings: list[str]) -> bytes:
    us_heap = build_us_heap(us_strings)
    version = b"v4.0.30319\x00"
    ver_len = (len(version) + 3) & ~3
    tables = b"\x00" * 8  # fake "#~" content (unused by the parser)

    head = (b"BSJB" + struct.pack("<HHI", 1, 1, 0)
            + struct.pack("<I", ver_len) + version.ljust(ver_len, b"\x00")
            + struct.pack("<HH", 0, 2))
    table_pos = len(head)

    def stream_header(name: bytes) -> bytes:
        padded = (len(name) + 1 + 3) & ~3
        return name + b"\x00" * (padded - len(name))

    sh_tables = stream_header(b"#~")
    sh_us = stream_header(b"#US")
    off_tables = table_pos + 8 + len(sh_tables) + 8 + len(sh_us)
    off_us = off_tables + len(tables)

    return (head
            + struct.pack("<II", off_tables, len(tables)) + sh_tables
            + struct.pack("<II", off_us, len(us_heap)) + sh_us
            + tables + us_heap)


def build_pe(*, dll_chars: int = 0x8160, dotnet: bool = False,
             us_strings: list[str] | None = None) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)

    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x10B)      # PE32
    struct.pack_into("<I", opt, 4, 0x600)      # SizeOfCode
    struct.pack_into("<I", opt, 28, 0x400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)    # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)     # FileAlignment
    struct.pack_into("<I", opt, 56, 0x3000)    # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)     # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)         # Subsystem: console
    struct.pack_into("<H", opt, 70, dll_chars)
    struct.pack_into("<I", opt, 92, 16)        # NumberOfRvaAndSizes
    if dotnet:
        # IMAGE_COR20 header lives at RVA 0x1100, metadata at RVA 0x1200
        struct.pack_into("<II", opt, 96 + 14 * 8, 0x1100, 0x48)

    sect = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x600, 0x1000,
                       0x600, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sect).ljust(0x200, b"\x00")

    text = bytearray(0x600)
    if dotnet:
        meta = build_metadata(us_strings or [])
        struct.pack_into("<I", text, 0x100, 0x48)        # cb
        struct.pack_into("<HH", text, 0x104, 2, 5)       # runtime version
        struct.pack_into("<II", text, 0x108, 0x1200, len(meta))
        text[0x200: 0x200 + len(meta)] = meta            # RVA 0x1200 -> off 0x200
    return headers + bytes(text)


def build_asar(files: dict[str, bytes]) -> bytes:
    entries: dict[str, dict] = {}
    data = bytearray()
    for name, content in files.items():
        entries[name] = {"offset": str(len(data)), "size": len(content)}
        data += content
    header_json = json.dumps({"files": entries}, separators=(",", ":")).encode()
    pad = (4 - len(header_json) % 4) % 4
    string_pickle = struct.pack("<I", len(header_json)) + header_json + b"\x00" * pad
    header_pickle = struct.pack("<I", len(string_pickle)) + string_pickle
    return struct.pack("<II", 4, len(header_pickle)) + header_pickle + bytes(data)


# ---------------------------------------------------------------- #US heap

def test_parse_us_heap_extracts_utf16_strings():
    heap = build_us_heap(["hello world", "https://api.internal.example/v1"])
    strings = parse_us_heap(heap)
    assert "hello world" in strings
    assert "https://api.internal.example/v1" in strings


def test_parse_us_heap_stops_on_garbage():
    heap = build_us_heap(["good one"]) + b"\xff\xff\xff\xff\xff"
    assert parse_us_heap(heap) == ["good one"]


def test_parse_us_heap_empty():
    assert parse_us_heap(b"\x00") == []


# ---------------------------------------------------------------- asar

def test_parse_asar_roundtrip(tmp_path: Path):
    js = b"const key = 'AKIAIOSFODNN7EXAMPLE';\n"
    pkg = b'{"name":"demo","main":"main.js"}\n'
    p = tmp_path / "app.asar"
    p.write_bytes(build_asar({"main.js": js, "package.json": pkg}))

    facts, corpus = parse_asar(p)
    assert facts.file_count == 2
    assert {e["path"] for e in facts.entries} == {"main.js", "package.json"}
    texts = {f.relpath: f.text for f in corpus}
    assert "AKIAIOSFODNN7EXAMPLE" in texts["app.asar!main.js"]
    assert '"name":"demo"' in texts["app.asar!package.json"]


def test_parse_asar_rejects_bad_header(tmp_path: Path):
    p = tmp_path / "junk.asar"
    p.write_bytes(b"\x04\x00\x00\x00\xff\xff\xff\xff" + b"\x00" * 32)
    with pytest.raises(DesktopScanError):
        parse_asar(p)


def test_parse_asar_skips_unpacked_and_binary(tmp_path: Path):
    p = tmp_path / "app.asar"
    p.write_bytes(build_asar({"main.js": b"var a=1;", "logo.png": b"\x89PNG\x00"}))
    _, corpus = parse_asar(p)
    assert [f.relpath for f in corpus] == ["app.asar!main.js"]


# ---------------------------------------------------------------- PE identify

def test_parse_minimal_pe(tmp_path: Path):
    p = tmp_path / "mini.exe"
    p.write_bytes(build_pe())
    arts = load_artifacts(str(p))
    assert len(arts) == 1
    pe = arts[0].pe
    assert pe is not None
    assert pe.machine == "x86" and pe.bits == 32 and not pe.is_dotnet
    assert pe.subsystem == "windows-console"
    assert arts[0].corpus and arts[0].corpus[0].relpath.endswith("raw-strings")


def test_dotnet_pe_extracts_us_heap(tmp_path: Path):
    p = tmp_path / "managed.dll"
    p.write_bytes(build_pe(dotnet=True, us_strings=[
        "connection string: Server=db.internal;Password=hunter2",
        "https://api.contoso.internal/v2/upload",
    ]))
    arts = load_artifacts(str(p))
    pe = arts[0].pe
    assert pe is not None and pe.is_dotnet
    by_rel = {f.relpath: f.text for f in arts[0].corpus}
    assert "dotnet-us-heap" in by_rel
    assert "Password=hunter2" in by_rel["dotnet-us-heap"]


# ---------------------------------------------------------------- lenses

def _facts(dll_chars: int = 0, bits: int = 64, imports: list[str] | None = None,
           sections: list[SectionFacts] | None = None) -> PeFacts:
    return PeFacts(path="app.exe", bits=bits, dll_characteristics=dll_chars,
                   import_count=len(imports or []), imports=imports or [],
                   sections=sections or [])


def test_audit_hardening_flags_missing_mitigations():
    findings = audit_hardening(_facts(dll_chars=0x0000))
    rules = {f["rule"] for f in findings}
    assert {"desktop.pe.no-aslr", "desktop.pe.no-nx", "desktop.pe.no-cfg",
            "desktop.pe.no-high-entropy-va"} <= rules


def test_audit_hardening_clean_when_hardened():
    all_bits = 0x0040 | 0x0100 | 0x4000 | 0x0020
    findings = audit_hardening(_facts(dll_chars=all_bits))
    assert findings == []


def test_audit_hardening_packing_heuristic():
    sections = [SectionFacts(name=".packed", entropy=7.9, raw_size=100000,
                             executable=True, writable=False)]
    findings = audit_hardening(_facts(dll_chars=0x8560, imports=["kernel32.dll!exitprocess"],
                                      sections=sections))
    assert any(f["rule"] == "desktop.pe.packed-sections" for f in findings)


def test_audit_hardening_writable_executable_section():
    sections = [SectionFacts(name=".text", entropy=6.0, raw_size=4096,
                             executable=True, writable=True)]
    findings = audit_hardening(_facts(dll_chars=0x8560, imports=["kernel32.dll!a"] * 3,
                                      sections=sections))
    assert any(f["rule"] == "desktop.pe.writable-executable-section" for f in findings)


def test_scan_import_sinks():
    facts = _facts(imports=["kernel32.dll!virtualallocex",
                            "kernel32.dll!writeprocessmemory",
                            "kernel32.dll!createremotethread",
                            "urlmon.dll!urldownloadtofilea"])
    findings = scan_import_sinks(facts)
    rules = {f["rule"] for f in findings}
    assert "desktop.imports.process-injection" in rules
    assert "desktop.imports.download-exec" in rules


def test_scan_import_sinks_clean():
    facts = _facts(imports=["kernel32.dll!heapalloc", "user32.dll!messageboxw"])
    assert scan_import_sinks(facts) == []


def test_scan_dotnet_sinks():
    corpus = [SourceFile("dotnet-us-heap", Path("#US"),
                         "var f = new BinaryFormatter();\nstring url;")]
    findings = scan_dotnet_sinks(corpus)
    assert len(findings) == 1
    assert findings[0]["rule"] == "desktop.dotnet.insecure-deserialization"
    assert findings[0]["severity"] == "high"


def test_audit_electron_prefs_flags_bad_config():
    js = ("new BrowserWindow({ webPreferences: { nodeIntegration: true, "
          "contextIsolation: false, sandbox: false, webSecurity: false, "
          "preload: 'https://evil.example/preload.js' } })")
    corpus = [SourceFile("app.asar!main.js", Path("main.js"), js)]
    findings = audit_electron_prefs(corpus)
    rules = {f["rule"] for f in findings}
    assert {"desktop.electron.node-integration",
            "desktop.electron.no-context-isolation",
            "desktop.electron.sandbox-disabled",
            "desktop.electron.web-security-off",
            "desktop.electron.remote-preload"} <= rules


def test_audit_electron_prefs_clean():
    js = "new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true } })"
    corpus = [SourceFile("app.asar!main.js", Path("main.js"), js)]
    assert audit_electron_prefs(corpus) == []


def test_extract_endpoints_filters_benign_hosts():
    corpus = [SourceFile("s", Path("s"),
                         "http://schemas.microsoft.com/xsd "
                         "https://api.real-backend.internal/v1 "
                         "http://213.37.44.9:8080/beacon")]
    findings, inventory = extract_endpoints(corpus)
    assert "https://api.real-backend.internal/v1" in inventory
    assert "213.37.44.9:8080" in inventory
    assert not any("schemas.microsoft.com" in u for u in inventory)
    assert any(f["rule"] == "desktop.endpoint.cleartext-http" for f in findings)


def test_extract_endpoints_ignores_version_numbers():
    # PE/.NET string tables are full of x.y.0.0 version constants, not IPs
    corpus = [SourceFile("s", Path("s"), "5.1.0.0 6.0.0.0 10.4.0.0 8.8.8.8")]
    _, inventory = extract_endpoints(corpus)
    assert inventory == ["8.8.8.8"]


# ---------------------------------------------------------------- end to end

def test_run_desktop_scan_asar_end_to_end(tmp_path: Path):
    p = tmp_path / "app.asar"
    p.write_bytes(build_asar({
        "main.js": b"const k='AKIAIOSFODNN7EXAMPLE'; "
                   b"new BrowserWindow({webPreferences:{nodeIntegration:true}});",
        "package.json": b'{"name":"demo"}',
    }))
    report = run_desktop_scan(str(p))
    assert report["report_id"].startswith("desktop-scan-")
    kinds = {f["kind"] for f in report["findings"]}
    assert "electron_config" in kinds and "secret" in kinds
    assert report["counts_by_kind"]["electron_config"] >= 1
    # raw secret must never appear in the report
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(report)


def test_run_desktop_scan_pe_end_to_end(tmp_path: Path):
    p = tmp_path / "mini.exe"
    p.write_bytes(build_pe(dll_chars=0x0000))  # no mitigations at all
    report = run_desktop_scan(str(p))
    assert report["artifacts"][0]["machine"] == "x86"
    assert any(f["kind"] == "hardening" for f in report["findings"])


def test_run_desktop_scan_electron_directory(tmp_path: Path):
    (tmp_path / "resources").mkdir()
    (tmp_path / "resources" / "app.asar").write_bytes(
        build_asar({"main.js": b"webPreferences:{contextIsolation:false}"}))
    report = run_desktop_scan(str(tmp_path))
    assert report["artifacts"][0]["kind"] == "asar"
    assert any(f["rule"] == "desktop.electron.no-context-isolation"
               for f in report["findings"])


def test_load_artifacts_errors(tmp_path: Path):
    with pytest.raises(DesktopScanError):
        load_artifacts(str(tmp_path / "nope.exe"))
    junk = tmp_path / "notes.txt"
    junk.write_text("hello")
    with pytest.raises(DesktopScanError):
        load_artifacts(str(junk))
    empty = tmp_path / "emptydir"
    empty.mkdir()
    with pytest.raises(DesktopScanError):
        load_artifacts(str(empty))
