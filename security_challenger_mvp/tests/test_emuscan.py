"""Tests for challenger.emuscan — Weapon 9 (sandbox emulation).

The lenses are pure functions over the captured event stream, so they are
tested with synthetic events — no emulator needed. The harness gets guarded
integration tests: a hand-built PE32 (multi-import IAT, real call sequences)
and a hand-built static ELF64 (raw syscalls), both assembled byte-by-byte.
Windows PE tests skip off win32 (the auto rootfs copies host DLLs); ELF
tests run anywhere qiling runs (Linux emulation on a Windows host).
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

from challenger.emuscan import (
    EmuScanError,
    Event,
    build_minimal_hive,
    build_report,
    detect_format,
    lens_crypto,
    lens_files,
    lens_injection,
    lens_network,
    lens_persistence,
    run_emu_scan,
    _norm_alg,
    _parse_sockaddr,
    _scan_http_buffer,
)


def ev(kind: str, **data) -> Event:
    return Event(kind=kind, data=data)


# ---------------------------------------------------------------- helpers

def test_scan_http_buffer():
    buf = b"GET /login HTTP/1.1\r\nHost: api.internal\r\n\r\n"
    assert _scan_http_buffer(buf) == "http://api.internal/login"
    assert _scan_http_buffer(b"\x16\x03\x01\x00\x2e tls bytes") is None
    assert _scan_http_buffer(b"random junk") is None


def test_parse_sockaddr_ipv4():
    sa = struct.pack("<H", 2) + bytes([0x00, 0x50]) + bytes([93, 184, 216, 34]) + b"\x00" * 8
    assert _parse_sockaddr(sa) == ("93.184.216.34", 80)
    assert _parse_sockaddr(struct.pack("<H", 0x17) + b"\x00" * 26) is None  # ipv6 skipped
    assert _parse_sockaddr(b"\x02") is None


# ---------------------------------------------------------------- format detection

def _pe_header(machine: int) -> bytes:
    blob = bytearray(0x400)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", blob, 0x84, machine)
    return bytes(blob)


def test_detect_format(tmp_path: Path):
    p32 = tmp_path / "a32.exe"; p32.write_bytes(_pe_header(0x14C))
    p64 = tmp_path / "a64.exe"; p64.write_bytes(_pe_header(0x8664))
    elf = tmp_path / "a.elf"
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"; ehdr[4] = 2; ehdr[5] = 1
    struct.pack_into("<H", ehdr, 18, 0x3E)
    elf.write_bytes(bytes(ehdr))
    junk = tmp_path / "j.bin"; junk.write_bytes(b"\xde\xad\xbe\xef" * 8)

    assert detect_format(p32) == {"fmt": "pe", "bits": 32}
    assert detect_format(p64) == {"fmt": "pe", "bits": 64}
    assert detect_format(elf) == {"fmt": "elf", "bits": 64}
    with pytest.raises(EmuScanError):
        detect_format(junk)
    with pytest.raises(EmuScanError):
        run_emu_scan(str(tmp_path / "missing.exe"))
    with pytest.raises(EmuScanError):
        run_emu_scan(str(junk))


# ---------------------------------------------------------------- network lens

def test_network_cleartext_http_is_high():
    findings, endpoints = lens_network(
        [ev("net.url", url="http://api.backend.internal/login", api="ws2_32.send")])
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "high" and f["confidence"] == "high"
    assert f["rule"] == "emu.net.cleartext-http-observed"
    assert "http://api.backend.internal/login" in endpoints


def test_network_https_and_loopback_not_flagged():
    findings, endpoints = lens_network([
        ev("net.url", url="https://api.internal/v1", api="WinINet"),
        ev("net.url", url="http://127.0.0.1:8087/x", api="sendto"),
    ])
    assert findings == []
    assert len(endpoints) == 2


def test_network_download_observed_medium():
    findings, endpoints = lens_network(
        [ev("net.download", url="http://cdn.evil.example/p.exe", path="C:\\t\\p.exe",
            api="urlmon.URLDownloadToFileW")])
    assert len(findings) == 1
    assert findings[0]["rule"] == "emu.net.download-observed"
    assert findings[0]["severity"] == "medium"


def test_network_connect_host_inventory():
    findings, endpoints = lens_network([
        ev("net.connect", ip="93.184.216.34", port=80, api="connect"),
        ev("net.host", host="example.com", port=443, api="WinHttp.WinHttpConnect"),
    ])
    assert findings == []
    assert "93.184.216.34:80" in endpoints and "example.com:443" in endpoints


# ---------------------------------------------------------------- crypto lens

def test_crypto_weak_and_ecb():
    findings = lens_crypto([
        ev("crypto.alg", alg="DES", api="CryptCreateHash"),
        ev("crypto.alg", alg="AES/ECB/PKCS5Padding", api="BCryptOpenAlgorithmProvider"),
    ])
    rules = {f["rule"] for f in findings}
    assert "emu.crypto.weak-alg-observed" in rules
    assert "emu.crypto.ecb-mode-observed" in rules


def test_crypto_strong_ignored_and_dedupe():
    assert lens_crypto([ev("crypto.alg", alg="SHA256", api="x"),
                        ev("crypto.alg", alg="AES-128", api="y")]) == []
    findings = lens_crypto([ev("crypto.alg", alg="MD5", api="CryptCreateHash")] * 5)
    assert len(findings) == 1
    assert _norm_alg("DESede/CBC/PKCS5Padding") == "DESEDE"
    assert _norm_alg("AES-128") == "AES"


# ---------------------------------------------------------------- files lens

def test_files_private_key_read():
    findings = lens_files(
        [ev("file.open", path="C:\\Users\\victim\\.ssh\\id_rsa", mode="read", api="openat")])
    assert len(findings) == 1
    assert findings[0]["rule"] == "emu.file.private-key-read"
    assert findings[0]["severity"] == "medium"


def test_files_startup_and_hosts_write_high():
    findings = lens_files([
        ev("file.open", mode="write", api="kernel32.CreateFileW",
           path="C:\\Users\\v\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.bat"),
        ev("file.open", mode="write", api="kernel32.CreateFileW",
           path="C:\\Windows\\System32\\drivers\\etc\\hosts"),
        ev("file.open", mode="read", api="open", path="/etc/hostname"),
    ])
    rules = {f["rule"]: f for f in findings}
    assert rules["emu.file.startup-persistence-write"]["severity"] == "high"
    assert rules["emu.file.hosts-file-write"]["severity"] == "high"
    assert len(findings) == 2


# ---------------------------------------------------------------- injection + persistence lenses

def test_injection_observed():
    findings = lens_injection([
        ev("process.inject", api="kernel32.CreateRemoteThread", start_addr="0x401000")])
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rule"] == "emu.inject.remote-thread-observed"


def test_injection_alloc_write_chain_only():
    findings = lens_injection([
        ev("process.alloc_ex", api="kernel32.VirtualAllocEx", size=4096, protect="0x40"),
        ev("process.write_ex", api="kernel32.WriteProcessMemory", size=512)])
    assert len(findings) == 1
    assert findings[0]["rule"] == "emu.inject.alloc-write-chain"
    assert findings[0]["severity"] == "medium"


def test_persistence_run_key():
    findings = lens_persistence([
        ev("reg.create", subkey="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
           api="advapi32.RegCreateKeyExW"),
        ev("reg.create", subkey="Software\\Classes\\xyz", api="advapi32.RegCreateKeyExW")])
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["rule"] == "emu.persistence.run-key-observed"


def test_build_report_shape():
    events = [ev("net.url", url="http://h.internal/x", api="send"),
              ev("crypto.alg", alg="RC4", api="BCryptOpenAlgorithmProvider")]
    report = build_report(target="a.exe",
                          meta={"outcome": "exited", "api_calls": 2}, events=events,
                          duration_s=3.0)
    assert report["counts_by_severity"]["high"] == 2
    assert report["stats"]["events"] == 2
    assert report["endpoints"] == ["http://h.internal/x"]


# ---------------------------------------------------------------- synthetic fixtures

def build_pe32(code: bytes, imports: list[tuple[str, list[str]]],
               data_blobs: list[bytes] | None = None) -> tuple[bytes, dict]:
    """Minimal PE32 with a real import table. Returns (pe_bytes, addrs)
    where addrs maps (dll, fn) -> IAT slot VA and f"data{i}" -> blob VA."""
    imagebase = 0x400000
    text_rva, text_off, text_size = 0x1000, 0x200, 0x2000

    def rva(off: int) -> int:  # .text section offset -> RVA
        return text_rva + off

    # ---- layout import tables (cursor is an OFFSET inside .text)
    cursor = 0x400
    ilt, iat, hint, dllname = {}, {}, {}, {}
    for dll, funcs in imports:
        ilt[dll] = cursor; cursor += 4 * (len(funcs) + 1)
        iat[dll] = cursor; cursor += 4 * (len(funcs) + 1)
        for fn in funcs:
            hint[(dll, fn)] = cursor
            cursor += 2 + len(fn) + 1
            cursor += cursor & 1
        dllname[dll] = cursor
        cursor += len(dll) + 1
        cursor += cursor & 1
    desc_off = cursor
    cursor += 20 * (len(imports) + 1)
    cursor = (cursor + 15) & ~15
    data_offs = []
    for blob in (data_blobs or []):
        data_offs.append(cursor)
        cursor += (len(blob) + 15) & ~15

    # ---- fill section (offsets), writing RVAs into table entries
    text = bytearray(text_size)
    text[:len(code)] = code
    for dll, funcs in imports:
        for i, fn in enumerate(funcs):
            struct.pack_into("<I", text, ilt[dll] + 4 * i, rva(hint[(dll, fn)]))
            struct.pack_into("<I", text, iat[dll] + 4 * i, rva(hint[(dll, fn)]))
            struct.pack_into("<H", text, hint[(dll, fn)], 0)
            start = hint[(dll, fn)] + 2
            text[start: start + len(fn)] = fn.encode()
        text[dllname[dll]: dllname[dll] + len(dll)] = dll.encode()
        struct.pack_into("<IIIII", text, desc_off,
                         rva(ilt[dll]), 0, 0, rva(dllname[dll]), rva(iat[dll]))
        desc_off += 20
    for off, blob in zip(data_offs, data_blobs or []):
        text[off: off + len(blob)] = blob

    # ---- headers
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x10B)                 # PE32
    struct.pack_into("<I", opt, 4, text_size)             # SizeOfCode
    struct.pack_into("<I", opt, 16, text_rva)             # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, imagebase)
    struct.pack_into("<I", opt, 32, 0x1000)               # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)                # FileAlignment
    struct.pack_into("<I", opt, 56, 0x4000)               # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)                # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)                    # console
    struct.pack_into("<H", opt, 70, 0x8160)               # DllCharacteristics
    struct.pack_into("<I", opt, 92, 16)                   # NumberOfRvaAndSizes
    import_dir_rva = rva(desc_off - 20 * len(imports))
    struct.pack_into("<II", opt, 96 + 8, import_dir_rva, 20 * (len(imports) + 1))
    sect = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva,
                       text_size, text_off, 0, 0, 0, 0, 0x60000020)
    headers = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sect).ljust(0x200, b"\x00")

    addrs = {(dll, fn): imagebase + rva(iat[dll]) + 4 * i
             for dll, funcs in imports for i, fn in enumerate(funcs)}
    for i, off in enumerate(data_offs):
        addrs[f"data{i}"] = imagebase + rva(off)
    return headers + bytes(text), addrs


def build_elf64(code: bytes) -> bytes:
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"; ehdr[4] = 2; ehdr[5] = 1; ehdr[6] = 1
    struct.pack_into("<H", ehdr, 16, 2)                   # ET_EXEC
    struct.pack_into("<H", ehdr, 18, 0x3E)                # x86-64
    struct.pack_into("<I", ehdr, 20, 1)
    base = 0x400000
    struct.pack_into("<Q", ehdr, 24, base + 0x1000)
    struct.pack_into("<Q", ehdr, 32, 64)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<H", ehdr, 54, 56)
    struct.pack_into("<H", ehdr, 56, 1)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, 0x2000, 0x2000, 0x1000)
    return (bytes(ehdr) + ph).ljust(0x1000, b"\x00") + code.ljust(0x1000, b"\x00")


def asm_elf64_network(sa: bytes, buf: bytes) -> bytes:
    code = bytearray()
    leas: list[tuple[int, str]] = []
    labels: dict[str, int] = {}

    def emit(b: bytes) -> None:
        code.extend(b)

    # socket(AF_INET=2, SOCK_STREAM=1, 0)
    emit(b"\xBF\x02\x00\x00\x00")          # mov edi, 2
    emit(b"\xBE\x01\x00\x00\x00")          # mov esi, 1
    emit(b"\x31\xD2")                      # xor edx, edx
    emit(b"\xB8\x29\x00\x00\x00")          # mov eax, 41
    emit(b"\x0F\x05")                      # syscall
    emit(b"\x89\xC3")                      # mov ebx, eax  (fd)
    # connect(fd, sa, 16)
    emit(b"\x89\xDF")                      # mov edi, ebx
    emit(b"\x48\x8D\x35"); leas.append((len(code), "sa")); emit(b"\x00\x00\x00\x00")
    emit(b"\xBA\x10\x00\x00\x00")          # mov edx, 16
    emit(b"\xB8\x2A\x00\x00\x00")          # mov eax, 42
    emit(b"\x0F\x05")
    # sendto(fd, buf, len, 0, NULL, 0)
    emit(b"\x89\xDF")
    emit(b"\x48\x8D\x35"); leas.append((len(code), "buf")); emit(b"\x00\x00\x00\x00")
    emit(b"\xBA" + struct.pack("<I", len(buf)))
    emit(b"\x45\x31\xD2")                  # xor r10d, r10d
    emit(b"\x45\x31\xC0")                  # xor r8d, r8d
    emit(b"\x45\x31\xC9")                  # xor r9d, r9d
    emit(b"\xB8\x2C\x00\x00\x00")          # mov eax, 44
    emit(b"\x0F\x05")
    # exit(0)
    emit(b"\xB8\x3C\x00\x00\x00")          # mov eax, 60
    emit(b"\x31\xFF")                      # xor edi, edi
    emit(b"\x0F\x05")

    labels["sa"] = len(code); emit(sa)
    labels["buf"] = len(code); emit(buf)
    for pos, label in leas:
        struct.pack_into("<i", code, pos, labels[label] - (pos + 4))
    return bytes(code)


# ---------------------------------------------------------------- integration (qiling)

qiling = pytest.importorskip("qiling", reason="emu extra not installed")

SA_INET = struct.pack("<H", 2) + bytes([0x00, 0x50]) + bytes([93, 184, 216, 34]) + b"\x00" * 8
HTTP_BUF = b"GET /login HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n"


@pytest.fixture(scope="module")
def pe_rootfs(tmp_path_factory):
    if sys.platform != "win32":
        pytest.skip("Windows rootfs preparation needs a Windows host")
    from challenger.emuscan import ensure_windows_rootfs
    base = tmp_path_factory.mktemp("emurootfs")
    return ensure_windows_rootfs(base, arch32=True)


def test_pe_exitprocess_typed_params(tmp_path: Path, pe_rootfs: Path):
    """call [IAT] (proper stdcall) -> typed params resolve -> clean exit 42."""
    code = (b"\x6A\x2A"                                # push 42
            b"\xFF\x15" + b"EXIT")                     # call [ExitProcess]
    imports = [("kernel32.dll", ["ExitProcess"])]
    _, addrs = build_pe32(code, imports)
    code = code.replace(b"EXIT", struct.pack("<I", addrs[("kernel32.dll", "ExitProcess")]))
    pe, _ = build_pe32(code, imports)
    target = tmp_path / "exit42.exe"
    target.write_bytes(pe)

    report = run_emu_scan(str(target), rootfs=str(pe_rootfs), timeout_s=15)
    s = report["session"]
    assert s["outcome"] == "exited"
    assert s["exit_code"] == 42
    assert any(e["kind"] == "process.exit" and e.get("code") == 42
               for e in report["event_log"])
    assert report["report_id"].startswith("emu-scan-")


def test_pe_network_events(tmp_path: Path, pe_rootfs: Path):
    """connect()+send() with a cleartext HTTP request -> observed HIGH."""
    code = bytearray()
    code += b"\x6A\x10"                                # push 16
    code += b"\x68" + b"SAAD"                          # push sa_va (patched below)
    code += b"\x6A\x07"                                # push 7 (fake fd)
    code += b"\xFF\x15" + b"CONN"                      # call [connect]
    code += b"\x6A\x00"                                # push 0
    code += b"\x68" + struct.pack("<I", len(HTTP_BUF))  # push len
    code += b"\x68" + b"BUFA"                          # push buf_va
    code += b"\x6A\x07"                                # push 7
    code += b"\xFF\x15" + b"SEND"                      # call [send]
    code += b"\x6A\x00"                                # push 0
    code += b"\xFF\x15" + b"EXIT"                      # call [ExitProcess]

    imports = [("ws2_32.dll", ["connect", "send"]), ("kernel32.dll", ["ExitProcess"])]
    pe, addrs = build_pe32(bytes(code), imports, data_blobs=[SA_INET, HTTP_BUF])
    code = code.replace(b"SAAD", struct.pack("<I", addrs["data0"]))
    code = code.replace(b"BUFA", struct.pack("<I", addrs["data1"]))
    code = code.replace(b"CONN", struct.pack("<I", addrs[("ws2_32.dll", "connect")]))
    code = code.replace(b"SEND", struct.pack("<I", addrs[("ws2_32.dll", "send")]))
    code = code.replace(b"EXIT", struct.pack("<I", addrs[("kernel32.dll", "ExitProcess")]))
    pe, addrs = build_pe32(bytes(code), imports, data_blobs=[SA_INET, HTTP_BUF])
    target = tmp_path / "net.exe"
    target.write_bytes(pe)

    report = run_emu_scan(str(target), rootfs=str(pe_rootfs), timeout_s=15)
    kinds = [e["kind"] for e in report["event_log"]]
    assert "net.connect" in kinds
    conn = next(e for e in report["event_log"] if e["kind"] == "net.connect")
    assert conn["ip"] == "93.184.216.34" and conn["port"] == 80
    urls = [e["url"] for e in report["event_log"] if e["kind"] == "net.url"]
    assert "http://93.184.216.34/login" in urls
    high = [f for f in report["findings"] if f["rule"] == "emu.net.cleartext-http-observed"]
    assert high and high[0]["severity"] == "high"
    assert report["session"]["outcome"] == "exited"


def test_pe_injection_and_key_read(tmp_path: Path, pe_rootfs: Path):
    """CreateRemoteThread (replacement) + CreateFileW on a .key (ENTER)."""
    path_w = "C:\\test\\server.key".encode("utf-16-le") + b"\x00\x00"
    code = bytearray()
    # CreateRemoteThread(0x1337, 0, 0, 0x401000, 0, 0, 0)
    for val in (0, 0, 0, 0x401000, 0, 0, 0x1337):
        code += b"\x68" + struct.pack("<I", val)
    code += b"\xFF\x15" + b"CRTM"
    # CreateFileW(path, GENERIC_READ, 0, 0, OPEN_EXISTING=3, 0, 0)
    code += b"\x6A\x00"                                # hTemplateFile
    code += b"\x6A\x00"                                # dwFlagsAndAttributes
    code += b"\x6A\x03"                                # OPEN_EXISTING
    code += b"\x6A\x00"                                # lpSecurityAttributes
    code += b"\x6A\x00"                                # dwShareMode
    code += b"\x68" + struct.pack("<I", 0x80000000)     # GENERIC_READ
    code += b"\x68" + b"PATA"                          # lpFileName
    code += b"\xFF\x15" + b"CFIW"
    # ExitProcess(0)
    code += b"\x6A\x00"
    code += b"\xFF\x15" + b"EXIT"

    imports = [("kernel32.dll", ["CreateFileW", "CreateRemoteThread", "ExitProcess"])]
    pe, addrs = build_pe32(bytes(code), imports, data_blobs=[path_w])
    code = code.replace(b"PATA", struct.pack("<I", addrs["data0"]))
    code = code.replace(b"CRTM", struct.pack("<I", addrs[("kernel32.dll", "CreateRemoteThread")]))
    code = code.replace(b"CFIW", struct.pack("<I", addrs[("kernel32.dll", "CreateFileW")]))
    code = code.replace(b"EXIT", struct.pack("<I", addrs[("kernel32.dll", "ExitProcess")]))
    pe, addrs = build_pe32(bytes(code), imports, data_blobs=[path_w])
    target = tmp_path / "inj.exe"
    target.write_bytes(pe)

    report = run_emu_scan(str(target), rootfs=str(pe_rootfs), timeout_s=15)
    kinds = [e["kind"] for e in report["event_log"]]
    assert "process.inject" in kinds
    assert any(e["kind"] == "file.open" and "server.key" in e.get("path", "")
               for e in report["event_log"])
    rules = {f["rule"] for f in report["findings"]}
    assert "emu.inject.remote-thread-observed" in rules
    assert "emu.file.private-key-read" in rules
    assert report["session"]["outcome"] == "exited"


def test_elf64_static_exit(tmp_path: Path):
    code = (b"\xB8\x3C\x00\x00\x00"      # mov eax, 60 (exit)
            b"\x48\x31\xFF"              # xor rdi, rdi
            b"\x0F\x05")                 # syscall
    target = tmp_path / "tiny.elf"
    target.write_bytes(build_elf64(code))
    report = run_emu_scan(str(target), timeout_s=15)
    assert report["session"]["outcome"] == "exited"
    assert report["session"]["exit_code"] == 0
    assert report["session"]["format"] == "elf"


def test_elf64_network_events(tmp_path: Path):
    """Static ELF doing socket/connect/sendto over emulated syscalls.

    Also proves the sandbox promise: qiling's own posix socket syscalls use
    REAL host sockets — emu-scan replaces them, so nothing crosses a wire.
    """
    target = tmp_path / "net.elf"
    target.write_bytes(build_elf64(asm_elf64_network(SA_INET, HTTP_BUF)))
    report = run_emu_scan(str(target), timeout_s=15)
    kinds = [e["kind"] for e in report["event_log"]]
    assert "net.connect" in kinds
    conn = next(e for e in report["event_log"] if e["kind"] == "net.connect")
    assert conn["ip"] == "93.184.216.34" and conn["port"] == 80
    urls = [e["url"] for e in report["event_log"] if e["kind"] == "net.url"]
    assert "http://93.184.216.34/login" in urls
    assert any(f["rule"] == "emu.net.cleartext-http-observed"
               for f in report["findings"])
    assert report["session"]["outcome"] == "exited"
