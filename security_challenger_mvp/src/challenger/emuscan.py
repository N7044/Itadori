"""Emulated evidence scanning: run a binary in a sandboxed CPU emulator and
report what it was observed doing — network, crypto, file, process, and
persistence behavior — without ever executing it natively.

Ninth weapon. The static weapons answer "what COULD this artifact do";
runtime-scan answers "what did it do LIVE on this host"; emu-scan answers
"what did it do INSIDE A SANDBOX": the binary's own instructions execute on
an emulated CPU (the qiling pip library — a Python binary-emulation
framework, fully local and offline; nothing external is invoked or named in
reports) while first-party API/syscall hooks record behavior events.

Sandbox guarantees:
  - Windows targets: qiling's own API implementations fake success for
    hooked calls (its ws2_32 connect parses the sockaddr and returns 0 —
    no host socket is ever created).
  - POSIX targets: qiling's default socket syscalls would create REAL host
    sockets, so emu-scan REPLACES the whole socket family (socket, connect,
    sendto, bind, listen, accept, recvfrom, recv) with first-party fakes.
    Emulated traffic never crosses a wire.
  - File opens map into the emulation rootfs, never arbitrary host paths.

Targets: local PE32/PE32+ (.exe/.dll) and Linux ELF x86/x86-64 binaries.
Mach-O is detected but needs a user-supplied macOS rootfs (--rootfs).

Windows rootfs: PE emulation needs Windows DLLs + registry hives. emu-scan
prepares one natively under data/emu-rootfs/<arch>_windows: DLLs copied
from the host C:\\Windows (SysWOW64 for 32-bit targets), registry hives
hand-crafted minimal hives (native byte layout, no elevation needed) plus
the readable Default-user NTUSER.DAT. No admin, no network, no downloads.

Lenses (pure functions over the captured event stream):
  1. network      — connections/URLs observed; cleartext HTTP is HIGH;
                    downloads observed via urlmon are MEDIUM
  2. crypto       — weak algorithms/modes observed in use (DES/RC4/MD5/ECB)
  3. files        — private-key reads, startup-folder and hosts-file writes
  4. injection    — process-injection APIs observed (CreateRemoteThread, ...)
  5. persistence  — registry Run-key creation observed
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TOOL = "challenger-emu-scan"


class EmuScanError(Exception):
    """User-facing failure: bad input, unsupported target, missing rootfs."""


def _require_qiling():
    try:
        import qiling  # noqa: F401
    except ImportError as exc:
        raise EmuScanError(
            "Emulation requires the optional 'emu' extra: "
            "uv sync --extra emu  (or: pip install qiling)"
        ) from exc


# ---------------------------------------------------------------- events

@dataclass
class Event:
    kind: str
    data: dict
    ts: float = field(default_factory=time.time)


# ---------------------------------------------------------------- format detection

def detect_format(target: Path) -> dict:
    """Sniff the binary format/arch from magic bytes. Raises on unknown."""
    blob = target.read_bytes()[:0x400]
    if len(blob) < 4:
        raise EmuScanError(f"file too small to be an executable: {target}")
    if blob[:2] == b"MZ":
        if len(blob) < 0x40:
            raise EmuScanError("truncated DOS header")
        pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
        if pe_off + 6 > len(blob):
            # headers beyond our sniff window; re-read a bigger chunk
            blob = target.read_bytes()[: pe_off + 0x200]
        if blob[pe_off:pe_off + 4] != b"PE\x00\x00":
            raise EmuScanError("MZ file without a PE signature")
        machine = struct.unpack_from("<H", blob, pe_off + 4)[0]
        if machine == 0x14C:
            return {"fmt": "pe", "bits": 32}
        if machine == 0x8664:
            return {"fmt": "pe", "bits": 64}
        raise EmuScanError(f"unsupported PE machine type 0x{machine:04x} "
                           "(only x86 and x86-64 are emulated)")
    if blob[:4] == b"\x7fELF":
        ei_class, _ei_data = blob[4], blob[5]
        machine = struct.unpack_from("<H", blob, 18)[0]
        if ei_class == 1 and machine == 0x03:
            return {"fmt": "elf", "bits": 32}
        if ei_class == 2 and machine == 0x3E:
            return {"fmt": "elf", "bits": 64}
        raise EmuScanError(f"unsupported ELF class/machine (class={ei_class}, "
                           f"machine=0x{machine:04x}); only x86 and x86-64")
    if blob[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe"):
        raise EmuScanError(
            "Mach-O detected: macOS emulation needs a user-supplied rootfs "
            "with macOS system libraries; re-run with --rootfs <dir>")
    raise EmuScanError(f"unrecognized binary format: {target} "
                       "(expected PE .exe/.dll or Linux ELF)")


# ---------------------------------------------------------------- windows rootfs

# A minimal, valid, hand-built registry hive: 4096-byte regf base block +
# one hbin containing a single empty root nk cell and a free cell. Parses
# cleanly with the python-registry library qiling uses, so PE emulation
# needs no elevated `reg save` and no downloads. Content is intentionally
# empty: hooked registry APIs answer "key not found", which is the honest
# sandbox default.
def build_minimal_hive(root_name: bytes = b"ROOT") -> bytes:
    nk = bytearray(0x50)
    nk[0:2] = b"nk"
    struct.pack_into("<H", nk, 2, 0x002C)          # root | no_delete | ascii name
    struct.pack_into("<i", nk, 0x14, -1)           # parent
    struct.pack_into("<ii", nk, 0x20, -1, -1)      # subkey lists
    struct.pack_into("<i", nk, 0x2C, -1)           # value list
    struct.pack_into("<i", nk, 0x30, -1)           # security
    struct.pack_into("<i", nk, 0x34, -1)           # class
    struct.pack_into("<H", nk, 0x4C, len(root_name))
    nk += root_name
    nk_size = (len(nk) + 7) & ~7
    cell = struct.pack("<i", -nk_size) + bytes(nk).ljust(nk_size, b"\x00")

    hbin_size = 4096
    hbin = bytearray(hbin_size)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 4, 0)
    struct.pack_into("<I", hbin, 8, hbin_size)
    hbin[0x20:0x20 + len(cell)] = cell
    struct.pack_into("<i", hbin, 0x20 + nk_size, hbin_size - 0x20 - nk_size)

    base = bytearray(4096)
    base[0:4] = b"regf"
    struct.pack_into("<II", base, 4, 1, 1)         # sequence numbers
    struct.pack_into("<II", base, 0x14, 1, 5)      # major/minor version
    struct.pack_into("<II", base, 0x1C, 0, 1)      # type, format
    struct.pack_into("<I", base, 0x24, 0x20)       # root cell offset
    struct.pack_into("<I", base, 0x28, hbin_size)  # bins size
    struct.pack_into("<I", base, 0x2C, 1)          # clustering
    csum = 0
    for i in range(0, 0x1FC, 4):
        csum ^= struct.unpack_from("<I", base, i)[0]
    struct.pack_into("<I", base, 0x1FC, csum)
    return bytes(base) + bytes(hbin)


_WINDOWS_DLLS = (
    "kernel32.dll", "ntdll.dll", "KernelBase.dll", "mscoree.dll",
    "ucrtbase.dll", "user32.dll", "gdi32.dll", "ole32.dll", "oleaut32.dll",
    "advapi32.dll", "bcrypt.dll", "crypt32.dll", "msvcrt.dll", "sechost.dll",
    "rpcrt4.dll", "shlwapi.dll", "shell32.dll", "ws2_32.dll", "wininet.dll",
    "winhttp.dll", "urlmon.dll", "dnsapi.dll", "iphlpapi.dll", "secur32.dll",
    "sspicli.dll", "netapi32.dll", "psapi.dll", "version.dll", "winmm.dll",
    "imm32.dll", "kernel.appcore.dll", "msvcp_win.dll", "profapi.dll",
    "cryptbase.dll", "bcryptprimitives.dll", "apisetschema.dll",
    "comctl32.dll", "wldap32.dll", "normaliz.dll",
    # networking / system DLLs real apps commonly import (missing ones make
    # qiling's loader fail hard on Windows hosts — keep coverage broad)
    "mswsock.dll", "wshtcpip.dll", "rasadhlp.dll", "winrnr.dll", "napinsp.dll",
    "pnrpnsp.dll", "nlaapi.dll", "fwpuclnt.dll", "dhcpcsvc.dll", "dhcpcsvc6.dll",
    "netutils.dll", "srvcli.dll", "wkscli.dll", "logoncli.dll", "samcli.dll",
    "ntlanman.dll", "drprov.dll", "davclnt.dll", "wevtapi.dll", "sfc_os.dll",
    "wtsapi32.dll", "dbghelp.dll", "dbgcore.dll", "pdh.dll", "powrprof.dll",
    "cfgmgr32.dll", "devobj.dll", "setupapi.dll", "wintrust.dll", "rsaenh.dll",
    "ncrypt.dll", "ncryptprov.dll", "cryptsp.dll", "kerberos.dll", "samlib.dll",
    "dpapi.dll", "virtdisk.dll", "wlanapi.dll",
    # C/C++ runtime + legacy console-support DLLs: real System32 tools import
    # these (fc.exe -> ulib.dll; attrib/cacls -> msvcp140 C++ ctors). Missing
    # providers leave IAT slots unbound no matter how good the fixup is.
    "ulib.dll", "frame.dll",
    "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
    "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll",
    "vcruntime140.dll", "vcruntime140_1.dll", "concrt140.dll",
)

_ROOTFS_LAYOUT = 3  # bump when the DLL set / layout changes -> rebuild


def ensure_windows_rootfs(base_dir: Path, *, arch32: bool) -> Path:
    """Prepare (once) a Windows emulation rootfs from host files.

    DLLs come from C:\\Windows\\System32 (64-bit) or C:\\Windows\\SysWOW64
    (32-bit targets); registry = five crafted minimal hives plus the
    readable Default-user NTUSER.DAT (crafted fallback when unreadable).
    """
    if not __import__("sys").platform == "win32":
        raise EmuScanError(
            "automatic Windows rootfs preparation needs a Windows host "
            "(it copies system DLLs); on other hosts pass --rootfs <dir>")

    name = "x86_windows" if arch32 else "x8664_windows"
    rootfs = base_dir / name
    marker = rootfs / ".emu-rootfs.json"
    if marker.is_file():
        try:
            if json.loads(marker.read_text(encoding="utf-8")).get("layout") == _ROOTFS_LAYOUT:
                return rootfs
        except (OSError, json.JSONDecodeError):
            pass  # unreadable marker -> rebuild

    win_dir = rootfs / "Windows"
    # qiling hardcodes winsys = Windows\System32 for BOTH architectures — its
    # example rootfs ships 32-bit DLLs in x86_windows/Windows/System32. The
    # System32 dir must therefore hold DLLs matching the EMULATED arch:
    # 32-bit targets get host SysWOW64 content, 64-bit targets host System32.
    dll_dir = win_dir / "System32"
    reg_dir = win_dir / "registry"
    dll_dir.mkdir(parents=True, exist_ok=True)
    reg_dir.mkdir(parents=True, exist_ok=True)

    host_dll_dir = Path(r"C:\Windows\SysWOW64" if arch32 else r"C:\Windows\System32")
    copied = 0
    for dll in _WINDOWS_DLLS:
        src = host_dll_dir / dll
        if src.is_file():
            shutil.copy2(src, dll_dir / dll)
            copied += 1
    if copied < 4:
        raise EmuScanError(
            f"could not populate {dll_dir} from {host_dll_dir} — "
            "is this a Windows host?")

    hive = build_minimal_hive()
    for hive_name in ("SECURITY", "SAM", "SOFTWARE", "SYSTEM", "HARDWARE"):
        (reg_dir / hive_name).write_bytes(hive)
    ntuser_src = Path(r"C:\Users\Default\NTUSER.DAT")
    try:
        shutil.copy2(ntuser_src, reg_dir / "NTUSER.DAT")
        ntuser = "host-default-profile"
    except OSError:
        (reg_dir / "NTUSER.DAT").write_bytes(hive)
        ntuser = "crafted-minimal"

    marker.write_text(json.dumps({
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "layout": _ROOTFS_LAYOUT,
        "arch": "x86" if arch32 else "x86-64",
        "dlls_copied": copied,
        "ntuser": ntuser,
    }, indent=2), encoding="utf-8")
    return rootfs


# ---------------------------------------------------------------- import fixup
#
# qiling 1.4.6's api-set redirect only scans ntdll/kernelbase/ucrtbase for
# candidate symbols; an api-ms-win-* import whose symbol lives anywhere else
# (kernel32 legacy, toolhelp, crypt32, secur32, ...) is left UNBOUND — the
# IAT slot keeps the raw thunk RVA and the first call jumps into the void
# (UC_ERR_FETCH_UNMAPPED at a tiny RIP with 0 API calls; observed on every
# real Windows 11 System32 binary). This post-load pass walks the target's
# import table, finds slots that still do not point at mapped emulated
# memory, and binds them to the real export — searching every DLL in the
# rootfs and loading the provider on demand.

_DLL_PREFERENCE = (
    "kernelbase.dll", "kernel32.dll", "ntdll.dll", "ucrtbase.dll",
    "msvcrt.dll", "advapi32.dll", "sechost.dll", "crypt32.dll",
    "bcrypt.dll", "secur32.dll", "sspicli.dll", "ws2_32.dll",
    "mswsock.dll", "iphlpapi.dll", "dnsapi.dll", "winhttp.dll",
    "wininet.dll", "urlmon.dll", "rpcrt4.dll", "shlwapi.dll",
    "netapi32.dll", "user32.dll", "gdi32.dll", "ole32.dll",
    "oleaut32.dll", "shell32.dll", "version.dll", "psapi.dll",
    "dbghelp.dll", "setupapi.dll", "wintrust.dll", "ncrypt.dll",
    "kerberos.dll", "wldap32.dll",
)

_ExportInfo = dict  # name_bytes -> forwarder string (None = real code)

_EXPORT_CACHE: dict[str, list[tuple[str, _ExportInfo]]] = {}
_IMPORT_CACHE: dict[str, tuple[int, list]] = {}


def _rootfs_exports(dll_dir: Path) -> list[tuple[str, _ExportInfo]]:
    """(dll_name_casefold, {export_name: forwarder|None}) for every DLL in
    the rootfs, ordered by _DLL_PREFERENCE. Cached per process (DLL set is
    immutable once the rootfs marker is written)."""
    key = str(dll_dir)
    cached = _EXPORT_CACHE.get(key)
    if cached is not None:
        return cached
    import pefile
    entries: dict[str, _ExportInfo] = {}
    for dll in sorted(dll_dir.glob("*.dll")):
        try:
            pe = pefile.PE(str(dll), fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            info: _ExportInfo = {}
            dee = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            for s in (dee.symbols if dee else ()):
                if s.name:
                    fwd = s.forwarder.decode("latin-1") if s.forwarder else None
                    info[s.name] = fwd
            entries[dll.name.casefold()] = info
            pe.close()
        except Exception:
            continue
    ordered = [(n, entries[n]) for n in _DLL_PREFERENCE if n in entries]
    ordered += [(n, s) for n, s in entries.items() if n not in _DLL_PREFERENCE]
    _EXPORT_CACHE[key] = ordered
    return ordered


def _image_imports(path: str) -> tuple[int, list]:
    """(preferred_image_base, [(importing_dll, [(name_bytes|None, iat_rva)])])
    for one PE file. Cached — image files never change mid-run."""
    cached = _IMPORT_CACHE.get(path)
    if cached is not None:
        return cached
    import pefile
    out: list = []
    pe = pefile.PE(path)
    dee = getattr(pe, "DIRECTORY_ENTRY_IMPORT", None)
    for entry in (dee or ()):
        out.append((entry.dll.decode("latin-1").casefold(),
                    [(i.name, i.address - pe.OPTIONAL_HEADER.ImageBase)
                     for i in entry.imports]))
    result = (pe.OPTIONAL_HEADER.ImageBase, out)
    pe.close()
    _IMPORT_CACHE[path] = result
    return result


def _fixup_unresolved_imports(ql, dll_dir: Path) -> dict[str, Any]:
    """Bind every import slot in every loaded image that still points at
    unmapped memory. Follows export forwarders (kernel32!X is often a
    forward/jmp-thunk to KernelBase!X on Win10/11 — binding to the thunk
    just relocates the crash). Loads provider DLLs on demand and re-scans
    while progress is made (a freshly loaded DLL has unbound slots too)."""
    exports = _rootfs_exports(dll_dir)
    iat = ql.loader.import_address_table
    ptrfmt, ptrsz = ("<Q", 8) if ql.arch.bits == 64 else ("<I", 4)

    def ensure_loaded(dll: str) -> bool:
        if dll in iat:
            return True
        try:
            return bool(ql.loader.load_dll(dll))
        except Exception:
            return False

    def resolve(name: bytes, depth: int = 0) -> int | None:
        if depth > 6:
            return None
        ordered = [n for n in _DLL_PREFERENCE if n in iat]
        ordered += [n for n in iat if n not in _DLL_PREFERENCE]
        # real (non-forwarded) export in an already-loaded DLL
        for dll in ordered:
            syms = iat.get(dll)
            if syms and name in syms:
                info = dict(exports).get(dll)
                if info is None or info.get(name) is None:
                    return syms[name]
        # forwarder chain, then on-demand load from the rootfs
        for prov, info in exports:
            if name not in info:
                continue
            fwd = info[name]
            if fwd:
                dll2, _, func2 = fwd.partition(".")
                dll2 = dll2.casefold()
                if not dll2.endswith(".dll"):
                    dll2 += ".dll"
                if dll2.startswith("api-ms-"):
                    continue  # virtual contract — another provider wins
                if not ensure_loaded(dll2):
                    continue
                addr = iat.get(dll2, {}).get(func2.encode("latin-1"))
                if addr:
                    finfo = dict(exports).get(dll2)
                    if finfo is None or finfo.get(func2.encode("latin-1")) is None:
                        return addr
                continue
            if not ensure_loaded(prov):
                continue
            addr = iat.get(prov, {}).get(name)
            if addr:
                return addr
        return None

    fixed, unresolved = 0, set()
    # "Already bound" must mean "points inside a LOADED IMAGE". A raw thunk
    # RVA left in an unbound slot is a small number (e.g. 0x7c6a) that falls
    # inside qiling's low structure page (TEB/PEB region, mapped RWX) — both
    # a plain "mapped" test and an "executable perms" test misclassify it as
    # bound, and the first call jumps into the void (fc.exe via ulib.dll,
    # ipconfig.exe __security_init_cookie IAT call, 2026-11-21). All real
    # exports — code AND data — live inside some loaded image's
    # [base, base+SizeOfImage), so that is the only honest bound test.
    import pefile as _pefile
    _size_cache: dict[str, int] = {}

    def _image_ranges() -> list[tuple[int, int]]:
        ranges = []
        for im in ql.loader.images:
            size = _size_cache.get(im.path)
            if size is None:
                try:
                    _pe = _pefile.PE(im.path, fast_load=True)
                    size = _pe.OPTIONAL_HEADER.SizeOfImage
                    _pe.close()
                except Exception:
                    size = 0
                _size_cache[im.path] = size
            if size:
                ranges.append((im.base, im.base + size))
        return ranges

    for _pass in range(6):
        ranges = _image_ranges()  # refresh: providers load on demand

        def _is_bound(val: int) -> bool:
            return any(b <= val < e for b, e in ranges)

        pass_fixed = 0
        for img in list(ql.loader.images):
            try:
                preferred, descriptors = _image_imports(img.path)
            except Exception:
                continue
            for _dll, imports in descriptors:
                for name, iat_rva in imports:
                    if name is None:  # ordinal import: cannot rebind by name
                        continue
                    slot = img.base + iat_rva
                    try:
                        val = struct.unpack(ptrfmt, ql.mem.read(slot, ptrsz))[0]
                    except Exception:
                        continue
                    if _is_bound(val):
                        continue  # bound fine (qiling redirect worked)
                    addr = resolve(name)
                    if addr is None:
                        unresolved.add(name.decode("latin-1", "replace"))
                        continue
                    ql.mem.write(slot, struct.pack(ptrfmt, addr))
                    pass_fixed += 1
        fixed += pass_fixed
        if not pass_fixed:
            break
    return {"fixed": fixed, "unresolved": sorted(unresolved)}


# ---------------------------------------------------------------- shared helpers

_HTTP_VERBS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
               b"OPTIONS ", b"PATCH ")

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def _scan_http_buffer(buf: bytes) -> str | None:
    """'GET /x HTTP/1.1' + Host header -> 'http://host/x', else None."""
    for verb in _HTTP_VERBS:
        if buf.startswith(verb):
            line = buf.split(b"\r\n", 1)[0]
            parts = line.split(b" ")
            if len(parts) < 2:
                return None
            m = None
            for seg in buf.split(b"\r\n")[1:8]:
                if seg[:6].lower() == b"host: ":
                    m = seg[6:].strip()
                    break
            host = (m or b"?").decode("latin-1", "replace")
            path = parts[1].decode("latin-1", "replace")
            return f"http://{host}{path}"[:200]
    return None


def _parse_sockaddr(blob: bytes) -> tuple[str, int] | None:
    """IPv4 sockaddr_in -> (ip, port); IPv6/other -> None (honest limit)."""
    if len(blob) < 8:
        return None
    family = struct.unpack_from("<H", blob, 0)[0]
    if family != 2:  # AF_INET only; AF_INET6 is 0x17 — skipped honestly
        return None
    port = (blob[2] << 8) | blob[3]
    ip = ".".join(str(b) for b in blob[4:8])
    return ip, port


def _url_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _maybe_str(ql, value: Any, *, wide: bool) -> str:
    """qiling resolves LPCSTR/LPCWSTR params to str already; stay safe for
    raw-pointer cases (custom hooks, older param types)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).split(b"\x00")[0].decode("latin-1", "replace")
    if isinstance(value, int) and value:
        try:
            if wide:
                return _read_wstring(ql, value)
            return _read_cstring(ql, value)
        except Exception:
            return ""
    return ""


def _read_cstring(ql, ptr: int, limit: int = 512) -> str:
    out = bytearray()
    chunk = 32
    while len(out) < limit:
        data = bytes(ql.mem.read(ptr + len(out), chunk))
        nul = data.find(b"\x00")
        if nul != -1:
            out += data[:nul]
            break
        out += data
        if len(data) < chunk:
            break
    return out.decode("latin-1", "replace")


def _read_wstring(ql, ptr: int, limit: int = 512) -> str:
    out = bytearray()
    chunk = 32
    while len(out) < limit * 2:
        data = bytes(ql.mem.read(ptr + len(out), chunk))
        nul = data.find(b"\x00\x00")
        if nul != -1:
            out += data[:nul + (nul % 2)]
            break
        out += data
        if len(data) < chunk:
            break
    return out.decode("utf-16-le", "replace")


# ---------------------------------------------------------------- calling conventions (first-party API replacements)
#
# qiling dispatches user CALL hooks as fn(ql, address, api_name) and then
# CONTINUES into the real DLL code — so a replacement must read args from
# the emulated stack/registers and emulate the return itself.

class _CC:
    """x86 stdcall (callee-cleans) and x86-64 MS ABI helpers."""

    def __init__(self, ql):
        self.ql = ql
        self.is64 = ql.arch.bits == 64

    def arg(self, idx: int) -> int:
        if self.is64:
            if idx == 0:
                return self.ql.arch.regs.read("rcx")
            if idx == 1:
                return self.ql.arch.regs.read("rdx")
            if idx == 2:
                return self.ql.arch.regs.read("r8")
            if idx == 3:
                return self.ql.arch.regs.read("r9")
            rsp = self.ql.arch.regs.read("rsp")
            return struct.unpack("<Q", self.ql.mem.read(rsp + 0x28 + 8 * (idx - 4), 8))[0]
        esp = self.ql.arch.regs.read("esp")
        return struct.unpack("<I", self.ql.mem.read(esp + 4 * (idx + 1), 4))[0]

    def ret(self, retval: int, nargs: int) -> None:
        if self.is64:
            rsp = self.ql.arch.regs.read("rsp")
            ret_addr = struct.unpack("<Q", self.ql.mem.read(rsp, 8))[0]
            self.ql.arch.regs.write("rax", retval & 0xFFFFFFFFFFFFFFFF)
            self.ql.arch.regs.write("rsp", rsp + 8)
            self.ql.arch.regs.write("rip", ret_addr)
        else:
            esp = self.ql.arch.regs.read("esp")
            ret_addr = struct.unpack("<I", self.ql.mem.read(esp, 4))[0]
            self.ql.arch.regs.write("eax", retval & 0xFFFFFFFF)
            self.ql.arch.regs.write("esp", esp + 4 + 4 * nargs)
            self.ql.arch.regs.write("eip", ret_addr)

    def write_out(self, ptr: int, value: int) -> None:
        if not ptr:
            return
        if self.is64:
            self.ql.mem.write(ptr, struct.pack("<Q", value))
        else:
            self.ql.mem.write(ptr, struct.pack("<I", value))


# ---------------------------------------------------------------- emulation harness

_CALG_NAMES = {
    0x8001: "MD2", 0x8002: "MD4", 0x8003: "MD5", 0x8004: "SHA1",
    0x6601: "DES", 0x6602: "RC2", 0x6603: "3DES", 0x6801: "RC4",
    0x8009: "SHA256", 0x800A: "SHA384", 0x800B: "SHA512",
    0x660E: "AES-128", 0x660F: "AES-192", 0x6610: "AES-256",
}


class _EmuSession:
    """Holds captured events + hook state for one emulation run."""

    def __init__(self, max_events: int = 20_000):
        self.events: list[Event] = []
        self.max_events = max_events
        self.api_calls = 0
        self.exited: int | None = None
        self.fake_handle = 0x70000000
        self.fake_addr = 0x50000000
        self.fake_fd = 0x100

    def emit(self, kind: str, **data) -> None:
        self.api_calls += 1
        if len(self.events) < self.max_events:
            self.events.append(Event(kind=kind, data=data))

    def next_handle(self) -> int:
        self.fake_handle += 4
        return self.fake_handle

    def next_addr(self) -> int:
        self.fake_addr += 0x10000
        return self.fake_addr

    def next_fd(self) -> int:
        self.fake_fd += 1
        return self.fake_fd


def collect_events(target: Path, *, rootfs: Path | None, timeout_s: float,
                   max_events: int = 20_000) -> tuple[list[Event], dict]:
    """Emulate one binary and capture behavior events. Pure harness: the
    lenses below are separate pure functions over the returned events."""
    _require_qiling()
    import logging
    from qiling import Qiling
    from qiling.const import QL_ARCH, QL_INTERCEPT, QL_OS

    info = detect_format(target)
    sess = _EmuSession(max_events)

    # ---- format -> qiling types + rootfs resolution
    if info["fmt"] == "pe":
        ostype = QL_OS.WINDOWS
        archtype = QL_ARCH.X86 if info["bits"] == 32 else QL_ARCH.X8664
        if rootfs is None:
            rootfs = ensure_windows_rootfs(Path("data/emu-rootfs"),
                                           arch32=info["bits"] == 32)
    else:  # elf
        ostype = QL_OS.LINUX
        archtype = QL_ARCH.X86 if info["bits"] == 32 else QL_ARCH.X8664
        if rootfs is None:
            import tempfile
            rootfs = Path(tempfile.mkdtemp(prefix="emu-elf-rootfs-"))
            info["rootfs_auto"] = ("empty (static ELF only; dynamic binaries "
                                   "need --rootfs with Linux libraries)")

    logging.getLogger("qiling").setLevel(logging.CRITICAL)

    # qiling 1.4.6 bug on Windows hosts: its DLL casefold fallback assumes a
    # POSIX host and raises ValueError for any DLL not present in the rootfs,
    # killing the whole load. Replace it with a safe lookup so a missing DLL
    # degrades gracefully (qiling logs "Could not find DLL" and continues).
    from qiling.os.path import QlOsPath

    def _safe_host_casefold(self, hostpath: str):
        import os as _os2
        if _os2.path.exists(hostpath):
            return hostpath
        dirname, basename = _os2.path.split(hostpath)
        try:
            folded = basename.casefold()
            for entry in _os2.listdir(dirname):
                if entry.casefold() == folded:
                    return _os2.path.join(dirname, entry)
        except OSError:
            pass
        return None

    QlOsPath.host_casefold_path = _safe_host_casefold

    import os as _os
    rootfs = rootfs.resolve()  # absolute: the chdir below must not rebase it
    prev_cwd = _os.getcwd()
    try:
        # qiling 1.4's path manager resolves rootfs against the process cwd;
        # an absolute rootfs on a different drive than cwd hits a subpath
        # bug in its DLL loader. Feed it a relative rootfs from its parent.
        _os.chdir(str(rootfs.parent))
        # the loader also maps the emulated binary's own path against the
        # rootfs (GetModuleFileName*), so stage the target inside it.
        staged = rootfs / f"__emu_target__{target.name}"
        try:
            shutil.copy2(target, staged)
        except OSError as exc:
            raise EmuScanError(f"failed to stage target into rootfs: {exc}") from exc
        # qiling's default emulated stack (OS64 0x40000 = 256KB) is far
        # smaller than the 1MB Windows reserves per thread — and qiling maps
        # it FIXED with no guard-page growth. Win11 CRT/SEH init recurses
        # ~1MB deep (measured on real System32 binaries: a finite exception
        # dispatch chain), exhausting 256KB and dying inside chkstk's
        # downward page probe one page below the stack base. Size the
        # emulated stack generously (4MB; unicorn commits pages lazily) so
        # real binaries survive init and run to exit or the wall-clock bound.
        pe_profile = None
        if info["fmt"] == "pe":
            # OS32 gotcha: the default 32-bit stack_address (0xfffdd000) sits
            # just under 4GB — a 4MB stack would overflow the 32-bit address
            # space and the map silently fails (attrib.exe first-CALL crash).
            # Relocate it into the free gap between heap end (0xa000000) and
            # dll_address (0x10000000).
            pe_profile = {"OS64": {"stack_size": "0x400000"},
                          "OS32": {"stack_address": "0xf000000",
                                   "stack_size": "0x400000"}}
        ql = Qiling([str(staged)], rootfs.name, verbose=0,
                    ostype=ostype, archtype=archtype, libcache=True,
                    profile=pe_profile)
        if info["fmt"] == "pe":
            info["import_fixup"] = _fixup_unresolved_imports(
                ql, rootfs / "Windows" / "System32")
    except EmuScanError:
        raise
    except Exception as exc:
        raise EmuScanError(f"failed to load {target.name} for emulation: {exc}") from exc
    finally:
        _os.chdir(prev_cwd)
    try:
        ql.log.setLevel(logging.CRITICAL)
    except Exception:
        pass

    def mem_read(ptr: int, n: int) -> bytes:
        return bytes(ql.mem.read(ptr, n))

    # ================================================= windows api hooks
    if info["fmt"] == "pe":
        # -- ENTER hooks on qiling-implemented apis (typed params) --------
        def on_connect(ql2, address, params):
            blob = mem_read(params.get("name", 0), min(params.get("namelen", 0), 64))
            parsed = _parse_sockaddr(blob)
            if parsed:
                sess.emit("net.connect", ip=parsed[0], port=parsed[1], api="ws2_32.connect")

        def make_on_inet_openurl(wide: bool):
            def on_inet_openurl(ql2, address, params):
                url = _maybe_str(ql2, params.get("lpszUrl"), wide=wide)
                if url:
                    sess.emit("net.url", url=url, api="WinINet.InternetOpenUrl")
            return on_inet_openurl

        def make_on_inet_connect(wide: bool):
            def on_inet_connect(ql2, address, params):
                host = _maybe_str(ql2, params.get("lpszServerName"), wide=wide)
                port = params.get("nServerPort", 0)
                if host:
                    sess.emit("net.host", host=host, port=port, api="WinINet.InternetConnect")
            return on_inet_connect

        def make_on_createfile(wide: bool):
            def on_createfile(ql2, address, params):
                path = _maybe_str(ql2, params.get("lpFileName"), wide=wide)
                if not path:
                    return
                access = int(params.get("dwDesiredAccess", 0) or 0)
                dispo = int(params.get("dwCreationDisposition", 0) or 0)
                writeish = bool(access & 0x40000000) or dispo in (1, 2)  # GENERIC_WRITE / CREATE_NEW / CREATE_ALWAYS
                mode = "write" if writeish and not (access & 0x80000000) else (
                    "rw" if writeish else "read")
                sess.emit("file.open", path=path, mode=mode,
                          api="kernel32.CreateFile" + ("W" if wide else "A"))
            return on_createfile

        def make_on_regcreate(wide: bool):
            def on_regcreate(ql2, address, params):
                subkey = _maybe_str(ql2, params.get("lpSubKey"), wide=wide)
                if subkey:
                    sess.emit("reg.create", subkey=subkey,
                              api="advapi32.RegCreateKeyEx" + ("W" if wide else "A"))
            return on_regcreate

        def make_on_regset(wide: bool):
            def on_regset(ql2, address, params):
                name = _maybe_str(ql2, params.get("lpValueName"), wide=wide)
                sess.emit("reg.set", value_name=name,
                          api="advapi32.RegSetValueEx" + ("W" if wide else "A"))
            return on_regset

        def on_shellexecutew(ql2, address, params):
            cmd = _maybe_str(ql2, params.get("lpFile"), wide=True)
            args = _maybe_str(ql2, params.get("lpParameters"), wide=True)
            if cmd:
                sess.emit("process.exec", cmd=cmd, args=args, api="shell32.ShellExecuteW")

        def on_winexec(ql2, address, params):
            cmd = _maybe_str(ql2, params.get("lpCmdLine"), wide=False)
            if cmd:
                sess.emit("process.exec", cmd=cmd, args="", api="kernel32.WinExec")

        def on_exitprocess(ql2, address, params):
            code = int(params.get("uExitCode", 0) or 0)
            sess.exited = code
            sess.emit("process.exit", code=code, api="kernel32.ExitProcess")

        def on_terminate(ql2, address, params):
            code = int(params.get("uExitCode", 0) or 0)
            sess.exited = code
            sess.emit("process.exit", code=code, api="kernel32.TerminateProcess")

        enter_hooks = {
            "connect": on_connect,
            "InternetOpenUrlA": make_on_inet_openurl(False),
            "InternetOpenUrlW": make_on_inet_openurl(True),
            "InternetConnectA": make_on_inet_connect(False),
            "InternetConnectW": make_on_inet_connect(True),
            "CreateFileA": make_on_createfile(False),
            "CreateFileW": make_on_createfile(True),
            "RegCreateKeyExA": make_on_regcreate(False),
            "RegCreateKeyExW": make_on_regcreate(True),
            "RegSetValueExA": make_on_regset(False),
            "RegSetValueExW": make_on_regset(True),
            "ShellExecuteW": on_shellexecutew,
            "WinExec": on_winexec,
            "ExitProcess": on_exitprocess,
            "TerminateProcess": on_terminate,
        }
        for api_name, handler in enter_hooks.items():
            try:
                ql.os.set_api(api_name, handler, QL_INTERCEPT.ENTER)
            except Exception:
                pass  # api unknown to this qiling build — coverage shrinks, never crashes

        # -- first-party CALL replacements (apis qiling does NOT implement)
        def rep_send(ql2, address, api_name):
            cc = _CC(ql2)
            buf, length = cc.arg(1), cc.arg(2)
            if 0 < length <= 65536:
                url = _scan_http_buffer(mem_read(buf, min(length, 4096)))
                if url:
                    sess.emit("net.url", url=url, api="ws2_32.send")
            else:
                length = 0
            cc.ret(length, 4)

        def rep_wsasend(ql2, address, api_name):
            cc = _CC(ql2)
            lp_bufs, sent_out = cc.arg(1), cc.arg(3)
            total = 0
            try:
                if cc.is64:
                    first_len = struct.unpack("<I", mem_read(lp_bufs, 4))[0]
                    first_buf = struct.unpack("<Q", mem_read(lp_bufs + 8, 8))[0]
                else:
                    first_len, first_buf = struct.unpack("<II", mem_read(lp_bufs, 8))
                if 0 < first_len <= 65536:
                    url = _scan_http_buffer(mem_read(first_buf, min(first_len, 4096)))
                    if url:
                        sess.emit("net.url", url=url, api="ws2_32.WSASend")
                    total = first_len
            except Exception:
                pass
            if sent_out:
                cc.write_out(sent_out, total)
            cc.ret(0, 7)

        def rep_winhttpconnect(ql2, address, api_name):
            cc = _CC(ql2)
            host = _read_wstring(ql2, cc.arg(1))
            port = cc.arg(2)
            if host:
                sess.emit("net.host", host=host, port=port, api="WinHttp.WinHttpConnect")
            cc.ret(sess.next_handle(), 4)

        def rep_bcrypt_openalg(ql2, address, api_name):
            cc = _CC(ql2)
            alg = _read_wstring(ql2, cc.arg(1))
            if alg:
                sess.emit("crypto.alg", alg=alg, api="BCryptOpenAlgorithmProvider")
            cc.write_out(cc.arg(0), sess.next_handle())
            cc.ret(0, 4)

        def rep_cryptcreatehash(ql2, address, api_name):
            cc = _CC(ql2)
            algid = cc.arg(1)
            alg = _CALG_NAMES.get(algid, f"ALGID_{algid:#x}")
            sess.emit("crypto.alg", alg=alg, api="CryptCreateHash")
            cc.write_out(cc.arg(4), sess.next_handle())
            cc.ret(1, 5)

        def rep_createremotethread(ql2, address, api_name):
            cc = _CC(ql2)
            sess.emit("process.inject", api="kernel32.CreateRemoteThread",
                      start_addr=hex(cc.arg(3)))
            cc.ret(sess.next_handle(), 7)

        def rep_virtualallocex(ql2, address, api_name):
            cc = _CC(ql2)
            sess.emit("process.alloc_ex", api="kernel32.VirtualAllocEx",
                      size=cc.arg(2), protect=hex(cc.arg(3)))
            cc.ret(sess.next_addr(), 5)

        def rep_writeprocessmemory(ql2, address, api_name):
            cc = _CC(ql2)
            sess.emit("process.write_ex", api="kernel32.WriteProcessMemory",
                      size=cc.arg(3))
            cc.ret(1, 5)

        def make_rep_createprocess(wide: bool):
            def rep_createprocess(ql2, address, api_name):
                cc = _CC(ql2)
                app = _maybe_str(ql2, cc.arg(0), wide=wide)
                cmdline = _maybe_str(ql2, cc.arg(1), wide=wide)
                sess.emit("process.exec", cmd=app or cmdline,
                          args=cmdline if app else "",
                          api="kernel32.CreateProcess" + ("W" if wide else "A"))
                cc.ret(1, 10)
            return rep_createprocess

        def rep_shellexecutea(ql2, address, api_name):
            cc = _CC(ql2)
            cmd = _read_cstring(ql2, cc.arg(2))
            args = _read_cstring(ql2, cc.arg(3)) if cc.arg(3) else ""
            if cmd:
                sess.emit("process.exec", cmd=cmd, args=args, api="shell32.ShellExecuteA")
            cc.ret(42, 6)  # >32 = success per Win32 semantics

        def make_rep_urldownload(wide: bool):
            def rep_urldownload(ql2, address, api_name):
                cc = _CC(ql2)
                url = _maybe_str(ql2, cc.arg(1), wide=wide)
                path = _maybe_str(ql2, cc.arg(2), wide=wide)
                if url:
                    sess.emit("net.download", url=url, path=path,
                              api="urlmon.URLDownloadToFile" + ("W" if wide else "A"))
                cc.ret(0, 5)
            return rep_urldownload

        replacements = {
            "send": rep_send,
            "WSASend": rep_wsasend,
            "WinHttpConnect": rep_winhttpconnect,
            "BCryptOpenAlgorithmProvider": rep_bcrypt_openalg,
            "CryptCreateHash": rep_cryptcreatehash,
            "CreateRemoteThread": rep_createremotethread,
            "VirtualAllocEx": rep_virtualallocex,
            "WriteProcessMemory": rep_writeprocessmemory,
            "CreateProcessA": make_rep_createprocess(False),
            "CreateProcessW": make_rep_createprocess(True),
            "ShellExecuteA": rep_shellexecutea,
            "URLDownloadToFileA": make_rep_urldownload(False),
            "URLDownloadToFileW": make_rep_urldownload(True),
        }
        for api_name, handler in replacements.items():
            try:
                ql.os.set_api(api_name, handler, QL_INTERCEPT.CALL)
            except Exception:
                pass

    # ================================================= posix syscall hooks
    else:
        def on_openat(ql2, *args):
            # ql_syscall_openat(ql, dirfd, path, flags, mode)
            if len(args) >= 3:
                path = _read_cstring(ql2, args[1], 260)
                flags = int(args[2])
                writeish = bool(flags & 0x3) or bool(flags & 0o100)  # WRONLY/RDWR/CREAT
                if path:
                    sess.emit("file.open", path=path,
                              mode="write" if writeish else "read", api="openat")

        def on_open(ql2, *args):
            if len(args) >= 2:
                path = _read_cstring(ql2, args[0], 260)
                flags = int(args[1])
                writeish = bool(flags & 0x3) or bool(flags & 0o100)
                if path:
                    sess.emit("file.open", path=path,
                              mode="write" if writeish else "read", api="open")

        def on_execve(ql2, *args):
            if args:
                path = _read_cstring(ql2, args[0], 260)
                if path:
                    sess.emit("process.exec", cmd=path, args="", api="execve")

        def on_exit(ql2, *args):
            code = int(args[0]) if args else 0
            sess.exited = code
            sess.emit("process.exit", code=code, api="exit")

        for name, handler in (("openat", on_openat), ("open", on_open),
                              ("execve", on_execve), ("exit", on_exit),
                              ("exit_group", on_exit)):
            try:
                ql.os.set_syscall(name, handler, QL_INTERCEPT.ENTER)
            except Exception:
                pass

        # -- first-party replacements: qiling's posix socket syscalls use
        # REAL host sockets; replace the family so nothing crosses a wire.
        def rep_socket(ql2, domain, socktype, protocol):
            return sess.next_fd()

        def rep_connect(ql2, sockfd, addr, addrlen):
            parsed = _parse_sockaddr(mem_read(addr, min(addrlen, 64))) if addr else None
            if parsed:
                sess.emit("net.connect", ip=parsed[0], port=parsed[1], api="connect")
            return 0

        def rep_sendto(ql2, sockfd, buf, length, flags, addr, addrlen):
            if 0 < length <= 65536:
                url = _scan_http_buffer(mem_read(buf, min(length, 4096)))
                if url:
                    sess.emit("net.url", url=url, api="sendto")
                return length
            return 0

        for name, handler in (("socket", rep_socket), ("connect", rep_connect),
                              ("sendto", rep_sendto),
                              ("bind", lambda ql2, *a: 0),
                              ("listen", lambda ql2, *a: 0),
                              ("accept", lambda ql2, *a: -1),
                              ("recv", lambda ql2, *a: 0),
                              ("recvfrom", lambda ql2, *a: 0)):
            try:
                ql.os.set_syscall(name, handler, QL_INTERCEPT.CALL)
            except Exception:
                pass

    # ---- run (hard wall-clock bound: qiling's per-frame timeout is not a
    # wall-time guarantee, so drive the emulator in a thread and stop it)
    import threading
    result: dict[str, Any] = {"err": None}

    def _drive() -> None:
        try:
            # qiling's own timeout is a per-frame instruction budget, NOT
            # wall-clock. Give it 4x the wall bound so it can never fire
            # first — our watchdog thread is the sole timeout authority,
            # which keeps "returned" (ql.run came back early = true
            # completion) and "timeout" (watchdog stopped it) honest.
            ql.run(timeout=int(max(1.0, timeout_s) * 4_000_000))
        except Exception as exc:  # UcError / qiling errors are honest outcomes
            result["err"] = exc

    t0 = time.time()
    th = threading.Thread(target=_drive, daemon=True)
    th.start()
    th.join(timeout=max(1.0, timeout_s))
    stopped = th.is_alive()
    if stopped:
        try:
            ql.emu_stop()
        except Exception:
            pass
        th.join(timeout=5.0)
    duration = time.time() - t0

    if result["err"] is not None and sess.exited is None:
        outcome = "error"
        error = f"{type(result['err']).__name__}: {result['err']}"
    elif sess.exited is not None:
        outcome, error = "exited", None
    elif stopped:
        outcome, error = "timeout", None
    else:
        # ql.run returned before the wall-clock bound with no error and no
        # observed ExitProcess — e.g. the entry trampoline reached its end
        # (main returned). Distinct honest outcome from a real timeout.
        outcome, error = "returned", None

    meta = {
        "format": info["fmt"],
        "bits": info["bits"],
        "rootfs": str(rootfs),
        "rootfs_auto": rootfs is not None and "rootfs_auto" in info,
        "outcome": outcome,
        "exit_code": sess.exited,
        "error": error,
        "api_calls": sess.api_calls,
        "duration_seconds": round(duration, 2),
        "timeout_seconds": timeout_s,
    }
    if "rootfs_auto" in info and info["fmt"] == "elf":
        meta["rootfs_note"] = info["rootfs_auto"]
    if "import_fixup" in info:
        meta["import_fixup"] = info["import_fixup"]
    if info["fmt"] == "pe":
        meta["emulated_stack_bytes"] = 0x400000
    return sess.events, meta


# ---------------------------------------------------------------- pure lenses

_WEAK_CRYPTO: dict[str, tuple[str, str]] = {
    "DES": ("high", "DES cipher observed in use — 56-bit key, broken (CWE-327)"),
    "3DES": ("medium", "Triple-DES observed in use — deprecated, 64-bit block "
             "Sweet32 exposure (CWE-327)"),
    "DESEDE": ("medium", "Triple-DES observed in use — deprecated (CWE-327)"),
    "RC4": ("high", "RC4 stream cipher observed in use — biased keystream, "
            "broken (CWE-327)"),
    "RC2": ("medium", "RC2 observed in use — legacy weak cipher (CWE-327)"),
    "MD2": ("medium", "MD2 hash observed in use (CWE-327)"),
    "MD4": ("medium", "MD4 hash observed in use — collision-broken (CWE-327)"),
    "MD5": ("medium", "MD5 hash observed in use — collision-broken (CWE-327)"),
    "SHA1": ("low", "SHA-1 observed in use — collision attacks exist; "
             "deprecated for signatures (CWE-327)"),
}


def _norm_alg(alg: str) -> str:
    a = alg.upper().replace("-", "").replace("_", "")
    if "DESEDE" in a:
        return "DESEDE"
    if a.startswith("DES"):
        return "DES"
    if a.startswith("AES"):
        return "AES"
    for k in ("RC4", "RC2", "MD2", "MD4", "MD5", "SHA1"):
        if a.startswith(k):
            return k
    return a


def lens_network(events: list[Event]) -> tuple[list[dict], list[str]]:
    """Observed network behavior -> findings + endpoint inventory."""
    findings: list[dict] = []
    endpoints: set[str] = set()
    seen_http_hosts: set[str] = set()
    seen_downloads: set[str] = set()
    for ev in events:
        if ev.kind == "net.url":
            url = str(ev.data.get("url", ""))[:200]
            if not url:
                continue
            endpoints.add(url)
            host = _url_host(url)
            if (url.lower().startswith("http://")
                    and host not in _LOOPBACK_HOSTS  # loopback never crosses a wire
                    and host not in seen_http_hosts):
                seen_http_hosts.add(host)
                findings.append({
                    "kind": "emu_network",
                    "rule": "emu.net.cleartext-http-observed",
                    "severity": "high", "confidence": "high",
                    "description": "Cleartext HTTP traffic OBSERVED during emulation — "
                                   "credentials/content interceptable on the wire (CWE-319)",
                    "file": "emulated", "line": 0,
                    "excerpt": f"{url} (via {ev.data.get('api', '?')})",
                })
        elif ev.kind == "net.download":
            url = str(ev.data.get("url", ""))[:200]
            if not url or url in seen_downloads:
                continue
            seen_downloads.add(url)
            endpoints.add(url)
            findings.append({
                "kind": "emu_network",
                "rule": "emu.net.download-observed",
                "severity": "medium", "confidence": "high",
                "description": "File download from a remote URL OBSERVED during "
                               "emulation — classic dropper/stager behavior (CWE-506)",
                "file": "emulated", "line": 0,
                "excerpt": f"{url} -> {ev.data.get('path', '?')}",
            })
        elif ev.kind == "net.connect":
            ip, port = ev.data.get("ip"), ev.data.get("port")
            if ip:
                endpoints.add(f"{ip}:{port}")
        elif ev.kind == "net.host":
            host, port = ev.data.get("host"), ev.data.get("port")
            if host:
                endpoints.add(f"{host}:{port}")
    return findings, sorted(endpoints)


def lens_crypto(events: list[Event]) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for ev in events:
        if ev.kind != "crypto.alg":
            continue
        raw = str(ev.data.get("alg", ""))
        api = str(ev.data.get("api", "?"))
        norm = _norm_alg(raw)
        hit = _WEAK_CRYPTO.get(norm)
        if "/ECB/" in raw.upper():
            key = ("ECB", api)
            if key not in seen:
                seen.add(key)
                findings.append({
                    "kind": "emu_crypto", "rule": "emu.crypto.ecb-mode-observed",
                    "severity": "medium", "confidence": "high",
                    "description": f"ECB mode OBSERVED in use ({raw}) — identical blocks "
                                   "encrypt to identical ciphertext (CWE-327)",
                    "file": "emulated", "line": 0, "excerpt": f"{raw} (via {api})",
                })
        if hit and (norm, api) not in seen:
            seen.add((norm, api))
            sev, why = hit
            findings.append({
                "kind": "emu_crypto", "rule": "emu.crypto.weak-alg-observed",
                "severity": sev, "confidence": "high",
                "description": why, "file": "emulated", "line": 0,
                "excerpt": f"{raw} (via {api})",
            })
    return findings


_KEY_EXTENSIONS = (".pem", ".key", ".pfx", ".p12", ".ppk", ".asc", ".keystore",
                   ".jks", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")


def lens_files(events: list[Event]) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for ev in events:
        if ev.kind != "file.open":
            continue
        path = str(ev.data.get("path", ""))
        mode = str(ev.data.get("mode", "read"))
        low = path.lower().replace("/", "\\")
        base = low.rsplit("\\", 1)[-1]
        if mode == "read" and (base.endswith(_KEY_EXTENSIONS[:7])
                               or base in _KEY_EXTENSIONS[7:]):
            key = ("key-read", low)
            if key not in seen:
                seen.add(key)
                findings.append({
                    "kind": "emu_file", "rule": "emu.file.private-key-read",
                    "severity": "medium", "confidence": "high",
                    "description": "Private key material file READ observed during "
                                   "emulation — possible key theft / harvesting (CWE-522)",
                    "file": "emulated", "line": 0, "excerpt": path,
                })
        if mode in ("write", "rw"):
            if "\\start menu\\programs\\startup" in low:
                key = ("startup-write", low)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "kind": "emu_file", "rule": "emu.file.startup-persistence-write",
                        "severity": "high", "confidence": "high",
                        "description": "Write into the Startup folder OBSERVED during "
                                       "emulation — boot persistence mechanism (CWE-1547)",
                        "file": "emulated", "line": 0, "excerpt": path,
                    })
            if low.endswith("\\drivers\\etc\\hosts"):
                key = ("hosts-write", low)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "kind": "emu_file", "rule": "emu.file.hosts-file-write",
                        "severity": "high", "confidence": "high",
                        "description": "Write to the hosts file OBSERVED during "
                                       "emulation — DNS tampering / pharming (CWE-1548)",
                        "file": "emulated", "line": 0, "excerpt": path,
                    })
    return findings


def lens_injection(events: list[Event]) -> list[dict]:
    findings: list[dict] = []
    inject_apis: set[str] = set()
    chain_alloc = chain_write = False
    for ev in events:
        if ev.kind == "process.inject":
            inject_apis.add(str(ev.data.get("api", "?")))
        elif ev.kind == "process.alloc_ex":
            chain_alloc = True
        elif ev.kind == "process.write_ex":
            chain_write = True
    for api in sorted(inject_apis):
        findings.append({
            "kind": "emu_injection", "rule": "emu.inject.remote-thread-observed",
            "severity": "high", "confidence": "high",
            "description": "Process-injection API OBSERVED during emulation — code "
                           "execution inside another process (CWE-1055)",
            "file": "emulated", "line": 0, "excerpt": api,
        })
    if chain_alloc and chain_write and not inject_apis:
        findings.append({
            "kind": "emu_injection", "rule": "emu.inject.alloc-write-chain",
            "severity": "medium", "confidence": "medium",
            "description": "VirtualAllocEx + WriteProcessMemory chain OBSERVED — "
                           "injection staging without a thread-creation call seen "
                           "(CWE-1055)",
            "file": "emulated", "line": 0, "excerpt": "alloc+write chain",
        })
    return findings


_RUN_KEY_MARKER = "\\currentversion\\run"


def lens_persistence(events: list[Event]) -> list[dict]:
    findings: list[dict] = []
    seen: set[str] = set()
    for ev in events:
        if ev.kind != "reg.create":
            continue
        subkey = str(ev.data.get("subkey", ""))
        low = subkey.lower().replace("/", "\\")
        if _RUN_KEY_MARKER in low and low not in seen:
            seen.add(low)
            findings.append({
                "kind": "emu_persistence",
                "rule": "emu.persistence.run-key-observed",
                "severity": "high", "confidence": "high",
                "description": "Registry Run-key creation OBSERVED during emulation "
                               "— logon persistence mechanism (CWE-1547)",
                "file": "emulated", "line": 0, "excerpt": subkey,
            })
    return findings


# ---------------------------------------------------------------- report

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report(*, target: str, meta: dict, events: list[Event],
                 duration_s: float) -> dict:
    net_findings, endpoints = lens_network(events)
    findings = (net_findings + lens_crypto(events) + lens_files(events)
                + lens_injection(events) + lens_persistence(events))
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f.get("rule", "")))
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    return {
        "tool": TOOL,
        "target": target,
        "session": meta,
        "stats": {
            "events": len(events),
            "api_calls": meta.get("api_calls", 0),
            "duration_seconds": round(duration_s, 2),
            "outcome": meta.get("outcome"),
        },
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "endpoints": endpoints,
        "findings": findings,
        # raw-but-bounded behavior log; hooks record metadata (hosts, algs,
        # paths) — never payloads beyond request lines, nothing to mask
        "event_log": [{"kind": e.kind, **e.data} for e in events[:500]],
    }


def render_markdown(report: dict) -> str:
    s = report["session"]
    lines = [
        f"# Emulated Evidence Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
        f"- format: {s.get('format', '?').upper()} {s.get('bits', '?')}-bit · "
        f"outcome: **{s.get('outcome', '?')}**"
        + (f" (exit code {s['exit_code']})" if s.get("exit_code") is not None else ""),
        f"- events captured: {report['stats']['events']} · "
        f"duration: {report['stats']['duration_seconds']}s · "
        f"rootfs: `{s.get('rootfs', '?')}`",
    ]
    if s.get("error"):
        lines.append(f"- emulation note: `{s['error']}`")
    if s.get("rootfs_note"):
        lines.append(f"- rootfs note: {s['rootfs_note']}")
    lines += [
        f"- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                  key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none",
        "",
        "> Sandbox-emulated findings were OBSERVED executing the binary's own "
        "instructions under emulation — they happened inside the sandbox. "
        "Coverage is bounded by the emulated OS-API surface; API families with "
        "no emulation produce no events (an honest blind spot, not a clean bill).",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | rule | detail |", "|---|---|---|"]
        for f in report["findings"]:
            detail = f"{f['description']} — `{f['excerpt']}`" if f.get("excerpt") else f["description"]
            lines.append(f"| {f['severity']} | {f['rule']} | {detail} |")
    else:
        lines.append("No findings.")
    if report.get("endpoints"):
        lines += ["", f"## Observed endpoints ({len(report['endpoints'])})", ""]
        lines += [f"- `{e}`" for e in report["endpoints"][:100]]
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report["report_id"]
    paths = {}
    (p := base.with_suffix(".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
    paths["json"] = str(p)
    (p := base.with_suffix(".md")).write_text(render_markdown(report), encoding="utf-8")
    paths["markdown"] = str(p)
    (p := base.with_suffix(".txt")).write_text(
        f"emu scan {report['report_id']} — {report['target']}\n"
        f"outcome {report['stats']['outcome']} · events {report['stats']['events']} · "
        f"findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths


# ---------------------------------------------------------------- orchestrate

def run_emu_scan(target: str, *, rootfs: str | None = None,
                 timeout_s: float = 30.0) -> dict:
    """Emulate a local binary in the sandbox and build the report."""
    t0 = time.time()
    p = Path(target)
    if not p.is_file():
        raise EmuScanError(f"not a file: {target!r}")
    events, meta = collect_events(
        p,
        rootfs=Path(rootfs) if rootfs else None,
        timeout_s=timeout_s,
    )
    report = build_report(target=str(p), meta=meta, events=events,
                          duration_s=time.time() - t0)
    report["report_id"] = f"emu-scan-{uuid.uuid4().hex[:12]}"
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    report["stats"]["target_sha256"] = sha
    report["stats"]["target_bytes"] = p.stat().st_size
    return report
