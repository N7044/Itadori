"""Desktop application security scanning: PE / .NET / Electron artifacts -> report.

Fifth weapon beside DAST, repo-scan, git-scan, and apk-scan. Accepts a local
file (.exe / .dll / .asar) or a directory (an installed Electron app tree is
scanned through every bundled .asar archive). Four lenses:

  1. identify  — artifact triage: arch, subsystem, native vs .NET vs Electron,
                 packing heuristics (routes the artifact to the right lenses)
  2. hardening — PE exploit-mitigation audit (ASLR, DEP/NX, CFG, high-entropy VA)
                 plus dangerous import markers (injection, download-exec, ...)
  3. secrets   — the battle-tested challenger secrets engine over extracted
                 strings (native: ASCII + UTF-16; .NET: #US user-string heap;
                 Electron: unpacked JS/JSON source)
  4. endpoints — hardcoded URLs / hosts / IPs from the same string corpora,
                 plus Electron webPreferences audit (nodeIntegration,
                 contextIsolation, sandbox, webSecurity, ...)

Analysis is fully static and offline; artifacts are never executed. Static
findings are candidates, not confirmations — confidence is labeled honestly.
No third-party tool is invoked: PE parsing uses the pefile library, asar
archives and .NET user-string heaps are decoded natively here.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from challenger.reposcan import (
    SourceFile,
    load_builtin_secret_rules,
    scan_secrets,
)

TOOL = "challenger-desktop-scan"


class DesktopScanError(Exception):
    """User-facing failure: bad input, corrupt/unparseable artifact."""


def _require_pefile():
    try:
        import pefile  # noqa: F401
    except ImportError as exc:
        raise DesktopScanError(
            "PE analysis requires the optional 'desktop' extra: "
            "uv sync --extra desktop  (or: pip install pefile)"
        ) from exc


# ---------------------------------------------------------------- facts

_MACHINE_NAMES = {
    0x014C: "x86", 0x8664: "x64", 0x01C0: "arm", 0x01C4: "armv7",
    0xAA64: "arm64",
}

_SUBSYSTEM_NAMES = {2: "windows-gui", 3: "windows-console", 7: "posix", 9: "windows-ce"}


@dataclass
class SectionFacts:
    name: str
    entropy: float
    raw_size: int
    executable: bool
    writable: bool


@dataclass
class PeFacts:
    path: str = ""
    sha256: str = ""
    size_bytes: int = 0
    machine: str = "?"
    bits: int = 0
    subsystem: str = "?"
    is_dotnet: bool = False
    dll_characteristics: int = 0
    import_count: int = 0
    imports: list[str] = field(default_factory=list)      # "dll!func", lowercase dll
    sections: list[SectionFacts] = field(default_factory=list)


@dataclass
class AsarFacts:
    path: str = ""
    sha256: str = ""
    size_bytes: int = 0
    file_count: int = 0
    unpacked_count: int = 0
    entries: list[dict] = field(default_factory=list)     # {path,size,offset,unpacked}
    data_start: int = 0


@dataclass
class Artifact:
    kind: str                        # "pe" | "asar"
    label: str                       # display path
    pe: PeFacts | None = None
    asar: AsarFacts | None = None
    corpus: list[SourceFile] = field(default_factory=list)  # text pseudo-files


# ---------------------------------------------------------------- PE parsing

_MAX_FILE_BYTES = 256 * 1024 * 1024   # refuse absurd inputs
_MAX_IMPORTS_KEPT = 5000
_MAX_STRING_CHARS = 4 * 1024 * 1024   # per pseudo-file corpus cap
_MAX_ASAR_ENTRY_BYTES = 8 * 1024 * 1024  # per extracted text file


def parse_pe(path: Path) -> tuple[PeFacts, bytes]:
    _require_pefile()
    import pefile

    raw = path.read_bytes()
    if len(raw) > _MAX_FILE_BYTES:
        raise DesktopScanError(f"file too large ({len(raw)} bytes): {path}")
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        raise DesktopScanError(f"failed to parse PE: {exc}") from exc

    opt = pe.OPTIONAL_HEADER
    facts = PeFacts(
        path=str(path),
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        machine=_MACHINE_NAMES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        bits=64 if opt.Magic == 0x20B else 32,
        subsystem=_SUBSYSTEM_NAMES.get(getattr(opt, "Subsystem", 0), "?"),
        dll_characteristics=getattr(opt, "DllCharacteristics", 0),
    )

    # .NET? COM descriptor data directory (index 14) with a nonzero VA.
    try:
        clr_dir = opt.DATA_DIRECTORY[14]
        facts.is_dotnet = bool(clr_dir.VirtualAddress and clr_dir.Size)
    except (IndexError, AttributeError):
        facts.is_dotnet = False

    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        try:
            entropy = float(s.get_entropy())
        except Exception:
            entropy = 0.0
        facts.sections.append(SectionFacts(
            name=name, entropy=round(entropy, 3), raw_size=int(s.SizeOfRawData),
            executable=bool(s.Characteristics & 0x20000000),
            writable=bool(s.Characteristics & 0x80000000),
        ))

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "replace").lower()
            for imp in entry.imports:
                if imp.name:
                    facts.imports.append(f"{dll}!{imp.name.decode('ascii', 'replace')}")
            if len(facts.imports) >= _MAX_IMPORTS_KEPT:
                break
    facts.import_count = len(facts.imports)
    return facts, raw


# ---------------------------------------------------------------- .NET #US heap

def _read_compressed_uint(data: bytes, pos: int) -> tuple[int, int]:
    """ECMA-335 compressed unsigned integer. Returns (value, new_pos)."""
    if pos >= len(data):
        raise DesktopScanError("compressed int out of range")
    b0 = data[pos]
    if b0 & 0x80 == 0:
        return b0, pos + 1
    if b0 & 0xC0 == 0x80:
        return ((b0 & 0x3F) << 8) | data[pos + 1], pos + 2
    if b0 & 0xE0 == 0xC0:
        return (((b0 & 0x1F) << 24) | (data[pos + 1] << 16)
                | (data[pos + 2] << 8) | data[pos + 3]), pos + 4
    raise DesktopScanError("invalid compressed int")


def parse_us_heap(heap: bytes) -> list[str]:
    """Extract user strings from a raw .NET #US (user strings) heap.

    Layout: byte 0 reserved; then repeated blobs of
    [compressed length N][N bytes] where the last of the N bytes is a kind
    flag, and the preceding N-1 bytes are UTF-16LE text.
    """
    strings: list[str] = []
    pos = 1
    while pos < len(heap):
        try:
            length, pos = _read_compressed_uint(heap, pos)
        except (DesktopScanError, IndexError):
            break
        if length == 0:
            continue
        if pos + length > len(heap):
            break
        blob = heap[pos:pos + length - 1]  # drop trailing kind byte
        pos += length
        if len(blob) % 2:
            blob = blob[:-1]
        try:
            s = blob.decode("utf-16-le", "strict")
        except UnicodeDecodeError:
            continue
        s = s.strip("\x00")
        if s and all(ch == "\n" or ch == "\t" or ch == "\r" or ord(ch) >= 0x20 for ch in s):
            strings.append(s)
    return strings


def dotnet_streams(pe_module: Any) -> dict[str, bytes]:
    """Map .NET metadata stream name -> bytes from a parsed pefile PE."""
    opt = pe_module.OPTIONAL_HEADER
    try:
        clr_dir = opt.DATA_DIRECTORY[14]
    except (IndexError, AttributeError):
        raise DesktopScanError("no CLR header — not a .NET assembly")
    if not clr_dir.VirtualAddress:
        raise DesktopScanError("no CLR header — not a .NET assembly")
    clr_off = pe_module.get_offset_from_rva(clr_dir.VirtualAddress)
    raw = pe_module.__data__
    if clr_off + 16 > len(raw):
        raise DesktopScanError("CLR header truncated")
    meta_rva, meta_size = struct.unpack_from("<II", raw, clr_off + 8)
    meta_off = pe_module.get_offset_from_rva(meta_rva)
    if raw[meta_off:meta_off + 4] != b"BSJB":
        raise DesktopScanError("bad .NET metadata signature")
    ver_len = struct.unpack_from("<I", raw, meta_off + 12)[0]
    pos = meta_off + 16 + ((ver_len + 3) & ~3)
    stream_count = struct.unpack_from("<H", raw, pos + 2)[0]
    pos += 4
    streams: dict[str, bytes] = {}
    for _ in range(stream_count):
        offs, size = struct.unpack_from("<II", raw, pos)
        pos += 8
        end = raw.index(b"\x00", pos)
        name = raw[pos:end].decode("ascii", "replace")
        # name is null-terminated and padded to 4 bytes relative to metadata start
        pos = meta_off + ((end + 1 - meta_off + 3) & ~3)
        streams[name] = raw[meta_off + offs: meta_off + offs + size]
    return streams


def dotnet_corpus(pe_module: Any) -> list[SourceFile]:
    """#US user strings + #Strings identifier heap as scan pseudo-files."""
    corpus: list[SourceFile] = []
    try:
        streams = dotnet_streams(pe_module)
    except DesktopScanError:
        return corpus
    us = streams.get("#US")
    if us:
        strings = parse_us_heap(us)
        if strings:
            corpus.append(SourceFile("dotnet-us-heap", Path("#US"),
                                     "\n".join(strings)[:_MAX_STRING_CHARS]))
    st = streams.get("#Strings")
    if st:
        names = [n.decode("ascii", "replace") for n in st.split(b"\x00") if len(n) >= 4]
        if names:
            corpus.append(SourceFile("dotnet-strings-heap", Path("#Strings"),
                                     "\n".join(names)[:_MAX_STRING_CHARS]))
    return corpus


# ---------------------------------------------------------------- native strings

_MIN_STRING_LEN = 6


def _strings_corpus(raw: bytes, relpath: str) -> SourceFile:
    """ASCII + UTF-16LE printable strings, capped, as one pseudo-file."""
    out: list[str] = []
    total = 0
    cur = bytearray()
    for b in raw:
        if 0x20 <= b < 0x7F or b in (0x09,):
            cur.append(b)
        else:
            if len(cur) >= _MIN_STRING_LEN:
                s = cur.decode("ascii")
                out.append(s)
                total += len(s) + 1
                if total >= _MAX_STRING_CHARS:
                    break
            cur = bytearray()
    if total < _MAX_STRING_CHARS and len(cur) >= _MIN_STRING_LEN:
        out.append(cur.decode("ascii"))
        total += len(cur) + 1

    if total < _MAX_STRING_CHARS:
        wide: list[str] = []
        wtotal = 0
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % _MIN_STRING_LEN, raw):
            s = m.group(0).decode("utf-16-le")
            wide.append(s)
            wtotal += len(s) + 1
            if wtotal >= _MAX_STRING_CHARS - total:
                break
        out.extend(wide)
    return SourceFile(relpath, Path(relpath), "\n".join(out))


# ---------------------------------------------------------------- asar parsing

def parse_asar(path: Path, *, extract_text: bool = True) -> tuple[AsarFacts, list[SourceFile]]:
    """Natively decode an Electron asar archive.

    Layout (electron/asar Pickle serialization):
      [u32 payload-size=4][u32 header_pickle_size]
      [header pickle: u32 payload-size][u32 json_len][json bytes][4-align pad]
      [file data ...]   <- offsets in the header JSON are relative to here
    """
    raw = path.read_bytes()
    if len(raw) > _MAX_FILE_BYTES:
        raise DesktopScanError(f"file too large ({len(raw)} bytes): {path}")
    if len(raw) < 16:
        raise DesktopScanError(f"not an asar archive (too small): {path}")
    payload0, header_size = struct.unpack_from("<II", raw, 0)
    if payload0 != 4 or header_size < 8 or 8 + header_size > len(raw):
        raise DesktopScanError(f"not an asar archive (bad header): {path}")
    json_len = struct.unpack_from("<I", raw, 12)[0]
    if json_len == 0 or 16 + json_len > len(raw):
        raise DesktopScanError(f"not an asar archive (bad header json): {path}")
    try:
        header = json.loads(raw[16:16 + json_len])
    except (ValueError, UnicodeDecodeError) as exc:
        raise DesktopScanError(f"asar header is not valid JSON: {exc}") from exc
    data_start = 8 + header_size

    facts = AsarFacts(path=str(path), sha256=hashlib.sha256(raw).hexdigest(),
                      size_bytes=len(raw), data_start=data_start)
    corpus: list[SourceFile] = []

    def walk(node: dict, prefix: str) -> None:
        for name, child in (node.get("files") or {}).items():
            child_path = f"{prefix}/{name}" if prefix else name
            if "files" in child:
                walk(child, child_path)
                continue
            entry = {
                "path": child_path,
                "size": int(child.get("size", 0)),
                "offset": int(child.get("offset", 0)),
                "unpacked": bool(child.get("unpacked")),
            }
            facts.entries.append(entry)
            if entry["unpacked"]:
                facts.unpacked_count += 1
            if not extract_text or entry["unpacked"]:
                continue
            ext = Path(name).suffix.lower()
            if ext not in (".js", ".json", ".html", ".htm", ".ts", ".mjs", ".cjs",
                           ".css", ".txt", ".map", ".xml", ".yaml", ".yml", ".env",
                           ".config", ".properties", ".pem", ".key"):
                continue
            if entry["size"] > _MAX_ASAR_ENTRY_BYTES:
                continue
            start = data_start + entry["offset"]
            blob = raw[start: start + entry["size"]]
            try:
                text = blob.decode("utf-8", "replace")
            except Exception:
                continue
            corpus.append(SourceFile(f"{path.name}!{child_path}", Path(child_path),
                                     text[:_MAX_STRING_CHARS]))

    if not isinstance(header, dict) or "files" not in header:
        raise DesktopScanError(f"asar header has no file table: {path}")
    walk(header, "")
    facts.file_count = len(facts.entries)
    return facts, corpus


# ---------------------------------------------------------------- identify / route

def load_artifacts(target: str) -> list[Artifact]:
    """Resolve the input path into analyzable artifacts with string corpora."""
    p = Path(target)
    if not p.exists():
        raise DesktopScanError(f"path not found: {target}")

    asar_paths: list[Path] = []
    pe_paths: list[Path] = []
    if p.is_dir():
        asar_paths = sorted(p.rglob("*.asar"))[:8]
        if not asar_paths:
            raise DesktopScanError(
                f"directory contains no .asar archives: {target} "
                "(point desktop-scan at an .exe/.dll, an .asar, or an Electron app directory)")
    elif p.suffix.lower() in (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl"):
        pe_paths = [p]
    elif p.suffix.lower() == ".asar":
        asar_paths = [p]
    else:
        head = p.read_bytes()[:8]
        if head[:2] == b"MZ":
            pe_paths = [p]
        elif len(head) == 8 and head[:4] == b"\x04\x00\x00\x00":
            asar_paths = [p]
        else:
            raise DesktopScanError(
                f"unsupported artifact type: {target} "
                "(expected a PE (.exe/.dll), an .asar archive, or an Electron app directory)")

    artifacts: list[Artifact] = []
    for pe_path in pe_paths:
        facts, raw = parse_pe(pe_path)
        corpus = [_strings_corpus(raw, f"{pe_path.name}:raw-strings")]
        if facts.is_dotnet:
            corpus.extend(dotnet_corpus(_pe_module_cache(raw)))
        artifacts.append(Artifact(kind="pe", label=str(pe_path), pe=facts, corpus=corpus))
    for asar_path in asar_paths:
        facts, corpus = parse_asar(asar_path)
        artifacts.append(Artifact(kind="asar", label=str(asar_path), asar=facts, corpus=corpus))
    return artifacts


def _pe_module_cache(raw: bytes) -> Any:
    """Re-parse bytes into a pefile PE for the .NET metadata stage."""
    _require_pefile()
    import pefile
    return pefile.PE(data=raw, fast_load=False)


# ---------------------------------------------------------------- lens: hardening

_IMAGE_DLLCHARACTERISTICS = [
    (0x0040, "aslr", "medium", "desktop.pe.no-aslr",
     "DYNAMIC_BASE not set — ASLR disabled; exploits can rely on fixed addresses (CWE-119)"),
    (0x0100, "nx", "medium", "desktop.pe.no-nx",
     "NX_COMPAT not set — DEP disabled; stack/heap code execution possible (CWE-119)"),
    (0x4000, "cfg", "low", "desktop.pe.no-cfg",
     "GUARD_CF not set — no Control Flow Guard; indirect calls unprotected (CWE-693)"),
    (0x0020, "heva", "low", "desktop.pe.no-high-entropy-va",
     "HIGH_ENTROPY_VA not set — 64-bit ASLR gets only 32-bit entropy (CWE-119)"),
]


def audit_hardening(facts: PeFacts) -> list[dict]:
    findings: list[dict] = []
    for bit, _short, sev, rule, why in _IMAGE_DLLCHARACTERISTICS:
        if bit == 0x0020 and facts.bits != 64:
            continue
        if not (facts.dll_characteristics & bit):
            findings.append({
                "kind": "hardening", "rule": rule, "severity": sev,
                "confidence": "high", "description": why,
                "file": facts.path, "line": 0,
                "excerpt": f"DllCharacteristics=0x{facts.dll_characteristics:04x}",
            })

    # packing heuristic: very-high-entropy non-empty section + tiny import table
    hot = [s for s in facts.sections if s.raw_size > 0 and s.entropy >= 7.2]
    if hot and facts.import_count < 10:
        names = ", ".join(f"{s.name}({s.entropy})" for s in hot[:4])
        findings.append({
            "kind": "hardening", "rule": "desktop.pe.packed-sections",
            "severity": "medium", "confidence": "low",
            "description": "High-entropy sections with almost no imports — likely packed/"
                           "crypted binary; static analysis is blind to its real code (CWE-506)",
            "file": facts.path, "line": 0,
            "excerpt": f"sections {names} · imports {facts.import_count}",
        })
    # writable+executable section
    wx = [s.name for s in facts.sections if s.writable and s.executable]
    if wx:
        findings.append({
            "kind": "hardening", "rule": "desktop.pe.writable-executable-section",
            "severity": "low", "confidence": "high",
            "description": "Section(s) both writable and executable — classic shellcode/"
                           "self-modifying-code staging (CWE-1284)",
            "file": facts.path, "line": 0, "excerpt": ", ".join(wx[:4]),
        })
    return findings


_IMPORT_SINK_RULES: list[tuple[str, str, str, str, str]] = [
    # (id, severity, confidence, regex over dll!func, why)
    ("desktop.imports.process-injection", "medium", "low",
     r"!(createremotethread|writeprocessmemory|virtualallocex|queueuserapc|"
     r"ntmapviewofsection|setwindowshookex)\b",
     "Process-injection API imported — legitimate uses exist, but this is the core "
     "injection primitive set (CWE-94)"),
    ("desktop.imports.download-exec", "medium", "low",
     r"!(urldownloadtofile|urldownloadtocachefile)",
     "Download-to-file API imported — download-and-execute droppers use these (CWE-494)"),
    ("desktop.imports.credential-access", "medium", "low",
     r"!(cryptunprotectdata|credenumerate|lsarretrieveprivatedata)",
     "Credential-store access API imported (DPAPI/Credential Manager) — secrets at "
     "rest readable by this process (CWE-522)"),
    ("desktop.imports.keylogging", "medium", "low",
     r"!(getasynckeystate|getkeyboardstate|registerawinputdevices)",
     "Keyboard-capture API imported — verify the feature is expected (CWE-200)"),
    ("desktop.imports.anti-debug", "low", "low",
     r"!(isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess)",
     "Anti-debug API imported — analysis evasion marker (CWE-693)"),
    ("desktop.imports.shell-exec", "low", "low",
     r"!(winexec|shellexecute|createprocess)",
     "Process-spawning API imported — audit what it launches (CWE-78)"),
]

_MAX_IMPORT_RULE_MATCHES = 20


def scan_import_sinks(facts: PeFacts) -> list[dict]:
    findings: list[dict] = []
    import_blob = "\n".join(facts.imports)
    for rule_id, sev, conf, pattern, why in _IMPORT_SINK_RULES:
        hits = re.findall(pattern, import_blob)
        if not hits:
            continue
        matched = sorted({i for i in facts.imports if re.search(pattern, i)})
        findings.append({
            "kind": "api_sink", "rule": rule_id, "severity": sev,
            "confidence": conf, "description": why,
            "file": facts.path, "line": 0,
            "excerpt": ", ".join(matched[:_MAX_IMPORT_RULE_MATCHES])[:240],
        })
    return findings


# ---------------------------------------------------------------- lens: .NET sinks

_DOTNET_SINK_RULES: list[tuple[str, str, str, str, str]] = [
    ("desktop.dotnet.insecure-deserialization", "high", "medium",
     r"\b(BinaryFormatter|SoapFormatter|LosFormatter|ObjectStateFormatter)\b",
     "Insecure deserializer referenced — known RCE gadget surface (CWE-502)"),
    ("desktop.dotnet.cert-validation-callback", "medium", "low",
     r"ServerCertificateValidationCallback|DangerousAcceptAnyServerCertificate",
     "Custom TLS certificate validation present — verify it does not accept all "
     "certificates (CWE-295)"),
    ("desktop.dotnet.weak-tls", "medium", "medium",
     r"\b(Ssl3|Tls10|Tls11)\b",
     "Legacy TLS/SSL protocol constant — outdated transport security (CWE-327)"),
    ("desktop.dotnet.weak-crypto", "medium", "medium",
     r"\b(DESCryptoServiceProvider|MD5CryptoServiceProvider|PasswordDeriveBytes|RC2)\b",
     "Weak cryptographic primitive referenced (DES/MD5/legacy KDF) (CWE-327)"),
    ("desktop.dotnet.dynamic-assembly-load", "medium", "medium",
     r"Assembly\.Load|Assembly\.LoadFrom|Reflection\.Assembly",
     "Dynamic assembly loading — unverified code can be loaded at runtime (CWE-494)"),
    ("desktop.dotnet.process-start", "low", "low",
     r"Process\.Start|System\.Diagnostics\.Process",
     "Process spawning referenced — audit command lines (CWE-78)"),
    ("desktop.dotnet.web-download", "low", "low",
     r"WebClient|DownloadString|DownloadFile|HttpClient",
     "HTTP download client referenced — possible fetch-and-run staging (CWE-494)"),
]

_MAX_DOTNET_RULE_MATCHES = 25


def scan_dotnet_sinks(corpus: list[SourceFile]) -> list[dict]:
    findings: list[dict] = []
    for f in corpus:
        if not (f.relpath.startswith("dotnet-") or f.relpath.endswith("raw-strings")):
            continue
        for rule_id, sev, conf, pattern, why in _DOTNET_SINK_RULES:
            matches = 0
            for m in re.finditer(pattern, f.text):
                line_start = f.text.rfind("\n", 0, m.start()) + 1
                line_end = f.text.find("\n", m.end())
                excerpt = f.text[line_start: line_end if line_end != -1 else len(f.text)]
                findings.append({
                    "kind": "api_sink", "rule": rule_id, "severity": sev,
                    "confidence": conf, "description": why, "cwe": "",
                    "file": f.relpath, "line": 0, "excerpt": excerpt.strip()[:240],
                })
                matches += 1
                if matches >= _MAX_DOTNET_RULE_MATCHES:
                    break
    # collapse: one finding per rule per artifact file (keep richest excerpt)
    collapsed: dict[tuple[str, str], dict] = {}
    for f in findings:
        key = (f["rule"], f["file"])
        if key not in collapsed or len(f["excerpt"]) > len(collapsed[key]["excerpt"]):
            collapsed[key] = f
    return list(collapsed.values())


# ---------------------------------------------------------------- lens: electron config

_ELECTRON_PREFS: list[tuple[str, str, str, str, str]] = [
    # (key-regex, bad-value-regex, severity, rule-id, why)
    ("nodeIntegration", r"true", "high", "desktop.electron.node-integration",
     "nodeIntegration=true — any XSS in the renderer becomes full Node.js RCE (CWE-94)"),
    ("contextIsolation", r"false", "high", "desktop.electron.no-context-isolation",
     "contextIsolation=false — preload/main world shares JS context with web content; "
     "renderer compromise reaches privileged bridges (CWE-653)"),
    ("sandbox", r"false", "medium", "desktop.electron.sandbox-disabled",
     "sandbox=false — renderer runs unsandboxed; a renderer bug is a system bug (CWE-693)"),
    ("webSecurity", r"false", "high", "desktop.electron.web-security-off",
     "webSecurity=false — same-origin policy disabled; any frame can read any origin (CWE-346)"),
    ("allowRunningInsecureContent", r"true", "medium", "desktop.electron.insecure-content",
     "allowRunningInsecureContent=true — HTTPS pages may load HTTP subresources (CWE-319)"),
    ("enableRemoteModule", r"true", "medium", "desktop.electron.remote-module",
     "remote module enabled — renderer directly drives main-process objects (CWE-749)"),
    ("experimentalFeatures", r"true", "low", "desktop.electron.experimental-features",
     "experimentalFeatures=true — pre-stable Chromium features enabled (CWE-693)"),
]


def audit_electron_prefs(corpus: list[SourceFile]) -> list[dict]:
    """webPreferences audit over JS/JSON extracted from asar archives."""
    findings: list[dict] = []
    for f in corpus:
        if "webPreferences" not in f.text:
            continue
        for key, bad, sev, rule, why in _ELECTRON_PREFS:
            m = re.search(rf"{key}\s*:\s*{bad}\b", f.text)
            if m:
                findings.append({
                    "kind": "electron_config", "rule": rule, "severity": sev,
                    "confidence": "medium", "description": why,
                    "file": f.relpath, "line": f.text.count("\n", 0, m.start()) + 1,
                    "excerpt": m.group(0)[:240],
                })
        # preload pointing outside the app bundle
        for m in re.finditer(r"preload\s*:\s*['\"]([^'\"]+)['\"]", f.text):
            val = m.group(1)
            if val.startswith(("http://", "https://")):
                findings.append({
                    "kind": "electron_config", "rule": "desktop.electron.remote-preload",
                    "severity": "high", "confidence": "high",
                    "description": "preload script loaded from a remote URL — anyone "
                                   "controlling that server owns the app (CWE-829)",
                    "file": f.relpath, "line": f.text.count("\n", 0, m.start()) + 1,
                    "excerpt": m.group(0)[:240],
                })
    return findings


# ---------------------------------------------------------------- lens: endpoints

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]\\]{4,}", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?!(?:0|127|255)\.)\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_PRIVATE_IP_RE = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
# version-number shapes (x.y.0.0) masquerade as IPs in string tables
_VERSION_LIKE_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.0\.0(?::\d+)?$")

_MAX_ENDPOINTS = 300

# schema/doc/example hosts shipped as constants by toolkits — never real backends
_BENIGN_ENDPOINT_HOSTS = {
    "schema.org", "w3.org", "www.w3.org", "schemas.android.com",
    "schemas.microsoft.com", "ns.adobe.com", "purl.org", "apache.org",
    "www.apache.org", "localhost", "example.com", "example.org",
    "microsoft.com", "www.microsoft.com", "go.microsoft.com",
    "msdn.microsoft.com", "learn.microsoft.com", "aka.ms",
    "opensource.org", "gnu.org", "www.gnu.org",
}


def _endpoint_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def extract_endpoints(corpus: list[SourceFile]) -> tuple[list[dict], list[str]]:
    urls: set[str] = set()
    ips: set[str] = set()
    for f in corpus:
        for m in _URL_RE.finditer(f.text):
            url = m.group(0).rstrip(".,;:!?]\"'")
            host = _endpoint_host(url)
            if len(url) < 200 and host and host not in _BENIGN_ENDPOINT_HOSTS:
                urls.add(url)
            if len(urls) >= _MAX_ENDPOINTS:
                break
        for m in _IP_RE.finditer(f.text):
            ip = m.group(0)
            if not _PRIVATE_IP_RE.match(ip) and not _VERSION_LIKE_IP_RE.match(ip):
                ips.add(ip)

    findings: list[dict] = []
    for url in sorted(u for u in urls if u.lower().startswith("http://"))[:50]:
        findings.append({
            "kind": "endpoint", "rule": "desktop.endpoint.cleartext-http",
            "severity": "low", "confidence": "high",
            "description": "Hardcoded cleartext HTTP endpoint — traffic interceptable (CWE-319)",
            "file": "strings", "line": 0, "excerpt": url[:240],
        })
    for ip in sorted(ips)[:50]:
        findings.append({
            "kind": "endpoint", "rule": "desktop.endpoint.hardcoded-ip",
            "severity": "low", "confidence": "medium",
            "description": "Hardcoded IP address in strings — possible pinned backend/C2 (CWE-798)",
            "file": "strings", "line": 0, "excerpt": ip,
        })
    inventory = sorted(urls) + sorted(ips)
    return findings, inventory[:_MAX_ENDPOINTS]


# ---------------------------------------------------------------- report

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report(*, target: str, artifacts: list[Artifact], stats: dict,
                 duration_s: float, findings: list[dict],
                 endpoints: list[str]) -> dict:
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9),
                                 f.get("file", ""), f.get("rule", "")))
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1

    art_blocks: list[dict] = []
    for a in artifacts:
        if a.pe is not None:
            art_blocks.append({
                "kind": "pe", "path": a.label, "sha256": a.pe.sha256,
                "size_bytes": a.pe.size_bytes, "machine": a.pe.machine,
                "bits": a.pe.bits, "subsystem": a.pe.subsystem,
                "dotnet": a.pe.is_dotnet, "imports": a.pe.import_count,
                "sections": len(a.pe.sections),
            })
        elif a.asar is not None:
            art_blocks.append({
                "kind": "asar", "path": a.label, "sha256": a.asar.sha256,
                "size_bytes": a.asar.size_bytes, "files": a.asar.file_count,
                "unpacked_files": a.asar.unpacked_count,
            })
    return {
        "tool": TOOL,
        "target": target,
        "artifacts": art_blocks,
        "stats": {**stats, "duration_seconds": round(duration_s, 2)},
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "endpoints": endpoints,
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"# Desktop Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
    ]
    for a in report["artifacts"]:
        if a["kind"] == "pe":
            lines.append(
                f"- artifact: `{a['path']}` — PE {a['machine']} {a['bits']}-bit "
                f"{'(.NET)' if a['dotnet'] else '(native)'} · "
                f"{a['size_bytes']:,} bytes · imports {a['imports']}")
        else:
            lines.append(
                f"- artifact: `{a['path']}` — asar · {a['files']} files · "
                f"{a['size_bytes']:,} bytes")
    lines += [
        f"- duration: {report['stats']['duration_seconds']}s",
        f"- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                 key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none",
        "",
        "> Static desktop findings are candidates for review, not confirmed exploits.",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | kind | rule | detail |", "|---|---|---|---|"]
        for f in report["findings"]:
            loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
            detail = f"{f['description']} — `{f['excerpt']}`" if f.get("excerpt") else f["description"]
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} | {loc}: {detail} |")
    else:
        lines.append("No findings.")
    if report.get("endpoints"):
        lines += ["", f"## Hardcoded endpoints ({len(report['endpoints'])})", ""]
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
        f"desktop scan {report['report_id']} — {report['target']}\n"
        f"artifacts {len(report['artifacts'])} · findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths


# ---------------------------------------------------------------- orchestrate

def run_desktop_scan(target: str) -> dict:
    """Scan a local PE file, .asar archive, or Electron app directory."""
    t0 = time.time()
    artifacts = load_artifacts(target)

    rules = load_builtin_secret_rules()
    findings: list[dict] = []
    endpoints: list[str] = []
    total_strings_files = 0
    for a in artifacts:
        total_strings_files += len(a.corpus)
        findings.extend(scan_secrets(a.corpus, rules))
        ep_findings, ep_inventory = extract_endpoints(a.corpus)
        findings.extend(ep_findings)
        endpoints.extend(ep_inventory)
        if a.pe is not None:
            findings.extend(audit_hardening(a.pe))
            findings.extend(scan_import_sinks(a.pe))
            if a.pe.is_dotnet:
                findings.extend(scan_dotnet_sinks(a.corpus))
        elif a.asar is not None:
            findings.extend(audit_electron_prefs(a.corpus))

    # dedupe identical (rule, file, excerpt) rows from overlapping corpora
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict] = []
    for f in findings:
        key = (f["rule"], f.get("file", ""), f.get("excerpt", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    stats = {
        "artifacts": len(artifacts),
        "corpus_files": total_strings_files,
        "secret_rules": len(rules),
    }
    report = build_report(target=target, artifacts=artifacts, stats=stats,
                          duration_s=time.time() - t0, findings=deduped,
                          endpoints=sorted(set(endpoints)))
    report["report_id"] = f"desktop-scan-{uuid.uuid4().hex[:12]}"
    return report
