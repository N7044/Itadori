"""Reverse-engineering depth analysis: code understanding -> evidence -> report.

Tenth weapon beside DAST, repo-scan, git-scan, apk-scan, desktop-scan,
deep-scan, runtime-scan, ipa-scan, and emu-scan. Where desktop-scan triages a
binary's surface (strings, imports, hardening) and deep-scan answers one
reachability question, rev-scan reconstructs what the code actually DOES:

  1. identify  — format/arch, compiler/runtime attribution, packer/protector
                 verdict. Evidence-separated: byte-signature matches are
                 stated as fact; entropy/overlay guesses stay heuristic.
  2. recover   — obfuscated-string recovery (stack strings, tight-loop
                 strings, emulation-decoded strings) via the FLARE floss
                 library (pip-installable, pure Python — nothing external is
                 executed). Recovered strings feed the battle-tested secrets
                 and endpoint lenses, surfacing C2/keys/config that a static
                 string sweep cannot see.
  3. recognize — crypto algorithm identification by constants (AES S-boxes,
                 SHA-2 K tables, MD5/SHA-1 IVs, ChaCha sigma, TEA delta,
                 Base64 alphabet) and anti-analysis recognition (rdtsc/cpuid/
                 int2d opcodes, direct PEB reads) with byte-offset evidence.
  4. decompile — angr's decompiler over security-relevant functions
                 (dangerous-import call sites) producing C-like pseudocode;
                 the pseudocode is scanned by the same secrets/endpoint
                 lenses (decompile-then-SAST) and attached as evidence.

The binary is never executed natively — floss emulates tiny instruction
windows internally; everything else is static. Findings are candidates with
honest confidence labels, and packed binaries get an explicit "static
surface unavailable — emulate instead" verdict instead of silence.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import time
import uuid
from pathlib import Path
from typing import Any

from challenger.reposcan import SourceFile, load_builtin_secret_rules, scan_secrets

TOOL = "challenger-rev-scan"


class RevScanError(Exception):
    """User-facing failure: bad input, unparseable/unsupported binary."""


def _require_pefile():
    try:
        import pefile  # noqa: F401
    except ImportError as exc:
        raise RevScanError(
            "PE parsing requires the optional 'desktop' extra: "
            "uv sync --extra desktop  (or: pip install pefile)"
        ) from exc


def _require_floss():
    try:
        import floss.main  # noqa: F401
    except ImportError as exc:
        raise RevScanError(
            "Obfuscated-string recovery requires the optional 'rev' extra: "
            "uv sync --extra rev  (or: pip install flare-floss)"
        ) from exc


def _require_angr():
    from challenger.deepscan import _require_angr as _req, DeepScanError
    try:
        _req()
    except DeepScanError as exc:
        raise RevScanError(str(exc)) from exc


_MAX_FILE_BYTES = 256 * 1024 * 1024
_MAX_RECOVERED_KEPT = 2000          # strings kept in the report
_MAX_RECOVERED_CORPUS_CHARS = 4 * 1024 * 1024
_MAX_PSEUDO_FUNCS = 24              # hard ceiling on decompiled functions
_MAX_PSEUDO_CHARS_PER_FUNC = 12000
_MAX_CONSTANT_HITS_PER_RULE = 8
_MAX_ANTIDEBUG_HITS_PER_RULE = 8


# ============================================================ lens: identify

def detect_format(raw: bytes) -> str:
    """Magic-byte format detection: PE / ELF / Mach-O / unknown."""
    if raw[:2] == b"MZ":
        return "PE"
    if raw[:4] == b"\x7fELF":
        return "ELF"
    if raw[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                   b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    if raw[:4] == b"\xca\xfe\xba\xbe":
        return "Mach-O-fat"
    return "unknown"


# section-name signatures -> (packer id, display name)
_PACKER_SECTION_SIGS: list[tuple[frozenset, str, str]] = [
    (frozenset({"upx0", "upx1", "upx2"}), "upx", "UPX"),
    (frozenset({".themida", ".winlice", ".tmd"}), "themida", "Themida/WinLicense"),
    (frozenset({".vmp0", ".vmp1", ".vmp2"}), "vmprotect", "VMProtect"),
    (frozenset({".aspack", ".adata"}), "aspack", "ASPack"),
    (frozenset({".petite"}), "petite", "Petite"),
    (frozenset({".nsp0", ".nsp1", ".nsp2"}), "nspack", "NsPack"),
    (frozenset({".enigma1", ".enigma2"}), "enigma", "Enigma Protector"),
    (frozenset({"mpress1", "mpress2"}), "mpress", "MPRESS"),
    (frozenset({".packed", ".rloc"}), "generic-packed", "generic packer sections"),
]

# string signatures -> (language/runtime id, display name). First match wins
# per family; evidence is the literal string found in the binary.
_COMPILER_STRING_SIGS: list[tuple[str, str, bytes]] = [
    ("go", "Go", b"Go build ID:"),
    ("go", "Go", b"runtime.main\x00"),
    ("rust", "Rust", b"rust_begin_unwind"),
    ("rust", "Rust", b"/rustc/"),
    ("pyinstaller", "PyInstaller (Python)", b"_MEIPASS"),
    ("pyinstaller", "PyInstaller (Python)", b"pyi-windows-manifest-filename"),
    ("autoit", "AutoIt", b"AutoIt v3"),
    ("nsis", "NSIS installer", b"Nullsoft Install System"),
    ("inno", "Inno Setup installer", b"Inno Setup"),
    ("dotnet-n2j", ".NET (ready-to-run/AOT)", b"mscorlib.dll\x00"),
    ("delphi", "Delphi/C++Builder", b"Borland\x00"),
    ("delphi", "Delphi/C++Builder", b"Embarcadero"),
    ("mingw", "MinGW GCC", b"libgcc_s_dw2-1.dll\x00"),
    ("mingw", "MinGW GCC", b"__mingw_"),
]

# import-dll hints -> (toolchain id, display name) — heuristic tier
_TOOLCHAIN_IMPORT_HINTS: list[tuple[str, str, str]] = [
    ("vcruntime140", "msvc", "MSVC (Visual C++)"),
    ("msvcp140", "msvc", "MSVC (Visual C++)"),
    ("api-ms-win-crt", "msvc-ucrt", "MSVC (Universal CRT)"),
    ("ucrtbase", "msvc-ucrt", "MSVC (Universal CRT)"),
    ("msvcr", "msvc-old", "MSVC (legacy runtime)"),
    ("libstdc++", "gcc", "GCC (libstdc++)"),
    ("libc.so", "gcc", "GCC/glibc"),
]


def _entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def identify_signatures(*, raw: bytes, fmt: str, section_names: list[str],
                        section_entropies: list[float], imports: list[str],
                        strings_blob: bytes) -> tuple[list[dict], list[dict]]:
    """Signature + heuristic identification.

    Returns (verdicts, findings). verdicts: [{'id','name','tier','evidence'}]
    with tier 'signature' (byte-level fact) or 'heuristic' (informed guess).
    """
    verdicts: list[dict] = []
    findings: list[dict] = []

    def add(vid: str, name: str, tier: str, evidence: str, *,
            sev: str | None = None, why: str = "") -> None:
        if any(v["id"] == vid for v in verdicts):
            return
        verdicts.append({"id": vid, "name": name, "tier": tier, "evidence": evidence})
        if sev:
            findings.append({
                "kind": "identify", "rule": f"rev.identify.{vid}",
                "severity": sev,
                "confidence": "high" if tier == "signature" else "low",
                "description": why, "file": "", "line": 0,
                "excerpt": evidence[:240],
            })

    # --- packers: section-name signatures (PE) ---
    lowered = {s.lower() for s in section_names}
    for sig_set, pid, pname in _PACKER_SECTION_SIGS:
        hit = sorted(sig_set & lowered)
        if hit:
            add(f"packed-{pid}", f"packed: {pname}", "signature",
                f"sections {', '.join(hit)}", sev="medium",
                why=f"{pname} packer signature present — real code is "
                    f"decompressed at runtime; static analysis sees only the "
                    f"loader stub (CWE-506). Use emu-scan for behavior.")

    # --- compilers/runtimes: string signatures ---
    seen_families: set[str] = set()
    for cid, cname, needle in _COMPILER_STRING_SIGS:
        if cid in seen_families:
            continue
        if needle in strings_blob or needle in raw[: min(len(raw), 8 * 1024 * 1024)]:
            seen_families.add(cid)
            add(f"toolchain-{cid}", cname, "signature",
                f"literal {needle[:40]!r} found in binary")

    # --- toolchain hints from imports (heuristic) ---
    if not any(v["id"].startswith("toolchain-") for v in verdicts):
        import_blob = "\n".join(imports).lower()
        for hint, tid, tname in _TOOLCHAIN_IMPORT_HINTS:
            if hint in import_blob:
                add(f"toolchain-{tid}", tname, "heuristic",
                    f"imports reference {hint}*")
                break

    # --- packing heuristics (only when no signature verdict) ---
    if not any(v["id"].startswith("packed-") for v in verdicts):
        hot = [e for e in section_entropies if e >= 7.2]
        if hot and len(imports) < 10:
            add("packed-heuristic", "likely packed/crypted", "heuristic",
                f"{len(hot)} section(s) entropy >= 7.2, only {len(imports)} imports",
                sev="medium",
                why="High-entropy sections with almost no imports — likely "
                    "packed/crypted; static analysis is blind to its real "
                    "code (CWE-506). Use emu-scan for behavior.")
    return verdicts, findings


# ============================================================ lens: recognize

# crypto constants: (rule id, algorithm, severity, why, [byte patterns])
# patterns are matched at ANY offset; LE/BE variants listed explicitly.
_CRYPTO_CONSTANT_RULES: list[tuple[str, str, str, str, list[bytes]]] = [
    ("rev.crypto.aes", "AES", "informational",
     "AES S-box present — AES encryption/decryption implemented or linked "
     "(CWE-310 audit note: verify mode and key handling)",
     [bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),          # S-box
      bytes.fromhex("52096ad53036a5bf40a39e81f3d7fb")]),          # inverse S-box
    ("rev.crypto.sha256", "SHA-256", "informational",
     "SHA-256 round constants — SHA-2 hashing implemented or linked",
     [struct.pack("<IIII", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5),
      struct.pack(">IIII", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)]),
    ("rev.crypto.sha1", "SHA-1", "medium",
     "SHA-1 initial state — legacy weak hash in use (CWE-327)",
     [struct.pack("<IIIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476,
                  0xC3D2E1F0),
      struct.pack(">IIIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476,
                  0xC3D2E1F0)]),
    ("rev.crypto.md5", "MD5", "medium",
     "MD5 initial state — broken hash in use (CWE-327)",
     [struct.pack("<IIII", 0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210),
      struct.pack(">IIII", 0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210)]),
    ("rev.crypto.chacha", "ChaCha20", "informational",
     "ChaCha20 sigma constant — stream cipher implemented or linked",
     [b"expand 32-byte k"]),
    ("rev.crypto.tea", "TEA/XTEA", "low",
     "TEA-family delta constant — legacy lightweight cipher (CWE-327 audit)",
     [struct.pack("<I", 0x9E3779B9) * 2, struct.pack(">I", 0x9E3779B9) * 2]),
    ("rev.crypto.base64", "Base64", "informational",
     "Standard Base64 alphabet constant — encoding (not encryption) in use",
     [b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"]),
]

# anti-analysis opcodes: (rule id, severity, why, [byte patterns])
_ANTI_ANALYSIS_RULES: list[tuple[str, str, str, list[bytes]]] = [
    ("rev.antidebug.rdtsc", "medium",
     "RDTSC timing-check opcode — sandbox/debugger detection via timestamp "
     "counters (CWE-693)",
     [b"\x0f\x31"]),
    ("rev.antidebug.cpuid", "low",
     "CPUID opcode — hypervisor/VM feature probing possible (CWE-693)",
     [b"\x0f\xa2"]),
    ("rev.antidebug.int2d", "medium",
     "INT 2D kernel-debugger trap — classic anti-debug exception trick "
     "(CWE-693)",
     [b"\xcd\x2d"]),
    ("rev.antidebug.peb-read-x64", "medium",
     "Direct PEB read via gs:[0x60] — BeingDebugged/NtGlobalFlag checks "
     "bypass API hooks (CWE-693)",
     [b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00",      # mov rax, gs:[0x60]
      b"\x65\x48\x8b\x0c\x25\x60\x00\x00\x00"]),    # mov rcx, gs:[0x60]
    ("rev.antidebug.peb-read-x86", "medium",
     "Direct PEB read via fs:[0x30] — BeingDebugged/NtGlobalFlag checks "
     "bypass API hooks (CWE-693)",
     [b"\x64\xa1\x30\x00\x00\x00",                  # mov eax, fs:[0x30]
      b"\x64\x8b\x0d\x30\x00\x00\x00"]),            # mov ecx, fs:[0x30]
]


def _find_offsets(raw: bytes, pattern: bytes, cap: int) -> list[int]:
    out: list[int] = []
    start = 0
    while len(out) < cap:
        i = raw.find(pattern, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def scan_crypto_constants(raw: bytes) -> list[dict]:
    findings: list[dict] = []
    for rule, algo, sev, why, patterns in _CRYPTO_CONSTANT_RULES:
        for pat in patterns:
            offs = _find_offsets(raw, pat, _MAX_CONSTANT_HITS_PER_RULE)
            if not offs:
                continue
            findings.append({
                "kind": "crypto", "rule": rule, "severity": sev,
                "confidence": "high",
                "description": why,
                "file": "", "line": 0,
                "excerpt": f"{algo} constant at file offset(s) "
                           + ", ".join(hex(o) for o in offs[:6]),
            })
            break  # one finding per algorithm (first matching variant)
    return findings


def scan_anti_analysis(raw: bytes) -> list[dict]:
    findings: list[dict] = []
    for rule, sev, why, patterns in _ANTI_ANALYSIS_RULES:
        for pat in patterns:
            offs = _find_offsets(raw, pat, _MAX_ANTIDEBUG_HITS_PER_RULE)
            if not offs:
                continue
            findings.append({
                "kind": "anti_analysis", "rule": rule, "severity": sev,
                "confidence": "medium",
                "description": why + " (opcode-level match; verify it is "
                                     "reachable code, not dead bytes)",
                "file": "", "line": 0,
                "excerpt": f"opcode at file offset(s) "
                           + ", ".join(hex(o) for o in offs[:6]),
            })
            break
    return findings


# ============================================================ lens: recover

def recover_obfuscated_strings(path: Path, *, min_length: int = 6,
                               enable_decoded: bool = True) -> tuple[list[dict], dict]:
    """FLOSS recovery. Returns (recovered, stats).

    recovered: [{'string','kind','address','decoded_at'}] — kind is one of
    static / stack / tight / decoded.
    Mirrors floss.main.main()'s orchestration: static sweep, vivisect
    workspace, decoding-feature detection, then stack/tight/decoded
    emulation passes. floss's own MAX_FILE_SIZE gate is honored: oversized
    binaries get the static sweep only (deobfuscation would take minutes).
    """
    _require_floss()
    import logging
    for noisy in ("floss", "vivisect", "viv_utils", "vivisect.base"):
        logging.getLogger(noisy).setLevel(logging.ERROR)

    import floss.main
    from floss.results import Analysis, Metadata, ResultDocument

    t0 = time.time()
    t_static = time.time()
    static_strings = floss.main.get_static_strings(path, min_length)
    static_runtime = time.time() - t_static

    max_size = getattr(floss.main, "MAX_FILE_SIZE", 16 * 1024 * 1024)
    oversized = path.stat().st_size > max_size

    analysis = Analysis(
        enable_static_strings=True,
        enable_stack_strings=not oversized,
        enable_tight_strings=not oversized,
        enable_decoded_strings=enable_decoded and not oversized,
    )
    results = ResultDocument(
        metadata=Metadata(file_path=str(path), min_length=min_length),
        analysis=analysis,
    )
    results.strings.static_strings = static_strings

    functions_seen = 0
    if not oversized:
        sig_root = floss.main.get_default_root() / "sigs"
        sigpaths = floss.main.get_signatures(sig_root) if sig_root.is_dir() else []
        vw = floss.main.load_vw(path, "auto", sigpaths, should_save_workspace=False)
        selected = floss.main.select_functions(vw, None)
        functions_seen = len(selected)
        features, _libs = floss.main.find_decoding_function_features(
            vw, selected, disable_progress=True)

        if analysis.enable_stack_strings:
            stack_funcs = floss.main.get_functions_without_tightloops(features) \
                if analysis.enable_tight_strings else selected
            results.strings.stack_strings = floss.main.extract_stackstrings(
                vw, stack_funcs, min_length, disable_progress=True)
        if analysis.enable_tight_strings:
            tight_funcs = floss.main.get_functions_with_tightloops(features)
            results.strings.tight_strings = floss.main.extract_tightstrings(
                vw, tight_funcs, min_length=min_length, disable_progress=True)
        if analysis.enable_decoded_strings:
            top = floss.main.get_top_functions(features, 20)
            fvas = floss.main.append_unique(
                floss.main.get_function_fvas(top),
                floss.main.get_tight_function_fvas(features))
            if fvas:
                results.strings.decoded_strings = floss.main.decode_strings(
                    vw, fvas, min_length, disable_progress=True)

    recovered: list[dict] = []
    for s in results.strings.static_strings:
        recovered.append({"string": s.string, "kind": "static",
                          "address": getattr(s, "offset", None), "decoded_at": None})
    for s in results.strings.stack_strings:
        recovered.append({"string": s.string, "kind": "stack",
                          "address": getattr(s, "address", None),
                          "decoded_at": getattr(s, "decoded_at", None)})
    for s in results.strings.tight_strings:
        recovered.append({"string": s.string, "kind": "tight",
                          "address": getattr(s, "address", None),
                          "decoded_at": getattr(s, "decoded_at", None)})
    for s in results.strings.decoded_strings:
        recovered.append({"string": s.string, "kind": "decoded",
                          "address": getattr(s, "address", None),
                          "decoded_at": getattr(s, "decoded_at", None)})

    stats = {
        "functions_analyzed": functions_seen,
        "seconds": round(time.time() - t0, 2),
        "static_seconds": round(static_runtime, 2),
        "deobfuscation_skipped_oversized": oversized,
        "counts": {k: sum(1 for r in recovered if r["kind"] == k)
                   for k in ("static", "stack", "tight", "decoded")},
    }
    # cap for downstream use: hidden kinds first — the static sweep is the
    # cheap commodity, stack/tight/decoded are the value-add
    hidden_first = ([r for r in recovered if r["kind"] != "static"]
                    + [r for r in recovered if r["kind"] == "static"])
    return hidden_first[:_MAX_RECOVERED_KEPT], stats


def recovered_corpus(recovered: list[dict]) -> list[SourceFile]:
    """Recovered strings -> pseudo-files for the secrets/endpoint lenses.

    Only the interesting kinds go in: stack/tight/decoded strings
    are the value-add over desktop-scan's static sweep.
    """
    corpus: list[SourceFile] = []
    by_kind: dict[str, list[str]] = {}
    for r in recovered:
        if r["kind"] in ("stack", "tight", "decoded"):
            by_kind.setdefault(r["kind"], []).append(r["string"])
    for kind, strings in by_kind.items():
        text = "\n".join(s for s in strings if s)[:_MAX_RECOVERED_CORPUS_CHARS]
        if text:
            corpus.append(SourceFile(f"floss-{kind}", Path(f"floss-{kind}"), text))
    return corpus


def recovery_findings(recovered: list[dict], stats: dict) -> list[dict]:
    """Obfuscation indicator findings from recovery counts."""
    counts = stats["counts"]
    hidden = counts["stack"] + counts["tight"] + counts["decoded"]
    if hidden == 0:
        return []
    sample = next((r for r in recovered if r["kind"] in ("stack", "tight", "decoded")
                   and r["string"]), None)
    excerpt = f"stack:{counts['stack']} tight:{counts['tight']} decoded:{counts['decoded']}"
    if sample:
        excerpt += f' — e.g. {sample["string"][:60]!r} ({sample["kind"]})'
    return [{
        "kind": "recover", "rule": "rev.recover.obfuscated-strings",
        "severity": "medium", "confidence": "high",
        "description": f"{hidden} runtime-constructed string(s) recovered — "
                       "the binary hides text from static analysis (stack/"
                       "tight/decoded strings). Typical of obfuscated config, "
                       "C2 addresses, or packed payloads (CWE-506)",
        "file": "", "line": 0, "excerpt": excerpt[:240],
    }]


# ============================================================ lens: decompile

def decompile_interesting(path: Path, *, max_functions: int = 12,
                          sink_names: list[str] | None = None
                          ) -> tuple[list[dict], dict]:
    """angr-decompile sink-adjacent functions. Returns (blocks, stats).

    blocks: [{'function','address','pseudocode'}] capped per module limits.
    """
    _require_angr()
    import logging
    logging.getLogger("angr").setLevel(logging.ERROR)
    logging.getLogger("cle").setLevel(logging.ERROR)
    logging.getLogger("angr.state_plugins.unicorn_engine").setLevel(logging.CRITICAL)
    import angr
    from challenger.deepscan import match_sink_rules, _symbol_names

    t0 = time.time()
    proj = angr.Project(str(path), auto_load_libs=False)
    cfg = proj.analyses.CFGFast()
    functions = cfg.kb.functions

    # choose interesting functions: callers of dangerous-import stubs
    symbols = _symbol_names(proj)
    matched = match_sink_rules(sink_names if sink_names is not None
                               else list(symbols))
    interesting: set[int] = set()
    callgraph = functions.callgraph
    for name in matched:
        sym = symbols.get(name)
        if sym is None:
            continue
        for cand in {getattr(sym, "rebased_addr", None),
                     getattr(sym, "linked_addr", None)}:
            if cand is None:
                continue
            try:
                fn = functions.floor_func(cand)
                if fn is not None:
                    interesting.add(fn.addr)
            except Exception:
                pass
            if cand in callgraph:
                interesting.update(callgraph.predecessors(cand))
    # fallback: entry point + largest functions when no sink callers resolve
    if not interesting:
        try:
            functions.get(proj.entry)
            interesting.add(proj.entry)
        except Exception:
            pass
        if not interesting:
            try:
                biggest = sorted(
                    (f for f in functions.function_manager.values()
                     if getattr(f, "size", None)),
                    key=lambda f: -f.size)[:3]
                interesting.update(f.addr for f in biggest)
            except Exception:
                pass

    blocks: list[dict] = []
    attempted = 0
    failed = 0
    budget = min(max_functions, _MAX_PSEUDO_FUNCS)
    for addr in sorted(interesting)[:budget]:
        attempted += 1
        try:
            fn = functions.get(addr)
        except Exception:
            failed += 1
            continue
        try:
            fn.normalize()
        except Exception:
            pass
        try:
            dec = proj.analyses.Decompiler(fn, cfg=cfg.model)
            text = dec.codegen.text if dec.codegen is not None else ""
        except Exception:
            failed += 1
            continue
        if not text:
            failed += 1
            continue
        name = getattr(fn, "name", None) or f"sub_{addr:x}"
        blocks.append({
            "function": name,
            "address": hex(addr),
            "sink_callers": bool(getattr(fn, "is_simprocedure", False) is False),
            "pseudocode": text[:_MAX_PSEUDO_CHARS_PER_FUNC],
        })

    stats = {
        "seconds": round(time.time() - t0, 2),
        "functions_recovered": len(functions),
        "functions_attempted": attempted,
        "functions_failed": failed,
        "functions_decompiled": len(blocks),
        "sink_symbols_matched": len(matched),
    }
    return blocks, stats


def pseudocode_corpus(blocks: list[dict]) -> list[SourceFile]:
    corpus: list[SourceFile] = []
    for b in blocks:
        corpus.append(SourceFile(f"pseudo:{b['function']}",
                                 Path(f"pseudo-{b['function']}.c"),
                                 b["pseudocode"]))
    return corpus


# ============================================================ orchestrate

def _pe_details(path: Path) -> tuple[list[str], list[float], list[str], dict]:
    """(section_names, section_entropies, imports, info) via pefile."""
    _require_pefile()
    import pefile
    pe = pefile.PE(str(path), fast_load=False)
    names, entropies = [], []
    for s in pe.sections:
        names.append(s.Name.rstrip(b"\x00").decode("ascii", "replace"))
        try:
            entropies.append(round(float(s.get_entropy()), 3))
        except Exception:
            entropies.append(0.0)
    imports: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "replace").lower()
            for imp in entry.imports:
                if imp.name:
                    imports.append(f"{dll}!{imp.name.decode('ascii', 'replace')}")
            if len(imports) >= 5000:
                break
    info = {
        "machine": hex(pe.FILE_HEADER.Machine),
        "bits": 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32,
    }
    return names, entropies, imports, info


def _quick_strings_blob(raw: bytes, cap: int = 2 * 1024 * 1024) -> bytes:
    """Printable-ASCII runs >= 6 chars, joined — cheap signature corpus."""
    out = bytearray()
    cur = bytearray()
    for b in raw:
        if 0x20 <= b < 0x7F:
            cur.append(b)
        else:
            if len(cur) >= 6:
                out += cur + b"\x00"
                if len(out) >= cap:
                    break
            cur = bytearray()
    if len(cur) >= 6 and len(out) < cap:
        out += cur
    return bytes(out[:cap])


def run_rev_scan(target: str, *, no_floss: bool = False,
                 no_decompile: bool = False, max_functions: int = 12,
                 min_length: int = 6) -> dict:
    """Reverse-engineer a local PE/ELF/Mach-O binary. Returns the report."""
    t0 = time.time()
    p = Path(target)
    if not p.is_file():
        raise RevScanError(f"not a file: {target!r}")
    raw = p.read_bytes()
    if len(raw) > _MAX_FILE_BYTES:
        raise RevScanError(f"file too large ({len(raw)} bytes): {target}")
    if len(raw) < 64:
        raise RevScanError(f"too small to be a binary: {target}")

    sha256 = hashlib.sha256(raw).hexdigest()
    fmt = detect_format(raw)
    if fmt == "unknown":
        raise RevScanError(
            f"unrecognized binary format: {target} "
            "(expected a PE .exe/.dll, Linux ELF, or Mach-O)")

    findings: list[dict] = []
    lens_status: dict[str, str] = {}
    stats: dict[str, Any] = {}

    # --- lens 1: identify ---
    section_names: list[str] = []
    section_entropies: list[float] = []
    imports: list[str] = []
    bin_info: dict[str, Any] = {"format": fmt}
    if fmt == "PE":
        try:
            section_names, section_entropies, imports, pe_info = _pe_details(p)
            bin_info.update(pe_info)
        except RevScanError:
            raise
        except Exception as exc:
            lens_status["identify-pe"] = f"degraded: {exc}"
    else:
        bin_info["bits"] = 64 if fmt == "ELF" and raw[4] == 2 else 32

    blob = _quick_strings_blob(raw)
    verdicts, id_findings = identify_signatures(
        raw=raw, fmt=fmt, section_names=section_names,
        section_entropies=section_entropies, imports=imports,
        strings_blob=blob)
    findings.extend(id_findings)
    lens_status["identify"] = "ok"

    # --- lens 3: recognize (pure byte patterns — always runs) ---
    findings.extend(scan_crypto_constants(raw))
    findings.extend(scan_anti_analysis(raw))
    lens_status["recognize"] = "ok"

    # --- lens 2: recover (floss) ---
    recovered: list[dict] = []
    endpoints: list[str] = []
    rules = load_builtin_secret_rules()
    if no_floss:
        lens_status["recover"] = "skipped (--no-floss)"
    elif fmt in ("Mach-O", "Mach-O-fat"):
        lens_status["recover"] = "skipped (floss supports PE/ELF only)"
    else:
        try:
            recovered, rec_stats = recover_obfuscated_strings(
                p, min_length=min_length)
            stats.update({f"recover_{k}": v for k, v in rec_stats.items()})
            findings.extend(recovery_findings(recovered, rec_stats))
            corpus = recovered_corpus(recovered)
            findings.extend(scan_secrets(corpus, rules))
            ep_findings, ep_inventory = _endpoint_lens(corpus)
            findings.extend(ep_findings)
            endpoints.extend(ep_inventory)
            lens_status["recover"] = "ok"
        except RevScanError:
            raise
        except Exception as exc:
            lens_status["recover"] = f"error: {exc}"

    # --- lens 4: decompile (angr) ---
    blocks: list[dict] = []
    if no_decompile:
        lens_status["decompile"] = "skipped (--no-decompile)"
    else:
        try:
            blocks, dec_stats = decompile_interesting(p, max_functions=max_functions)
            stats.update({f"decompile_{k}": v for k, v in dec_stats.items()})
            corpus = pseudocode_corpus(blocks)
            findings.extend(scan_secrets(corpus, rules))
            ep_findings, ep_inventory = _endpoint_lens(corpus)
            findings.extend(ep_findings)
            endpoints.extend(ep_inventory)
            if blocks:
                findings.append({
                    "kind": "decompile", "rule": "rev.decompile.pseudocode",
                    "severity": "informational", "confidence": "high",
                    "description": f"{len(blocks)} security-relevant function(s) "
                                   "decompiled to pseudocode (see report)",
                    "file": "", "line": 0,
                    "excerpt": ", ".join(b["function"] for b in blocks[:8]),
                })
            lens_status["decompile"] = "ok"
        except RevScanError:
            raise
        except Exception as exc:
            lens_status["decompile"] = f"error: {exc}"

    # dedupe identical (rule, file, excerpt) rows from overlapping corpora
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict] = []
    for f in findings:
        key = (f["rule"], f.get("file", ""), f.get("excerpt", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    stats.update({
        "binary_bytes": len(raw),
        "secret_rules": len(rules),
        "lens_status": lens_status,
    })
    # report truncation keeps the value-add strings first: hidden kinds
    # (stack/tight/decoded) before the static sweep
    hidden_first = ([r for r in recovered if r["kind"] != "static"]
                    + [r for r in recovered if r["kind"] == "static"])
    report = build_report(
        target=str(p), fmt=fmt, bin_info=bin_info, sha256=sha256,
        verdicts=verdicts, stats=stats, duration_s=time.time() - t0,
        findings=deduped, recovered=hidden_first[:400], blocks=blocks,
        endpoints=sorted(set(endpoints)))
    report["report_id"] = f"rev-scan-{uuid.uuid4().hex[:12]}"
    return report


def _endpoint_lens(corpus: list[SourceFile]) -> tuple[list[dict], list[str]]:
    """Reuse shared endpoint extraction, labeled for rev-scan."""
    from challenger.shared.endpoints import DESKTOP_BENIGN_HOSTS, extract_endpoints
    return extract_endpoints(
        corpus,
        rule_prefix="rev",
        file_label="strings",
        ip_description="Hardcoded IP address in strings — possible pinned backend/C2 (CWE-798)",
        benign_hosts=DESKTOP_BENIGN_HOSTS,
    )


# ============================================================ report

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report(*, target: str, fmt: str, bin_info: dict, sha256: str,
                 verdicts: list[dict], stats: dict, duration_s: float,
                 findings: list[dict], recovered: list[dict],
                 blocks: list[dict], endpoints: list[str]) -> dict:
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9),
                                 f.get("rule", ""), f.get("excerpt", "")))
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    return {
        "tool": TOOL,
        "target": target,
        "binary": {
            "path": target, "sha256": sha256,
            "size_bytes": stats["binary_bytes"],
            "format": fmt, **bin_info,
        },
        "identification": verdicts,
        "stats": {**stats, "duration_seconds": round(duration_s, 2)},
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "recovered_strings": recovered,
        "decompiled_functions": [
            {k: v for k, v in b.items() if k != "pseudocode"} for b in blocks],
        "pseudocode": {b["function"]: b["pseudocode"] for b in blocks},
        "endpoints": endpoints,
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    b = report["binary"]
    lines = [
        f"# Reverse-Engineering Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
        f"- binary: {b['format']} · {b.get('bits', '?')}-bit · "
        f"{b['size_bytes']:,} bytes · sha256 {b['sha256'][:16]}…",
        f"- duration: {report['stats']['duration_seconds']}s",
    ]
    if report["identification"]:
        lines.append("- identification: " + "; ".join(
            f"{v['name']} ({v['tier']}: {v['evidence'][:60]})"
            for v in report["identification"]))
    lines.append(
        "- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                  key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none")
    lines += [
        "",
        "> Reverse-engineering findings are static-analysis candidates with "
        "evidence, not confirmed exploits.",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | kind | rule | detail |", "|---|---|---|---|"]
        for f in report["findings"]:
            detail = (f"{f['description']} — `{f['excerpt']}`"
                      if f.get("excerpt") else f["description"])
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} | {detail} |")
    else:
        lines.append("No findings.")
    if report.get("recovered_strings"):
        hidden = [r for r in report["recovered_strings"]
                  if r["kind"] in ("stack", "tight", "decoded")]
        if hidden:
            lines += ["", f"## Recovered hidden strings ({len(hidden)} shown of "
                          f"{len(report['recovered_strings'])})", ""]
            for r in hidden[:100]:
                loc = f" @ {hex(r['decoded_at'])}" if r.get("decoded_at") else ""
                lines.append(f"- [{r['kind']}]{loc} `{r['string'][:120]}`")
    if report.get("pseudocode"):
        lines += ["", "## Decompiled functions", ""]
        for fname, text in report["pseudocode"].items():
            lines += [f"### {fname}", "", "```c",
                      text[:_MAX_PSEUDO_CHARS_PER_FUNC], "```", ""]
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
        f"rev scan {report['report_id']} — {report['target']}\n"
        f"format {report['binary']['format']} · "
        f"findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths
