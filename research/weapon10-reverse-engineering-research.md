# Weapon 10 — Reverse Engineering: research brief (2026-11-22)

Status: RESEARCH ONLY. Verified live via PyPI JSON API + GitHub repos API on
2026-11-22. Not a build order.

## What the arsenal already covers (don't rebuild)

- desktop-scan (w5): PE/.NET/Electron TRIAGE — identify, hardening bits
  (ASLR/DEP/CFG), import sinks, ASCII/UTF-16 strings, secrets/endpoints,
  .NET heaps, asar + webPreferences audit.
- deep-scan (w6): angr CFGFast + dangerous-import sink reachability.
- emu-scan (w9): qiling sandboxed execution → behavior events (net/crypto/
  file/injection/persistence).
- runtime-scan (w7): frida live instrumentation of a process.

None of them answer the RE question: "what does this binary actually DO,
function by function." Triage sees strings/imports; deep-scan sees one call
graph; emulation sees runtime behavior. Missing layer = code understanding:
decompilation, obfuscated-string recovery, library-vs-user code separation,
packer/compiler identification, crypto + anti-analysis recognition.

## Verified building blocks (all pip-importable = native absorption OK)

| Capability | Library | Status (verified 2026-11-22) |
|---|---|---|
| Decompile to C-like pseudocode | angr.analyses.Decompiler | ALREADY IN VENV (angr 10.0.7, import-verified) |
| Disassembly | capstone 5.0.7 | ALREADY IN VENV (via qiling) |
| Obfuscated/stack/tight/decoded strings | flare-floss 3.2.0 | ACTIVE (pushed 2026-11-15), pure-py3 wheel, Windows OK |
| Binary parsing PE/ELF/Mach-O | LIEF 1.0.0 | ACTIVE (2026-11-17), win_amd64 wheels |
| YARA-style signature matching | yara-python 4.5.4 | ACTIVE (2026-11-13), win_amd64 wheels |
| FLIRT library-function recognition | python-flirt 0.10.2 | win_amd64 wheels; needs .sig files (open sig repos exist) |
| .NET CIL disassembly | dncil 1.0.2 (FLARE) | pure python wheel (managed-code path) |
| Compiler/packer identification | Detect-It-Easy sig DB | ACTIVE (2026-11-22) — signatures are data; port a subset natively |

REJECTED (external-binary rule):
- die-python 0.5.0 — pip bindings but they dlopen the DIE native library;
  requires a DIE install. Violates capabilities-not-wrappers.
- Ghidra / radare2 / rizin / x64dbg / RetDec — no pip-importable engine.
- pe-sieve / hollows_hunter / MalUnpack — live-process unpacking, different
  weapon class (future "unpack-scan" if ever wanted).
- ROPgadget/exploit-dev tooling — offense-dev, not scanner surface.

## Proposed weapon shape (lenses, same architecture as w4-w9)

CLI: `challenger rev-scan <binary> [--functions N] [--no-floss] [--timeout N]`
(sibling: works on PE32/PE32+/ELF/Mach-O; .NET assemblies route to CIL lens).

1. IDENTIFY — compiler/toolchain/packer/protector verdict: ported DIE-style
   signature subset (UPX, ASPack, Themida/VMProtect markers, MSVC/GCC/Clang/
   Go/Rust/.NET/Delphi runtime signatures) + section-entropy heuristics.
   Evidence-separated like DIE (signature match vs heuristic guess).
2. RECOVER-STRINGS — FLOSS pass: stack strings, tight strings, decoded
   strings that desktop-scan's static sweep cannot see. Output feeds the
   EXISTING secrets + endpoint lenses (decompile-then-SAST pattern).
3. SEPARATE — FLIRT matching to tag library/runtime functions so analysis
   depth is spent on user code only (this is what keeps decompile output
   tractable on MB-size binaries).
4. DECOMPILE — angr Decompiler over security-relevant functions: callers of
   dangerous imports (deep-scan's sink list reused), functions referencing
   FLOSS-recovered strings, crypto-constant sites. Pseudocode into the
   report + through the secrets/pattern lenses.
5. RECOGNIZE — crypto algorithm ID by constants (AES S-boxes, SHA-2 IVs,
   MD5/RC4, Base64 tables, Curve25519) + anti-analysis detection
   (IsDebuggerPresent/PEB flags/RDTSC/CPUID hypervisor/Sleep-timing) with
   instruction-level evidence addresses.
6. VERDICT — findings in the standard model (confirmed/candidate/
   inconclusive + evidence locators = function RVA + pseudocode excerpt);
   report json/md/txt, exit codes, Run ID/Findings lines for the UI.

## Value-per-effort phasing

- Phase 1 (highest ratio): lenses 1+2+5 — entropy/packer ID, FLOSS
  recovery feeding existing lenses, crypto constants + anti-debug patterns.
  All pure-Python, no new heavy analysis. ~1 session.
- Phase 2: lens 4 angr decompilation of sink-adjacent functions (angr
  already in venv; Decompiler import-verified). ~1 session.
- Phase 3: lens 3 FLIRT + lens 6 .NET CIL (dncil) — needs .sig acquisition
  and managed-code plumbing. ~1 session.
- Frontend card: same 4-file wiring pattern as emu-scan (config-forge.mjs
  route + api.js + Scan.jsx card/panel). ~1 hour.

## Honest limits to state up front

- angr decompilation quality is below Ghidra/Hex-Rays; pseudocode is
  good enough for secrets/sink/pattern lenses, not for human-grade full
  listing. Position as "targeted pseudocode", not a decompiler product.
- FLOSS on a 10MB+ binary takes minutes (vivisect emulation); needs the
  watchdog pattern from emu-scan and a --no-floss escape hatch.
- Packed/protected binaries (Themida/VMProtect) defeat static RE by
  design — the honest verdict there is "packed: X, static surface
  unavailable, use emu-scan" (cross-weapon handoff is a feature).
- FLIRT needs signature files; open .sig coverage for modern MSVC is
  partial. Phase 3 may shrink to "Go/Rust runtime tagging" if sigs lack.
- python-flirt 0.10.2 is the only stale-ish dep (2024-era); verify before
  Phase 3.
