# Design: Source & Pseudocode Recovery Feeding `repo-scan`

> **Status:** DESIGN ONLY (Phase 3). No implementation, tool installation, or sample execution is authorized under this document until explicitly approved.

---

## 1. Goal

Today, Challenger's binary and mobile scanners (`apk-scan`/`mobile-scan`, `desktop-scan`, `deep-scan`, `rev-scan`/`binary-scan`) inspect only manifests, plists, import tables, extracted constant strings, and small decompiled snippets. Consequently:

- `repo-scan`'s multi-language AST/regex sink rules (`src/challenger/reposcan.py::SINK_RULES`), structured config parsers, dependency lockfile/manifest scanners (`scan_dependencies`), and line-context secret rules (`scan_secrets`) cannot inspect compiled packages as code trees.
- Control-flow reachability (`deepscan.py::analyze_binary`) finds *which imported stub is called*, but cannot see *what data/format string flows into a C call* (`strcpy(dst, src)`, `printf(user_input)`), nor can string-sweep regexes resolve full C#/Java method context or embedded resource files.

**Objective:** Given a packaged mobile or desktop artifact (`.apk`, `.jar`, `.dex`, `.NET` `.exe`/`.dll`, native PE/ELF/Mach-O, PyInstaller `.exe`, or Electron `.asar`), recover as much real source (or faithful C-like pseudocode for native binaries) as possible into an isolated run directory, then hand that recovered directory to the **existing `repo-scan` analysis engine** (`iter_source_files`, `scan_secrets`, `scan_sinks`, `scan_dependencies`) as a virtual repository.

**Non-Goal:** Do **not** build a second vulnerability engine, taint solver, or separate top-level weapon. Recovery is an internal pipeline **stage** feeding existing `repo-scan` logic better structured input.

---

## 2. Honest Scope Per Input Type

The statements and ranges below MUST be surfaced verbatim (concisely paraphrased only for badge length, preserving the exact technical caveats) in JSON/Markdown/HTML reports and the UI weapon cards.

| Input Format | Backend & License | Output Fidelity | Expected Recovery Rate | Known Failure Modes |
|---|---|---|---|---|
| **Android APK / JAR / DEX** | **`jadx`** (`skylot/jadx`, **Apache-2.0**, external CLI subprocess) | **Near-complete Java source** + decoded `AndroidManifest.xml` + resources (`res/`, `assets/`, bundled JS/config) | **85%–98%** of classes on unobfuscated APKs; **60%–85%** (identifiers mangled) with ProGuard/R8 | Method body decompilation failure on complex try/catch/synthetic bytecode (`/* JADX: method processing error */`); encrypted/packed stub DEX loaders (Jiagu/Bangcle/DexProtector); reflection-heavy dynamic DEX loading; OOM/timeout on multi-dex monoliths (`classes1..N.dex`); identifier renaming loss under ProGuard/R8. |
| **.NET `.exe` / `.dll` (CLR / MSIL)** | **`ilspycmd`** (`icsharpcode/ILSpy`, **MIT**, external `dotnet` CLI tool) | **Near-complete, often compilable C# project** (`.csproj` + `.cs` + extracted embedded resources) | **90%–99%** of types on standard Framework/.NET 6+ assemblies | Native AOT / ReadyToRun stripped IL (little or no MSIL left); single-file `.NET` bundle host requiring bundle header extraction before IL disassembly; mixed-mode C++/CLI native sections; ConfuserEx / VMProtect / Eazfuscator control-flow obfuscation and string encryption; async/iterator compiler state-machine boilerplate lowering readability. |
| **Native PE / ELF / Mach-O** | **Ghidra Headless (`analyzeHeadless`)** (`NationalSecurityAgency/ghidra`, core **Apache-2.0** framework + U.S. gov public domain work; per-module notices; standalone `GPL/` helpers executed externally as subprocesses). **Fallback:** existing **`angr` decompiler** (`revscan.py::decompile_interesting`) when Ghidra is unavailable | **C-LIKE PSEUDOCODE ONLY — NOT original source** (no original comments, macros, local variable names unless DWARF/PDB symbols exist; types inferred heuristically) | **60%–85%** of discovered non-library functions yield readable pseudocode via Ghidra (**20%–55%** on sink-adjacent subset via `angr` fallback) | Stripped binaries lose function/struct names; indirect calls (`vtables`, jump tables, PLT/IAT thunks) fracture CFGs; C++/Rust/Go template & monomorphization bloat; VM/UPX/Themida packers hide real `.text` code until unpacked; heavy optimization (`-O3`/SIMD/tail-call merging) produces misleading control flow; Go/Rust binaries lack C ABI conventions without specialized type signatures; very large binaries (>20 MB) hit per-target analysis timeouts. |
| **PyInstaller `.exe`** | **Stage 1:** **Original, small, in-house CArchive + PYZ extractor** (written from scratch reading PyInstaller PKG header / ZlibArchive TOC; **NEVER vendor, copy, or adapt GPL `pyinstxtractor` code**). **Stage 2:** External optional `.pyc` decompiler (`pycdc`, **GPL-3.0**, invoked only as external user-installed CLI) + stdlib `dis` / constant fallback (run inside sandboxed subprocess) | **Recovered `.py` source** (when `.pyc` decompiler succeeds & Python version is supported) + plain data/config files bundled in CArchive; otherwise bytecode disassembly + constant strings | **80%–95%** bytecode/file extraction; **40%–90%** `.pyc` -> `.py` source (highly Python-version dependent) | Newer Python 3.12–3.14 opcodes/exception-tables exceed older decompilers (`pycdc` partial coverage -> syntax errors or fallback to disassembly); PyInstaller `--key` bytecode encryption (`PYZ` entries AES/TinyAES encrypted prior to v6 removal); Cython-compiled `.pyd`/`.so` extensions yield native binaries instead of `.pyc`; `marshal.loads` recursion/DoS on malformed `.pyc` (requires isolated subprocess + memory/depth bounds). |
| **Electron `.asar`** | **In-house ASAR unpacker** (extending `desktopscan.py::parse_asar`) + external/lightweight JS beautifier (`js-beautify` MIT / line-splitting fallback) + source-map follower (`.js.map` **MIT/standard Source Map v3**, local map refs only) | **Complete unpacked JS/TS/HTML/JSON tree**; beautified bundles; **near-original TypeScript/ES source** where `.js.map` includes `sourcesContent` | **95%–100%** raw bundle recovery; **75%–95%** readable pre-bundle source when `.map` is shipped; **50%–70%** (minified readability) without maps | Webpack/Vite/esbuild heavily minified single-line bundles without embedded `.js.map`; `app.asar.unpacked/` native `.node` addons (which require handing off to native binary recovery instead); V8 bytecode cache (`.jsc` via Bytenode — no JS source recovered without V8 disassembler); commercial JS obfuscators (`javascript-obfuscator` control-flow flattening + string array rotation). |

**Mandatory Report / UI Disclosure String (verbatim core):**
> *Source recovery produces original-equivalent code only for managed/interpreted bundles (APK/DEX, .NET MSIL, PyInstaller bytecode, Electron ASAR). For native binaries (PE/ELF/Mach-O), output is **C-like pseudocode**, not original source, and may omit inlined logic, stripped symbols, or packed regions.*

---

## 3. Backend Interface & Execution Safety Contract

### 3.1 Python Interface (`src/challenger/recovery/base.py` — planned)

All backends implement one uniform protocol:

```python
def detect(input_path: Path) -> str | None:
    """Return canonical input format ('apk'|'jar'|'dex'|'dotnet'|'native'|'pyinstaller'|'asar') or None."""

def probe_backend() -> BackendStatus:
    """Discover external binary on PATH / known env vars and parse `--version`.
    Never raises on missing tool; sets status='needs_setup' and message='needs setup: install <tool>'."""

def recover(input_path: Path, out_dir: Path, limits: RecoveryLimits) -> RecoveryManifest:
    """Run bounded recovery into `out_dir` and return complete unit-level provenance & coverage."""
```

#### Data Contracts

- **`BackendStatus`**: `backend: str`, `available: bool`, `status: Literal["ready", "needs_setup", "version_unsupported"]`, `tool_name: str`, `tool_version: str | None`, `install_hint: str` (`"needs setup: install jadx"` / `"needs setup: install ilspycmd"` / `"needs setup: install ghidra"` / `"needs setup: install pycdc"`).
  - **Missing-tool invariant:** A missing external tool NEVER crashes a scan and NEVER silently emits zero findings as `"clean"`. It sets `status = "needs_setup"`, records `"needs setup: install <tool>"` in the manifest & report coverage table, emits an informational setup/coverage note, and falls back (`angr` for native, raw disassembly/strings for PyInstaller, `desktopscan` metadata for `.NET`/APK) cleanly.
- **`RecoveryLimits`**:
  - `timeout_s: int = 120` (wall-clock subprocess deadline per backend run)
  - `max_output_bytes: int = 128 * 1024 * 1024` (hard cap on unpacked/decompiled disk output)
  - `max_stdout_bytes: int = 4 * 1024 * 1024` (streaming stdout/stderr cap; kills child if exceeded)
  - `max_units: int = 5000` (max classes / types / functions / `.pyc` entries recovered per artifact)
  - `max_file_bytes: int = 512 * 1024` (matching `reposcan.run_repo_scan` default)
  - `max_archive_ratio: int = 100` (zip-bomb guard: abort if uncompressed / compressed ratio > `100:1` or cumulative decompressed bytes > `max_output_bytes`)
- **`RecoveredUnit`**:
  - `unit_id: str` (e.g., `com.example.AuthHelper` for APK, `Demo.SqlRepo::Run` for .NET, `FUN_00401200@0x401200` for native, `app/secret_loader.py` for PyInstaller, `main.js` or `src/preload.ts` for ASAR)
  - `kind: Literal["class", "assembly_type", "function", "module", "script", "resource"]`
  - `address: str | None` (hex VA for native functions, e.g. `"0x401200"`)
  - `status: Literal["recovered", "partial", "failed"]`
  - `reason: str | None` (populated for `partial`/`failed`, e.g., `"JADX method body error"`, `"unsupported Python 3.13 opcode"`, `"Ghidra timeout per function"`, `"V8 bytecode .jsc skipped"`)
  - `relpath: str | None` (POSIX relative path inside `out_dir`, e.g. `sources/com/example/AuthHelper.java`)
  - `sha256: str | None` (SHA-256 of emitted recovered file on disk)
  - `original_source_hint: str | None` (from `.js.map` `sources[]` or DWARF/PDB path when available)
- **`RecoveryManifest`**:
  - `input_format: str`, `input_sha256: str`
  - `backend_name: str`, `backend_version: str`, `backend_status: str`
  - `fallback_used: bool` (e.g. `angr` used because Ghidra missing)
  - `duration_seconds: float`, `timed_out: bool`, `truncated: bool`
  - `output_dir: str`, `total_bytes_written: int`
  - `counts: dict[str, int]` (`recovered`, `partial`, `failed`, `total`)
  - `units: list[RecoveredUnit]`

### 3.2 Mandatory Sandbox & Untrusted-Input Guards

Every external decompiler and archive extractor parses untrusted attacker-controlled bytes and **NEVER executes the analyzed sample**:

1. **Isolated Subprocess Execution:** External tools (`jadx`, `ilspycmd`, Ghidra `analyzeHeadless`, `pycdc`, and even in-process Python `.pyc` `marshal` inspection helpers) execute via `subprocess` with:
   - `timeout=limits.timeout_s` (+ process-tree kill on timeout — Windows Job Object / `taskkill /T /F`, POSIX `start_new_session=True` + `os.killpg`).
   - **Stdout/stderr byte cap** (`limits.max_stdout_bytes`) and **environment sanitization** (minimal env vars, no proxy/token leakage, `--disable-network` / offline flags: Java `-Djava.net.useSystemProxies=false` / Ghidra offline project dir).
   - **Low privilege:** Run inside dedicated restrictive scratch workdir with no write permissions outside `out_dir`, disabling Gradle/plugin auto-downloads or Ghidra extension loading (`-noanalysis` script restrictions).
   - **Guaranteed cleanup** of transient Ghidra `.rep` project dirs / temp extract dirs via `try ... finally`.
2. **Archive Bomb & Traversal Defense:**
   - Reject any archive entry containing `..`, leading `/`/`\`, drive letters (`C:`), symlinks (`S_ISLNK`), or resolved target escaping `(out_dir.resolve()).is_relative_to(...)` (`Zip Slip`).
   - Enforce pre-extract size accounting (`.file_size` + streaming byte counter, never trusting ZIP header `file_size` alone — read in 64 KiB chunks tracking cumulative output and compression ratio <= `max_archive_ratio`).
   - Reject nested recursive archives beyond depth 1 unless explicitly targeted (e.g. PyInstaller CArchive -> single `PYZ` zlib stream).

---

## 4. Feeding the Recovered Tree into `repo-scan`

Once `recover()` completes inside `<run_dir>/recovered/<target_id>/`:

1. **Manifest-Guided Tree Indexing:** Call `reposcan.iter_source_files(out_dir, limits.max_file_bytes)` — or wrap with a `RecoveryManifest` index mapping every `relpath` back to its `RecoveredUnit` record (`unit_id`, `address`, `kind`, `original_source_hint`).
2. **Existing Engines Unchanged:** Pass the resulting `list[SourceFile]` directly into:
   - `reposcan.scan_secrets(files, load_builtin_secret_rules())`
   - `reposcan.scan_sinks(files)` (which now includes C# rules and native C pseudocode rules — see Section 5)
   - `reposcan.scan_dependencies(files, intel=intel)` (automatically picks up `package-lock.json`, `requirements.txt`, `go.mod`, or recovered Electron/PyInstaller/APK manifest artifacts).
3. **Dual Provenance on Every Resulting Finding:**
   A wrapper `enrich_recovered_findings(findings, manifest)` attaches provenance fields onto each dict while leaving existing `reposcan` keys (`file`, `line`, `excerpt`, `rule`, `kind`, `severity`, `confidence`, `status`) 100% backward compatible:
   - **`file`** & **`line`**: relative path and 1-based line inside the recovered file (`sources/com/acme/NetClient.java:42`, `decompiled/FUN_004011a0.c:19`), so reports show real line-numbered excerpts around the exact decompiled line.
   - **`origin`**: nested provenance object:
     ```json
     "origin": {
       "recovered_from": "sample_win.exe",
       "backend": "ghidra-headless 11.3",
       "unit": "process_packet",
       "address": "0x4011a0",
       "source_fidelity": "pseudocode",
       "unit_status": "recovered",
       "original_source_hint": null
     }
     ```
   - **Reachability linkage (`native`):** When `unit_status`/`address` matches a function recovered in `deepscan`'s call graph, annotate `origin.reachable: bool` and `origin.callers: [...]` (detailed in Section 5b).
   - **Cross-weapon `group_id`:** Derived `compute_group_id(finding)` runs on every finding automatically via `shared/reports.py::tally_findings` without changing `compute_fingerprint`.

---

## 5. New Rules Needed in `reposcan.py`

All new rules use the exact `reposcan.SinkRule(id, severity, confidence, description, pattern, files, cwe)` dataclass schema.

### 5a. C# Dangerous-Sink Rules (`files = r"\.cs$"`)

Existing `desktopscan.py::_DOTNET_SINK_RULES` scans raw string literals only and misses actual C# syntax (`SqlCommand`, concatenation in SQL/process calls, lambda TLS bypasses, JSON `TypeNameHandling.All`). Adding AST/text rules over `ilspycmd`-recovered `.cs` files fills that gap:

| `SinkRule.id` | Severity | Confidence | Pattern Scope (on `.cs`) | CWE |
|---|---|---|---|---|
| `sink.cs.process-start` | `high` | `medium` | `Process\.Start\s*\(` or `ProcessStartInfo` with dynamic arg (`\+`, `\$"`, `string\.Format`, identifier arg rather than pure literal) | CWE-78 |
| `sink.cs.sql-concat` | `high` | `medium` | `(SqlCommand\|OleDbCommand\|OdbcCommand\|MySqlCommand\|NpgsqlCommand\|CommandText\|ExecuteReader\|ExecuteNonQuery\|ExecuteScalar)\s*[=(][^;\n]*(\+\|\$"\|\bstring\.Format\b)` | CWE-89 |
| `sink.cs.insecure-deserialization` | `high` | `high` | `\b(BinaryFormatter\|SoapFormatter\|NetDataContractSerializer\|LosFormatter\|ObjectStateFormatter)\.Deserialize\b` OR `TypeNameHandling\s*=\s*TypeNameHandling\.(All\|Objects\|Auto)` | CWE-502 |
| `sink.cs.tls-validation-disabled` | `high` | `high` | `(ServerCertificateValidationCallback\|ServerCertificateCustomValidationCallback)\s*[+=]=[^;\n]*(=>\s*true\|DangerousAcceptAnyServerCertificateValidator)` | CWE-295 |
| `sink.cs.weak-crypto` | `medium` | `high` | `\b(DESCryptoServiceProvider\|TripleDESCryptoServiceProvider\|RC2CryptoServiceProvider\|MD5CryptoServiceProvider\|SHA1CryptoServiceProvider\|MD5\.Create\|SHA1\.Create)\b` OR `CipherMode\.ECB` | CWE-327 |

*(Plus `sink.generic.hardcoded-password` extended to `.cs` and `.cs:.sln/.csproj` config/XML/JSON hints already covered by existing extensions.)*

### 5b. Native C Pseudocode Rules (`files = r"\.(c|h|pseudo\.c)$"`) + `deep-scan` Reachability Wiring

| `SinkRule.id` | Severity | Default Confidence (before reachability) | Pattern Scope (Ghidra / `angr` C-like pseudocode) | CWE |
|---|---|---|---|---|
| `sink.c.unchecked-buffer-copy` | `high` | `medium` | `\b(strcpy\|strcat\|wcscpy\|wcscat\|gets\|_gets_s\|sprintf\|vsprintf\|swprintf)\s*\(` (excludes bounded `strncpy`/`snprintf` literal forms) | CWE-120 / CWE-787 |
| `sink.c.unbounded-scanf` | `medium` | `medium` | `\b(s?scanf\|fscanf)\s*\([^;]*%s` | CWE-120 |
| `sink.c.format-string-nonliteral` | `high` | `medium` | `\b(printf\|fprintf\|dprintf\|syslog)\s*\(\s*(?!\"\|[^,]+,\s*\")[A-Za-z_]\w*` (first/fmt argument is a variable expression, not a string literal) | CWE-134 |
| `sink.c.hardcoded-key-literal` | `medium` | `low` | `(?i)(key\|secret\|aes_key\|hmac\|iv\|token)\s*(?:\[[^\]]*\])?\s*=\s*(?:\{\s*0x[0-9a-f]{2},\|\"[A-Za-z0-9+/=]{12,}\")` | CWE-798 |
| `sink.c.weak-crypto-call` | `medium` | `medium` | `\b(MD5_Init\|MD5_Update\|DES_set_key\|DES_ecb_encrypt\|RC4\|RC4_set_key\|EVP_md5\|EVP_des_ecb\|CryptEncrypt)\s*\(` | CWE-327 |

#### Explicit Reachability Wiring (`deep-scan` CFG -> Pseudocode Findings)

Native binaries routinely contain dead utility code, linked runtime stubs, and CRT wrappers. Reporting a pseudocode `strcpy` hit without reachability produces noisy false positives. Therefore:

1. Each recovered native pseudocode file encodes its function address (e.g. `manifest.unit_by_relpath[relpath].address`, such as `0x401200`).
2. `binaryscan` already constructs **one** `angr` `(proj, cfg)` (Phase 2c) or imports Ghidra's call graph. A shared helper `deepscan.is_function_reachable(cfg, proj.entry, func_addr) -> ReachabilityResult(reachable: bool, shortest_path: list[str] | None)` computes whether `func_addr` has a call-graph path from `entry` (or any exported DLL function!).
3. Every `sink.c.*` finding emitted from recovered pseudocode MUST join against that reachability result:
   - **Reachable (`reachable=True`):** label description `[REACHABLE from entry via 0x401000 -> 0x401200]`, set `confidence = "high"`, set `reachability = "reachable"`, `status = "candidate"` (static reachability is strong evidence; confirmed status still requires runtime/emulation observation per `docs/status-policy.md`).
   - **Unreachable (`reachable=False`):** label description `[UNREACHABLE — no call-graph path found from entry]`, downgrade `confidence = "low"`, downgrade severity one tier (`high -> medium`, or annotate clearly), set `reachability = "unreachable"`, `status = "candidate"`.
   - **Unknown (CFG unavailable / packed):** set `reachability = "unknown"`, `confidence = "low"`.

---

## 6. Status, Coverage Honesty & Legal/Authorization Gate

### 6.1 Coverage Reporting & "No False Clean" Invariant

Every scan with recovery enabled emits a structured `recovery_coverage` block in JSON/Markdown/HTML:

```json
"recovery_coverage": {
  "input_format": "apk",
  "backend": "jadx 1.5.0",
  "fallback_used": false,
  "units_total": 420,
  "units_recovered": 398,
  "units_partial": 14,
  "units_failed": 8,
  "recovered_pct": 94.8,
  "partial_pct": 3.3,
  "failed_pct": 1.9,
  "complete_enough_for_clean_verdict": true,
  "coverage_warnings": []
}
```

**Never Report "Clean" on Significant Recovery Failure:**
- If `backend_status == "needs_setup"`, `timed_out == True`, `units_total == 0`, or `failed_pct >= 15.0%` (or `(failed + partial) >= 30.0%`), `complete_enough_for_clean_verdict = False`.
- Markdown/HTML/TXT summaries and verdict banners MUST display **"INCOMPLETE COVERAGE — DO NOT TREAT AS CLEAN"** with the exact `% recovered / % partial / % failed` and failed reasons (e.g., `needs setup: install jadx`, `packed UPX section`, `32/80 functions failed`). Zero findings under incomplete recovery MUST emit status `incomplete` / advisory finding `recovery.incomplete-coverage`, NEVER `clean`.

### 6.2 Finding Status Alignment (`docs/status-policy.md`)

- **Default `status = "candidate"`:** Static `repo-scan` findings over recovered source or native pseudocode are ALWAYS `candidate` by default, honoring `docs/status-policy.md` ("Heuristic signal / static observation where exploitability was not proven").
  *(Note: side-weapon JSON keeps severity ranking for sorting/triage, while any normalized core `Finding` model mapping strictly keeps `status = FindingStatus.candidate` until runtime/emulation proves execution.)*
- **Upgrade Path:** Only corroborating evidence from `emu-scan` or opt-in `runtime-scan` via `mission.fuse()` (matching on `group_id`) may promote a recovered-code finding to `confirmed` — and `rejected` / `inconclusive` / `error` findings never transition to `confirmed`.

### 6.3 Storage, Excerpts & Authorized Export Gate

- **Run Directory Storage:** Recovered files live strictly under `<run_dir>/recovered/<run_id>/` inside the server/local workspace, never copied into HTML/PDF report templates wholesale.
- **Capped Excerpts in Reports:** HTML, PDF, Markdown, and JSON reports contain ONLY capped (<= 5 lines context, <= 240 chars/line, line-numbered, secret-redacted via `redact_line_multi`) excerpts around each matched finding.
- **Explicit Authorization Gate Before Any Tree Export:** Downloading, zipping, or copying out `<run_dir>/recovered/` (CLI `--export-recovered <zip>` or API `/api/report/<id>/export-recovered`) MUST check an explicit acknowledgment flag mirroring `src/challenger/config.py::authorization.acknowledged`:
  - `export_authorization.acknowledged: true` (CLI `--i-am-authorized` / config flag / API confirmation modal checkbox).
  - Unacknowledged export requests immediately abort with exit code `3` / HTTP `403` and display this notice (non-advisory):
    > *"Authorization Required: Analyze and export recovered code only for software you own or have explicit authorization to assess. Redistributing decompiled third-party code may be restricted by applicable law or license terms in your jurisdiction. Provide `authorization.acknowledged=true` (or confirm below) to proceed with export."*

---

## 7. Verification & Test Strategy (Future Build Phase)

All tests use **small, locally built, known-answer fixtures** checked in or compiled cleanly in CI (NO third-party commercial malware or unauthorized vendor APKs/EXEs, and NEVER execute an analyzed sample during test scans):

1. **Java / APK Fixture (`sample_recovery.apk` / `.jar`):** Small custom Java source (`SecretService.java` containing a fake AWS key + `Runtime.getRuntime().exec(cmd)` + `executeQuery("SELECT ... " + id)`), compiled with `javac` (+ `d8` -> `.dex` / APK).
2. **.NET Fixture (`sample_dotnet_recovery.dll`):** Small custom C# class library with planted `BinaryFormatter.Deserialize`, `SqlCommand` string concatenation, `=> true` TLS callback, and a hardcoded secret split into C# syntax strings invisible to basic ASCII sweeps.
3. **Native C Fixture (`sample_native_overflow.elf` / `.exe`):** Small C program with two functions: `main()` calling reachable `vuln_copy(argv[1])` containing `strcpy(buf, s)` and `printf(s)`, plus an unreachable dead helper `unused_md5()` calling `MD5_Init` (proves `reachable` vs `unreachable` discrimination).
4. **PyInstaller Fixture (`sample_pyinst_bundle.exe`):** Trivial Python script (`KEY = "ghp_..."`, `eval(x)`) packaged locally to verify the original CArchive/PYZ extractor recovers `.pyc` entries cleanly without executing the `.exe`.
5. **Electron ASAR Fixture (`sample_recovery_sourcemap.asar`):** Extended with a minified bundle + `.js.map` containing TypeScript `sourcesContent` with a hidden `sink.js.sql-template`.

### Proof-of-Value & Safety Metrics

- **Metric 1 (`unit_recovery_pct`):** Percentage of expected planted classes/types/functions/modules reported `recovered` per fixture (target thresholds: `>= 90%` APK/.NET/ASAR, `>= 75%` native functions, `>= 85%` PyInstaller entries).
- **Metric 2 (`delta_vs_baseline_findings`):** Count of true-positive findings discovered via `repo-scan` on recovered code **minus** findings reported by baseline `apk-scan`/`desktop-scan`/`rev-scan` strings-only passes — directly proving net new recall on C# syntax sinks, Java source sinks, pseudocode `strcpy`/`printf` dataflows, and source-mapped ASAR code.
- **Safety Regression Suite:** Automated negative tests verifying (a) Zip Slip & Zip Bomb payloads abort cleanly, (b) missing external binary emits `"needs setup: install <tool>"` cleanly without crashing or reporting `"clean"`, (c) subprocess timeouts kill child process trees, (d) unacknowledged `--export-recovered` returns exit code `3` / `403`, and (e) sample execution count remains `0`.

---

## 8. Relation to the Phase 2 Merge

Code recovery is **NOT** a new separate weapon. It slots directly as a new optional/configurable **stage** inside the merged Phase 2 modules:

1. **Inside `mobile-scan` (`src/challenger/mobilescan.py`):**
   - Current pipeline: `extract_facts` (manifest/plist + strings) -> secrets/endpoints/api_sinks.
   - With Phase 3: `mobile-scan --recover` adds a `"recover"` stage between metadata extraction and `repo-scan` pass for Android (`.apk` -> `jadx` -> `reposcan.iter_source_files` -> `scan_secrets` + `scan_sinks` + `scan_dependencies`), reusing `shared/findings.py::compute_group_id` so recovered Java sinks and manifest/DEX findings group cleanly in `mission.fuse()`.
   - iOS `.ipa` native Mach-O binaries inside `Payload/*.app/` can delegate their executable binary optionally to the native pseudocode recovery stage (`Ghidra`/`angr`) while bundled JS runs through ASAR/JS beautification.
2. **Inside `binary-scan` (`src/challenger/binaryscan.py`):**
   - Phase 2 stages: `VALID_STAGES = ("triage", "static_analysis")`.
   - Phase 3 extends this cleanly to `VALID_STAGES = ("triage", "recover", "static_analysis")`:
     - **`triage`**: Fast surface detection (`detect(target)` inspects PE CLR header for `.NET`, PyInstaller `MEI` magic cookie for PyInstaller, Electron `.asar`, native PE/ELF/Mach-O). Still runs `angr` `0` times if `--stage triage` only.
     - **`static_analysis`** (when native binary): builds **one** `angr` `(proj, cfg)` via `deepscan.build_angr_cfg(p)`.
     - **`recover`**: dispatches to `.NET (ilspycmd)` / `PyInstaller` / `ASAR` / `Native (Ghidra headless, or shared (proj, cfg) angr fallback)`, feeds recovered files into `reposcan`, and — for native C pseudocode — joins hits against the single shared `cfg` reachability map!
3. **Behavioral Engines (`emu-scan`, `runtime-scan`):** Remain untouched separate behavioral stages (`mission.fuse()` correlates recovered-code candidates with observed runtime/emulated behavior via `group_id`).

---

## 9. Effort Estimates, Risks & Recommended Build Order

| Backend | Effort | Risk | Key Risk Factors |
|---|---|---|---|
| **1. Electron ASAR + JS Beautify + Source Map** | **S** (1–2 days) | **Low** | Builds directly on `desktopscan.parse_asar`; only path sanitization, JS chunk splitting/beautify, and `.js.map` `sourcesContent` unpacking needed; zero external heavy runtime dependency. |
| **2. Android `jadx` Backend** | **S–M** (2–3 days) | **Low–Med** | Mature Apache-2.0 CLI (`jadx --deobf` flags); main risks are Java heap limits / multi-dex timeouts and exit-code partial-failure parsing to populate per-class `RecoveryManifest`. |
| **3. .NET `ilspycmd` Backend + 5a C# Rules** | **M** (3–4 days) | **Medium** | External `dotnet` / `ilspycmd` tool availability; single-file `.NET` bundle extraction edge cases; writing clean C# `SinkRule` regexes avoiding false positives on string literals/comments. |
| **4. Original PyInstaller Extractor + `.pyc` Decompiler** | **M–L** (4–6 days) | **Med–High** | **Zero GPL code copying** requires careful clean-room implementation of CArchive/PKG TOC + zlib decompression; external Python `.pyc` decompilers lag on Python 3.12–3.14 opcodes, requiring graceful fallback to sandboxed bytecode disassembly + constant extraction. |
| **5. Ghidra Headless + `angr` Fallback + 5b C Rules & Reachability Join** | **L** (6–8 days) | **High** | Headless Ghidra startup latency (~5–15s per binary), temp `.rep` project cleanup, custom post-script exporting `(function, address, status, .c)`, plus mapping Ghidra rebased addresses back onto `deepscan`/`angr` CFG entry addresses cleanly despite ASLR base differences. |

### Recommended Build Order

1. **Foundation (`recovery/base.py`, sandbox runner, `RecoveryManifest`, coverage honesty & export gate)** — guarantees security bounds, `"needs setup"` handling, and schema stability upfront before adding any backend.
2. **Electron `.asar` + Source Map backend** — smallest surface, validates end-to-end `recover -> reposcan -> group_id -> coverage` plumbing immediately in CI without external binaries.
3. **`jadx` (`mobile-scan`)** — immediate high-value win on Android APKs (reusing existing `sink.java.*` rules in `reposcan.py` immediately!).
4. **`ilspycmd` + C# `SinkRule`s (`binary-scan`)** — high fidelity on `.NET` assemblies where raw-string scanning currently underperforms.
5. **Original PyInstaller extractor + `.pyc` decompiler/disassembler (`binary-scan`)** — fills Python-frozen EXE blind spot safely with isolated subprocess parsing.
6. **Ghidra Headless + `angr` pseudocode fallback + C pseudocode rules & `deepscan` reachability join (`binary-scan`)** — highest complexity last, layered seamlessly over the already-proven `RecoveryManifest` and Phase 2 shared-CFG architecture.
