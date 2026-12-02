"""Code-recovery foundation: format detection, sandboxed execution, provenance & export gate.

Never executes analyzed samples. External decompilers are optional tools discovered
at runtime; missing tools report ``needs setup: install <tool>`` without crashing.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Literal

from challenger.reposcan import (
    load_builtin_secret_rules,
    scan_dependencies,
    scan_secrets,
    scan_sinks,
    iter_source_files,
)
from challenger.secrets.redact import redact_line_multi
from challenger.shared.binary import detect_binary_format

_PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

SCOPE_DISCLOSURES: dict[str, str] = {
    "apk": "APK/JAR/DEX recovery produces near-complete Java source via jadx (Apache-2.0); ProGuard/R8 identifiers remain mangled and method bodies may partially fail.",
    "jar": "APK/JAR/DEX recovery produces near-complete Java source via jadx (Apache-2.0).",
    "dex": "APK/JAR/DEX recovery produces near-complete Java source via jadx (Apache-2.0).",
    "dotnet": ".NET recovery produces near-complete, often compilable C# projects via ilspycmd (MIT); Native AOT or heavily obfuscated assemblies may yield partial/failed units.",
    "native": "Native binary recovery produces C-LIKE PSEUDOCODE ONLY (not original source) via Ghidra headless or angr fallback; comments, macros, and stripped symbols cannot be recovered.",
    "pyinstaller": "PyInstaller recovery extracts embedded .pyc modules and data with an in-house extractor, then attempts source recovery; newer Python opcodes fall back to bytecode disassembly.",
    "asar": "Electron ASAR recovery unpacks and beautifies JS bundles and reconstructs original files from embedded Source Maps when shipped.",
}

EXPORT_AUTH_NOTICE = (
    "Authorization Required: Analyze and export recovered code only for software you own "
    "or have explicit authorization to assess. Redistributing decompiled third-party code may "
    "be restricted by applicable law or license terms in your jurisdiction. "
    "Set authorization.acknowledged=true to proceed with export."
)


class RecoveryError(Exception):
    """Base error for code-recovery operations."""


class RecoverySandboxError(RecoveryError):
    """Raised when sandbox limits, traversal checks, or archive bomb guards trigger."""


class ExportAuthorizationError(RecoveryError):
    """Raised when exporting a recovered source tree without explicit acknowledgment."""


@dataclass(frozen=True)
class RecoveryLimits:
    timeout_s: float = 120.0
    max_output_bytes: int = 128 * 1024 * 1024
    max_stdout_bytes: int = 4 * 1024 * 1024
    max_units: int = 5000
    max_file_bytes: int = 512 * 1024
    max_archive_ratio: int = 100


@dataclass(frozen=True)
class BackendStatus:
    backend: str
    available: bool
    status: Literal["ready", "needs_setup", "version_unsupported"]
    tool_name: str
    tool_version: str | None = None
    install_hint: str = ""
    executable: str | None = None


@dataclass
class RecoveredUnit:
    unit_id: str
    kind: Literal["class", "assembly_type", "function", "module", "script", "resource"]
    status: Literal["recovered", "partial", "failed"]
    address: str | None = None
    reason: str | None = None
    relpath: str | None = None
    sha256: str | None = None
    original_source_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RecoveryManifest:
    input_format: str
    input_sha256: str
    backend_name: str
    backend_version: str
    backend_status: str
    output_dir: str
    install_hint: str = ""
    fallback_used: bool = False
    duration_seconds: float = 0.0
    timed_out: bool = False
    truncated: bool = False
    total_bytes_written: int = 0
    units: list[RecoveredUnit] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        cov = build_coverage_summary(self)
        return {
            "input_format": self.input_format,
            "input_sha256": self.input_sha256,
            "backend_name": self.backend_name,
            "backend_version": self.backend_version,
            "backend_status": self.backend_status,
            "install_hint": self.install_hint,
            "fallback_used": self.fallback_used,
            "duration_seconds": round(self.duration_seconds, 2),
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "total_bytes_written": self.total_bytes_written,
            "output_dir": self.output_dir,
            "coverage": cov,
            "units": [u.to_dict() for u in self.units],
        }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_pe_dotnet(raw: bytes) -> bool:
    try:
        import pefile
        pe = pefile.PE(data=raw, fast_load=True)
        clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        return bool(clr.VirtualAddress)
    except Exception:
        return b"BSJB" in raw and b"mscoree.dll" in raw.lower()


def detect(input_path: str | Path) -> str | None:
    """Detect recoverable artifact format without executing the sample."""
    p = Path(input_path)
    if not p.is_file():
        return None
    suffix = p.suffix.lower()
    if suffix == ".asar":
        return "asar"
    if suffix == ".dex":
        return "dex"

    try:
        with open(p, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None

    if head[:4] == b"dex\n":
        return "dex"

    # Electron ASAR pickle header: u32 payload_size==4, u32 header_size
    if len(head) >= 16 and struct.unpack_from("<I", head, 0)[0] == 4 and suffix == ".asar":
        return "asar"

    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(p) as zf:
                names = set(zf.namelist())
        except zipfile.BadZipFile:
            names = set()
        if suffix == ".apk" or "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
            return "apk"
        if suffix == ".jar" or "META-INF/MANIFEST.MF" in names or any(n.endswith(".class") for n in names):
            return "jar"
        return None

    bin_fmt = detect_binary_format(head)
    if bin_fmt == "PE":
        raw = p.read_bytes()
        # Check tail/body for PyInstaller CArchive magic before generic native PE
        if _PYINSTALLER_MAGIC in raw[-4096:] or _PYINSTALLER_MAGIC in raw:
            return "pyinstaller"
        if _is_pe_dotnet(raw):
            return "dotnet"
        return "native"
    if bin_fmt in ("ELF", "Mach-O", "Mach-O-fat"):
        raw = p.read_bytes()
        if _PYINSTALLER_MAGIC in raw[-4096:]:
            return "pyinstaller"
        return "native"

    return None


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
            )
        else:
            import signal
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def run_sandboxed_subprocess(
    argv: list[str],
    *,
    cwd: Path,
    timeout_s: float = 120.0,
    max_output_bytes: int = 4 * 1024 * 1024,
    env_extra: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run an external tool in a bounded, network-restricted subprocess."""
    scratch_tmp = Path(tempfile.mkdtemp(prefix="challenger-subproc-"))
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "TEMP": str(scratch_tmp),
        "TMP": str(scratch_tmp),
        "HOME": str(scratch_tmp),
        "HTTP_PROXY": "",
        "HTTPS_PROXY": "",
        "ALL_PROXY": "",
        "NO_PROXY": "*",
        "JAVA_TOOL_OPTIONS": "-Djava.net.useSystemProxies=false",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "ProgramFiles", "ProgramFiles(x86)"):
            if key in os.environ:
                env[key] = os.environ[key]
    if env_extra:
        env.update(env_extra)

    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(argv, **popen_kwargs)
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    cap_exceeded = threading.Event()
    total_lock = threading.Lock()
    total_bytes = 0

    def _drain(stream: Any, target: list[bytes]) -> None:
        nonlocal total_bytes
        if stream is None:
            return
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            with total_lock:
                total_bytes += len(chunk)
                if total_bytes > max_output_bytes:
                    cap_exceeded.set()
                    _kill_process_tree(proc)
                    break
            target.append(chunk)

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    try:
        try:
            rc = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            _kill_process_tree(proc)
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            raise RecoverySandboxError(
                f"backend timed out after {timeout_s}s: {argv[0]}"
            ) from exc

        t_out.join(timeout=2)
        t_err.join(timeout=2)
        if cap_exceeded.is_set():
            raise RecoverySandboxError(
                f"backend exceeded output cap ({max_output_bytes} bytes): {argv[0]}"
            )
        return (
            rc,
            b"".join(out_chunks).decode("utf-8", errors="replace"),
            b"".join(err_chunks).decode("utf-8", errors="replace"),
        )
    finally:
        shutil.rmtree(scratch_tmp, ignore_errors=True)


def probe_tool(
    executable: str,
    *,
    install_hint: str,
    explicit_path: Path | None = None,
    version_args: tuple[str, ...] = ("--version",),
) -> BackendStatus:
    """Locate *executable* and capture its `--version` safely; never crash if absent."""
    resolved: Path | None = None
    if explicit_path is not None and explicit_path.is_file():
        resolved = explicit_path
    else:
        found = shutil.which(executable)
        if found:
            resolved = Path(found)

    if resolved is None:
        return BackendStatus(
            backend=install_hint,
            available=False,
            status="needs_setup",
            tool_name=executable,
            tool_version=None,
            install_hint=f"needs setup: install {install_hint}",
            executable=None,
        )

    try:
        rc, out, err = run_sandboxed_subprocess(
            [str(resolved), *version_args],
            cwd=resolved.parent,
            timeout_s=15.0,
            max_output_bytes=64 * 1024,
        )
        ver_line = (out or err).strip().splitlines()[0] if (out or err).strip() else ""
        if rc != 0 and not ver_line:
            ver_line = f"exit={rc}"
    except Exception as exc:
        ver_line = f"unverified ({exc})"

    return BackendStatus(
        backend=install_hint,
        available=True,
        status="ready",
        tool_name=executable,
        tool_version=ver_line[:120] or "unknown",
        install_hint="",
        executable=str(resolved),
    )


def validate_relpath(rel: str, out_root: Path) -> Path:
    """Reject traversal segments, drive prefixes, and root escapes."""
    clean = rel.replace("\\", "/").lstrip("/")
    if not clean or ".." in Path(clean).parts or ":" in clean.split("/")[0]:
        raise RecoverySandboxError(f"unsafe path traversal in entry: {rel!r}")
    root_res = out_root.resolve()
    dest = (root_res / clean).resolve()
    if not dest.is_relative_to(root_res) or dest == root_res:
        raise RecoverySandboxError(f"entry escapes output directory: {rel!r}")
    return dest


def safe_extract_zip(zip_path: Path, out_dir: Path, limits: RecoveryLimits) -> int:
    """Extract *zip_path* into *out_dir* enforcing traversal and zip-bomb limits."""
    out_dir.mkdir(parents=True, exist_ok=True)
    total_written = 0
    entry_count = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                validate_relpath(info.filename.rstrip("/") or "dir", out_dir).mkdir(
                    parents=True, exist_ok=True
                )
                continue
            entry_count += 1
            if entry_count > limits.max_units:
                raise RecoverySandboxError(
                    f"archive entry count exceeds limit ({limits.max_units})"
                )
            # Reject UNIX symlinks (0o120000 in upper 16 bits of external_attr)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise RecoverySandboxError(f"symlink entry rejected: {info.filename!r}")
            dest = validate_relpath(info.filename, out_dir)
            comp = max(info.compress_size, 1)
            if info.file_size / comp > limits.max_archive_ratio and info.file_size > 65536:
                raise RecoverySandboxError(
                    f"archive compression ratio exceeds limit ({limits.max_archive_ratio}:1) for {info.filename}"
                )
            if total_written + info.file_size > limits.max_output_bytes:
                raise RecoverySandboxError(
                    f"archive size exceeds output limit ({limits.max_output_bytes} bytes)"
                )

            dest.parent.mkdir(parents=True, exist_ok=True)
            entry_bytes = 0
            with zf.open(info, "r") as src, open(dest, "wb") as dst:
                for chunk in iter(lambda: src.read(65536), b""):
                    entry_bytes += len(chunk)
                    total_written += len(chunk)
                    if entry_bytes / comp > limits.max_archive_ratio and entry_bytes > 65536:
                        raise RecoverySandboxError(
                            f"archive stream compression ratio exceeded for {info.filename}"
                        )
                    if total_written > limits.max_output_bytes:
                        raise RecoverySandboxError(
                            f"extracted byte count exceeded limit ({limits.max_output_bytes})"
                        )
                    dst.write(chunk)
    return total_written


def build_coverage_summary(manifest: RecoveryManifest) -> dict[str, Any]:
    """Compute honest unit recovery percentages and non-clean warning flags."""
    units = manifest.units
    total = len(units)
    recovered = sum(1 for u in units if u.status == "recovered")
    partial = sum(1 for u in units if u.status == "partial")
    failed = sum(1 for u in units if u.status == "failed")

    def _pct(n: int) -> float:
        return round((100.0 * n / total), 1) if total else 0.0

    rec_pct = _pct(recovered)
    part_pct = _pct(partial)
    fail_pct = _pct(failed)

    warnings: list[str] = []
    if manifest.backend_status == "needs_setup" and manifest.install_hint:
        warnings.append(manifest.install_hint)
    if manifest.timed_out:
        warnings.append("recovery timed out before all units finished")
    if manifest.truncated:
        warnings.append("recovery output truncated at configured limits")
    if total == 0:
        warnings.append("zero recoverable units discovered")
    if fail_pct >= 15.0:
        warnings.append(f"{fail_pct}% of units failed recovery")
    elif part_pct + fail_pct >= 30.0:
        warnings.append(f"{round(part_pct + fail_pct, 1)}% of units partial or failed")

    complete_clean_ok = (
        manifest.backend_status != "needs_setup"
        and not manifest.timed_out
        and not manifest.truncated
        and total > 0
        and fail_pct < 15.0
        and (part_pct + fail_pct) < 30.0
    )
    return {
        "input_format": manifest.input_format,
        "backend": f"{manifest.backend_name} {manifest.backend_version}".strip(),
        "fallback_used": manifest.fallback_used,
        "units_total": total,
        "units_recovered": recovered,
        "units_partial": partial,
        "units_failed": failed,
        "recovered_pct": rec_pct,
        "partial_pct": part_pct,
        "failed_pct": fail_pct,
        "complete_enough_for_clean_verdict": complete_clean_ok,
        "coverage_warnings": warnings,
        "scope_disclosure": SCOPE_DISCLOSURES.get(manifest.input_format, ""),
    }


def _line_numbered_excerpt(text: str, line_no: int, *, radius: int = 2) -> str:
    if line_no <= 0 or not text:
        return ""
    lines = text.splitlines()
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    return "\n".join(
        f"{idx:4d} | {lines[idx - 1][:220]}"
        for idx in range(start, end + 1)
    )


def feed_recovered_tree(
    out_dir: Path,
    manifest: RecoveryManifest,
    *,
    target_label: str,
    source_fidelity: Literal["source", "pseudocode"] = "source",
    limits: RecoveryLimits | None = None,
    intel: bool = False,
    osv_post: Callable[..., Any] | None = None,
    osv_get: Callable[..., Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run existing repo-scan lenses over *out_dir* and attach unit provenance."""
    lim = limits or RecoveryLimits()
    # Inside recovered build/bundle trees (e.g. Electron dist/, .NET bin/obj/),
    # avoid skipping build directory names since the recovered code lives there.
    files, seen = iter_source_files(
        out_dir,
        lim.max_file_bytes,
        skip_dirs={".git", ".hg", ".svn", "__pycache__"},
    )
    by_rel = {f.relpath: f for f in files}
    unit_by_rel = {
        u.relpath.replace("\\", "/"): u
        for u in manifest.units
        if u.relpath
    }

    secret_findings = scan_secrets(files, load_builtin_secret_rules())
    dep_inventory, dep_findings = scan_dependencies(
        files, intel=intel, osv_post=osv_post, osv_get=osv_get
    )
    sink_findings = scan_sinks(files)

    combined = secret_findings + dep_findings + sink_findings
    backend_label = f"{manifest.backend_name} {manifest.backend_version}".strip()
    for f in combined:
        f["status"] = "candidate"
        rel = str(f.get("file") or "").replace("\\", "/")
        unit = unit_by_rel.get(rel)
        f["origin"] = {
            "recovered_from": target_label,
            "backend": backend_label,
            "unit": unit.unit_id if unit else rel,
            "address": unit.address if unit else None,
            "source_fidelity": source_fidelity,
            "unit_status": unit.status if unit else "unknown",
            "original_source_hint": unit.original_source_hint if unit else None,
        }
        src_obj = by_rel.get(rel)
        line_no = int(f.get("line") or 0)
        if f.get("kind") == "secret":
            # Never leak surrounding raw secret material via multi-line context
            f["context_excerpt"] = f"{line_no:4d} | {f.get('excerpt', '[REDACTED]')}"
        elif src_obj is not None and line_no > 0:
            snippet = _line_numbered_excerpt(src_obj.text, line_no)
            if f.get("kind") != "secret":
                snippet = redact_line_multi(snippet, set())
            f["context_excerpt"] = snippet
        else:
            f["context_excerpt"] = f.get("excerpt", "")

    stats = {
        "files_seen": seen,
        "files_scanned": len(files),
        "dependencies": len(dep_inventory),
    }
    return combined, stats


def export_recovered_tree(
    recovered_dir: Path,
    dest_zip: Path,
    *,
    acknowledged: bool = False,
) -> Path:
    """Export recovered source tree to *dest_zip* only when authorization is acknowledged."""
    if not acknowledged:
        raise ExportAuthorizationError(EXPORT_AUTH_NOTICE)
    root = recovered_dir.resolve()
    if not root.is_dir():
        raise RecoveryError(f"recovered directory does not exist: {recovered_dir}")
    dest_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(root.rglob("*")):
            if not item.is_file():
                continue
            item_res = item.resolve()
            if not item_res.is_relative_to(root):
                raise RecoverySandboxError(f"symlink/path outside recovered root: {item}")
            rel = item_res.relative_to(root).as_posix()
            zf.write(item_res, arcname=rel)
    return dest_zip
