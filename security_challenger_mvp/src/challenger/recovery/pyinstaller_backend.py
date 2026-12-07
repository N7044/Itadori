"""Original clean-room PyInstaller CArchive/PYZ extractor and .pyc recovery backend.

Implemented independently from documented PyInstaller PKG trailer/TOC binary
structures — contains zero GPL-licensed third-party code. Never executes
the analyzed sample; `.pyc` marshal/disassembly and external `pycdc` run only
inside bounded isolated subprocesses.
"""

from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any

from challenger.recovery.base import (
    BackendStatus,
    RecoveryLimits,
    RecoveryManifest,
    RecoverySandboxError,
    RecoveredUnit,
    probe_tool,
    run_sandboxed_subprocess,
    sha256_file,
    validate_relpath,
)

_COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
_UNSET: Any = object()

_ISOLATED_PYC_DUMP = """
import dis, io, marshal, sys, types

data = open(sys.argv[1], "rb").read()
code = None
for off in (16, 12, 8, 0):
    if off < len(data):
        try:
            obj = marshal.loads(data[off:])
            if isinstance(obj, types.CodeType):
                code = obj
                break
        except Exception:
            pass

if code is None:
    sys.exit(2)

def collect_consts(c, seen):
    for item in getattr(c, "co_consts", ()):
        if isinstance(item, types.CodeType):
            collect_consts(item, seen)
        elif isinstance(item, str) and item:
            seen.append(item)

consts = []
collect_consts(code, consts)
buf = io.StringIO()
dis.dis(code, file=buf)
print("# PyInstaller bytecode constant & disassembly view (needs setup: install pycdc)")
for idx, c in enumerate(consts[:200], 1):
    print(f"_CONST_{idx} = {c!r}")
for ln in buf.getvalue().splitlines()[:400]:
    print("# " + ln)
"""


def probe_pycdc(explicit_tool: Path | None = None) -> BackendStatus:
    """Discover optional external `pycdc` bytecode decompiler cleanly."""
    return probe_tool(
        "pycdc",
        install_hint="pycdc",
        explicit_path=explicit_tool,
        version_args=("--version",),
    )


def _decompress_bounded(blob: bytes, expected_len: int, lim: RecoveryLimits) -> bytes:
    if expected_len > lim.max_output_bytes or expected_len > lim.max_file_bytes * 4:
        raise RecoverySandboxError("compressed entry declared uncompressed size exceeds limit")
    dec = zlib.decompressobj()
    out = dec.decompress(blob, max_length=lim.max_output_bytes + 1)
    if len(out) > lim.max_output_bytes or dec.unconsumed_tail:
        raise RecoverySandboxError("compressed entry exceeds output byte limit")
    comp = max(len(blob), 1)
    if len(out) / comp > lim.max_archive_ratio and len(out) > 65536:
        raise RecoverySandboxError("compressed entry exceeds archive compression ratio limit")
    return out


def _parse_carchive_toc(raw: bytes, lim: RecoveryLimits) -> tuple[int, list[dict[str, Any]]]:
    pos = raw.rfind(_COOKIE_MAGIC)
    if pos < 0:
        raise RecoverySandboxError("PyInstaller cookie magic not found")

    tail = len(raw) - pos
    if tail >= 88:
        cookie_size = 88
        _magic, pkg_len, toc_off, toc_len, _pyvers = struct.unpack_from("<8siiii", raw, pos)
    elif tail >= 24:
        cookie_size = 24
        _magic, pkg_len, toc_off, toc_len, _pyvers = struct.unpack_from("<8siiii", raw, pos)
    else:
        raise RecoverySandboxError("truncated PyInstaller cookie")

    overlay_start = pos + cookie_size - pkg_len
    if overlay_start < 0 or pkg_len <= cookie_size or toc_off < 0 or toc_len <= 0:
        raise RecoverySandboxError("invalid PyInstaller CArchive bounds")

    toc_start = overlay_start + toc_off
    toc_end = toc_start + toc_len
    if toc_end > pos:
        raise RecoverySandboxError("PyInstaller TOC overflows cookie boundary")

    entries: list[dict[str, Any]] = []
    cur = toc_start
    while cur < toc_end:
        if len(entries) >= lim.max_units:
            break
        if cur + 18 > toc_end:
            raise RecoverySandboxError("truncated PyInstaller TOC entry")
        entry_size, entry_pos, comp_len, uncomp_len, comp_flag, typecode = struct.unpack_from(
            "<IIIIbb", raw, cur
        )
        if entry_size < 19 or cur + entry_size > toc_end:
            raise RecoverySandboxError("corrupt PyInstaller TOC entry length")
        name_bytes = raw[cur + 18:cur + entry_size].split(b"\x00", 1)[0]
        name = name_bytes.decode("utf-8", errors="replace").strip()
        abs_pos = overlay_start + entry_pos
        if abs_pos < overlay_start or abs_pos + comp_len > pos:
            raise RecoverySandboxError(f"PyInstaller entry out of bounds: {name!r}")
        entries.append(
            {
                "name": name or f"entry_{len(entries)}",
                "abs_pos": abs_pos,
                "comp_len": comp_len,
                "uncomp_len": uncomp_len,
                "compressed": bool(comp_flag),
                "typecode": chr(typecode & 0x7F),
            }
        )
        cur += entry_size
    return overlay_start, entries


def _ensure_pyc_header(blob: bytes) -> bytes:
    if len(blob) >= 16 and blob[2:4] == b"\r\n":
        return blob
    return importlib.util.MAGIC_NUMBER + struct.pack("<III", 0, 0, len(blob)) + blob


def recover_pyinstaller(
    input_path: Path,
    out_dir: Path,
    limits: RecoveryLimits | None = None,
    *,
    explicit_tool: Path | None = _UNSET,
) -> RecoveryManifest:
    """Extract PyInstaller CArchive `.pyc` + resources and recover Python views."""
    t0 = time.time()
    lim = limits or RecoveryLimits()
    out_dir.mkdir(parents=True, exist_ok=True)
    in_hash = sha256_file(input_path) if input_path.is_file() else ""
    raw = input_path.read_bytes()

    if explicit_tool is None:
        pycdc_status = BackendStatus(
            backend="pycdc",
            available=False,
            status="needs_setup",
            tool_name="pycdc",
            install_hint="needs setup: install pycdc",
        )
    elif explicit_tool is _UNSET:
        pycdc_status = probe_pycdc()
    else:
        pycdc_status = probe_pycdc(explicit_tool)

    _, entries = _parse_carchive_toc(raw, lim)
    pyc_dir = out_dir / "_pyc"
    src_dir = out_dir / "sources"
    pyc_dir.mkdir(parents=True, exist_ok=True)
    src_dir.mkdir(parents=True, exist_ok=True)

    units: list[RecoveredUnit] = []
    total_written = 0
    truncated = False
    timed_out = False

    for ent in entries:
        if len(units) >= lim.max_units:
            truncated = True
            break
        name = ent["name"]
        tc = ent["typecode"]
        raw_slice = raw[ent["abs_pos"]:ent["abs_pos"] + ent["comp_len"]]
        payload = (
            _decompress_bounded(raw_slice, ent["uncomp_len"], lim)
            if ent["compressed"]
            else raw_slice
        )
        if total_written + len(payload) > lim.max_output_bytes:
            truncated = True
            units.append(
                RecoveredUnit(
                    unit_id=name,
                    kind="module" if tc in ("s", "M", "m") else "resource",
                    status="failed",
                    reason="max_output_bytes reached",
                )
            )
            break

        if tc in ("s", "M", "m"):
            pyc_dest = validate_relpath(f"_pyc/{name}.pyc", out_dir)
            pyc_dest.parent.mkdir(parents=True, exist_ok=True)
            pyc_bytes = _ensure_pyc_header(payload)
            pyc_dest.write_bytes(pyc_bytes)
            total_written += len(pyc_bytes)

            if pycdc_status.available and pycdc_status.executable:
                py_dest = validate_relpath(f"sources/{name}.py", out_dir)
                py_dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    rc, out, _err = run_sandboxed_subprocess(
                        [pycdc_status.executable, str(pyc_dest)],
                        cwd=out_dir,
                        timeout_s=min(lim.timeout_s, 30.0),
                        max_output_bytes=lim.max_stdout_bytes,
                    )
                except RecoverySandboxError as exc:
                    if "timed out" in str(exc).lower():
                        timed_out = True
                    units.append(
                        RecoveredUnit(
                            unit_id=name,
                            kind="module",
                            status="failed",
                            reason=str(exc),
                        )
                    )
                    continue
                if rc == 0 and out.strip():
                    out_bytes = out.encode("utf-8", errors="replace")
                    py_dest.write_bytes(out_bytes)
                    total_written += len(out_bytes)
                    partial = "Unsupported opcode" in out or "ERROR" in out
                    units.append(
                        RecoveredUnit(
                            unit_id=name,
                            kind="module",
                            status="partial" if partial else "recovered",
                            reason="pycdc partial opcode warning" if partial else None,
                            relpath=py_dest.resolve().relative_to(out_dir.resolve()).as_posix(),
                            sha256=hashlib.sha256(out_bytes).hexdigest(),
                            original_source_hint=f"{name}.py",
                        )
                    )
                    continue

            # Safe isolated fallback: extract string constants + bytecode disassembly
            dis_dest = validate_relpath(f"sources/{name}.dis.py", out_dir)
            dis_dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                rc, out, _err = run_sandboxed_subprocess(
                    [sys.executable, "-c", _ISOLATED_PYC_DUMP, str(pyc_dest)],
                    cwd=out_dir,
                    timeout_s=min(lim.timeout_s, 15.0),
                    max_output_bytes=lim.max_stdout_bytes,
                )
            except RecoverySandboxError as exc:
                units.append(
                    RecoveredUnit(
                        unit_id=name,
                        kind="module",
                        status="failed",
                        reason=str(exc),
                    )
                )
                continue
            if rc == 0 and out.strip():
                out_bytes = out.encode("utf-8", errors="replace")
                dis_dest.write_bytes(out_bytes)
                total_written += len(out_bytes)
                units.append(
                    RecoveredUnit(
                        unit_id=name,
                        kind="module",
                        status="partial",
                        reason="needs setup: install pycdc (bytecode disassembly extracted)",
                        relpath=dis_dest.resolve().relative_to(out_dir.resolve()).as_posix(),
                        sha256=hashlib.sha256(out_bytes).hexdigest(),
                        original_source_hint=f"{name}.py",
                    )
                )
            else:
                units.append(
                    RecoveredUnit(
                        unit_id=name,
                        kind="module",
                        status="failed",
                        reason="could not unmarshal .pyc bytecode in isolated subprocess",
                    )
                )
        elif tc in ("z", "Z"):
            # Archive resource saved safely; treat PYZ bundle as resource inventory note
            pyz_dest = validate_relpath(f"resources/{name}.pyz", out_dir)
            pyz_dest.parent.mkdir(parents=True, exist_ok=True)
            pyz_dest.write_bytes(payload)
            total_written += len(payload)
            units.append(
                RecoveredUnit(
                    unit_id=name,
                    kind="resource",
                    status="partial",
                    reason="PYZ compressed bytecode container extracted",
                    relpath=pyz_dest.resolve().relative_to(out_dir.resolve()).as_posix(),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        else:
            res_dest = validate_relpath(f"resources/{name}", out_dir)
            res_dest.parent.mkdir(parents=True, exist_ok=True)
            res_dest.write_bytes(payload)
            total_written += len(payload)
            units.append(
                RecoveredUnit(
                    unit_id=name,
                    kind="resource",
                    status="recovered",
                    relpath=res_dest.resolve().relative_to(out_dir.resolve()).as_posix(),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )

    using_fallback = not pycdc_status.available
    return RecoveryManifest(
        input_format="pyinstaller",
        input_sha256=in_hash,
        backend_name="inhouse-pyinstaller+pycdc" if not using_fallback else "inhouse-pyinstaller+dis",
        backend_version=pycdc_status.tool_version or "1.0",
        backend_status="ready" if not using_fallback else "partial_fallback",
        install_hint="" if not using_fallback else "needs setup: install pycdc",
        fallback_used=using_fallback,
        output_dir=str(out_dir),
        duration_seconds=time.time() - t0,
        timed_out=timed_out,
        truncated=truncated,
        total_bytes_written=total_written,
        units=units,
    )
