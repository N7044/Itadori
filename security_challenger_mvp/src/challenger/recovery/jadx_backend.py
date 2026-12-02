"""Android APK/JAR/DEX source recovery backend using external `jadx` (Apache-2.0)."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

from challenger.recovery.base import (
    BackendStatus,
    RecoveryLimits,
    RecoveryManifest,
    RecoverySandboxError,
    RecoveredUnit,
    sha256_file,
)
from challenger.recovery.base import probe_tool, run_sandboxed_subprocess

_UNSET: Any = object()


def probe_jadx(explicit_tool: Path | None = None) -> BackendStatus:
    """Discover external `jadx` CLI without crashing if absent."""
    return probe_tool(
        "jadx",
        install_hint="jadx",
        explicit_path=explicit_tool,
        version_args=("--version",),
    )


def recover_jadx(
    input_path: Path,
    out_dir: Path,
    limits: RecoveryLimits | None = None,
    *,
    explicit_tool: Path | None = _UNSET,
) -> RecoveryManifest:
    """Decompile `.apk`/`.jar`/`.dex` into Java source + resources using external `jadx`."""
    t0 = time.time()
    lim = limits or RecoveryLimits()
    out_dir.mkdir(parents=True, exist_ok=True)
    in_hash = sha256_file(input_path) if input_path.is_file() else ""
    fmt = input_path.suffix.lower().lstrip(".") or "apk"
    if fmt not in ("apk", "jar", "dex"):
        fmt = "apk"

    if explicit_tool is None:
        status = BackendStatus(
            backend="jadx",
            available=False,
            status="needs_setup",
            tool_name="jadx",
            tool_version=None,
            install_hint="needs setup: install jadx",
        )
    elif explicit_tool is _UNSET:
        status = probe_jadx()
    else:
        status = probe_jadx(explicit_tool)

    if not status.available or not status.executable:
        return RecoveryManifest(
            input_format=fmt,
            input_sha256=in_hash,
            backend_name="jadx",
            backend_version="not installed",
            backend_status="needs_setup",
            install_hint=status.install_hint or "needs setup: install jadx",
            output_dir=str(out_dir),
            duration_seconds=time.time() - t0,
            units=[],
        )

    timed_out = False
    truncated = False
    try:
        run_sandboxed_subprocess(
            [status.executable, "-d", str(out_dir), str(input_path)],
            cwd=out_dir,
            timeout_s=lim.timeout_s,
            max_output_bytes=lim.max_stdout_bytes,
        )
    except RecoverySandboxError as exc:
        if "timed out" in str(exc).lower():
            timed_out = True
        else:
            return RecoveryManifest(
                input_format=fmt,
                input_sha256=in_hash,
                backend_name="jadx",
                backend_version=status.tool_version or "unknown",
                backend_status="error",
                install_hint=str(exc),
                output_dir=str(out_dir),
                duration_seconds=time.time() - t0,
                units=[],
            )

    units: list[RecoveredUnit] = []
    total_written = 0
    root_res = out_dir.resolve()
    for path in sorted(out_dir.rglob("*.java")):
        if not path.is_file():
            continue
        if len(units) >= lim.max_units:
            truncated = True
            break
        rel = path.resolve().relative_to(root_res).as_posix()
        try:
            blob = path.read_bytes()
        except OSError:
            continue
        total_written += len(blob)
        if total_written > lim.max_output_bytes:
            truncated = True
            units.append(
                RecoveredUnit(
                    unit_id=rel,
                    kind="class",
                    status="failed",
                    reason="max_output_bytes reached",
                )
            )
            break

        text = blob.decode("utf-8", errors="replace")
        # Derive dotted class name from sources/<pkg>/<Class>.java
        cls_part = rel[len("sources/"):] if rel.startswith("sources/") else rel
        unit_id = cls_part[:-5].replace("/", ".") if cls_part.endswith(".java") else cls_part
        has_partial_err = (
            "JADX: method processing error" in text
            or "Code decompiled incorrectly" in text
        )
        units.append(
            RecoveredUnit(
                unit_id=unit_id,
                kind="class",
                status="partial" if has_partial_err else "recovered",
                reason="JADX method processing error" if has_partial_err else None,
                relpath=rel,
                sha256=hashlib.sha256(blob).hexdigest(),
                original_source_hint=cls_part,
            )
        )

    return RecoveryManifest(
        input_format=fmt,
        input_sha256=in_hash,
        backend_name="jadx",
        backend_version=status.tool_version or "unknown",
        backend_status="ready",
        output_dir=str(out_dir),
        duration_seconds=time.time() - t0,
        timed_out=timed_out,
        truncated=truncated,
        total_bytes_written=total_written,
        units=units,
    )
