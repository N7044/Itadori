"""C# / .NET source recovery backend using external `ilspycmd` (MIT)."""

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
    probe_tool,
    run_sandboxed_subprocess,
    sha256_file,
)

_UNSET: Any = object()


def probe_ilspy(explicit_tool: Path | None = None) -> BackendStatus:
    """Discover external `ilspycmd` CLI without crashing if absent."""
    return probe_tool(
        "ilspycmd",
        install_hint="ilspycmd",
        explicit_path=explicit_tool,
        version_args=("--version",),
    )


def recover_dotnet(
    input_path: Path,
    out_dir: Path,
    limits: RecoveryLimits | None = None,
    *,
    explicit_tool: Path | None = _UNSET,
) -> RecoveryManifest:
    """Decompile `.NET` PE assembly into C# project sources using external `ilspycmd`."""
    t0 = time.time()
    lim = limits or RecoveryLimits()
    out_dir.mkdir(parents=True, exist_ok=True)
    in_hash = sha256_file(input_path) if input_path.is_file() else ""

    if explicit_tool is None:
        status = BackendStatus(
            backend="ilspycmd",
            available=False,
            status="needs_setup",
            tool_name="ilspycmd",
            tool_version=None,
            install_hint="needs setup: install ilspycmd",
        )
    elif explicit_tool is _UNSET:
        status = probe_ilspy()
    else:
        status = probe_ilspy(explicit_tool)

    if not status.available or not status.executable:
        return RecoveryManifest(
            input_format="dotnet",
            input_sha256=in_hash,
            backend_name="ilspycmd",
            backend_version="not installed",
            backend_status="needs_setup",
            install_hint=status.install_hint or "needs setup: install ilspycmd",
            output_dir=str(out_dir),
            duration_seconds=time.time() - t0,
            units=[],
        )

    timed_out = False
    truncated = False
    try:
        run_sandboxed_subprocess(
            [status.executable, "-p", "-o", str(out_dir), str(input_path)],
            cwd=out_dir,
            timeout_s=lim.timeout_s,
            max_output_bytes=lim.max_stdout_bytes,
        )
    except RecoverySandboxError as exc:
        if "timed out" in str(exc).lower():
            timed_out = True
        else:
            return RecoveryManifest(
                input_format="dotnet",
                input_sha256=in_hash,
                backend_name="ilspycmd",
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
    for path in sorted(out_dir.rglob("*.cs")):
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
                    kind="assembly_type",
                    status="failed",
                    reason="max_output_bytes reached",
                )
            )
            break

        text = blob.decode("utf-8", errors="replace")
        partial = "ILSpy" in text and "ICSharpCode.Decompiler.DecompilerException" in text
        unit_id = rel[:-3].replace("/", ".")
        units.append(
            RecoveredUnit(
                unit_id=unit_id,
                kind="assembly_type",
                status="partial" if partial else "recovered",
                reason="decompiler exception in method body" if partial else None,
                relpath=rel,
                sha256=hashlib.sha256(blob).hexdigest(),
                original_source_hint=rel,
            )
        )

    return RecoveryManifest(
        input_format="dotnet",
        input_sha256=in_hash,
        backend_name="ilspycmd",
        backend_version=status.tool_version or "unknown",
        backend_status="ready",
        output_dir=str(out_dir),
        duration_seconds=time.time() - t0,
        timed_out=timed_out,
        truncated=truncated,
        total_bytes_written=total_written,
        units=units,
    )
