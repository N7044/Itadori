"""Electron ASAR recovery backend: safe unpack, JS beautification, and Source Map extraction."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import time
from pathlib import Path
from typing import Any

from challenger.recovery.base import (
    RecoveryLimits,
    RecoveryManifest,
    RecoverySandboxError,
    RecoveredUnit,
    sha256_file,
    validate_relpath,
)

_BEAUTIFY_EXT = {".js", ".mjs", ".cjs"}
_TEXT_EXTRACT_EXT = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".html", ".htm",
    ".css", ".map", ".txt", ".xml", ".yaml", ".yml", ".env", ".config",
    ".properties", ".pem", ".key",
}
_INLINE_SM_RE = re.compile(
    r"//[#@]\s*sourceMappingURL=data:application/json[^,]*;base64,([A-Za-z0-9+/=]+)"
)
_FILE_SM_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")


def beautify_js(code: str) -> str:
    """Lightweight string-safe JS line formatter for minified bundles."""
    lines = code.splitlines()
    if len(lines) >= 10 and (len(code) / max(len(lines), 1)) < 180:
        return code

    out: list[str] = []
    indent = 0
    in_quote: str | None = None
    escaped = False
    in_line_comment = False
    in_block_comment = False
    n = len(code)
    i = 0

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        if in_line_comment:
            out.append(ch)
            if ch == "\n":
                in_line_comment = False
                out.append("  " * indent)
            i += 1
            continue

        if in_block_comment:
            out.append(ch)
            if ch == "*" and nxt == "/":
                out.append("/")
                i += 2
                in_block_comment = False
                continue
            i += 1
            continue

        if in_quote is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.append("//")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("/*")
            i += 2
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "{":
            indent = min(indent + 1, 20)
            out.append("{\n" + ("  " * indent))
        elif ch == "}":
            indent = max(indent - 1, 0)
            out.append("\n" + ("  " * indent) + "}")
        elif ch == ";":
            out.append(";\n" + ("  " * indent))
        elif ch == "\n":
            if not (out and out[-1].endswith("\n")):
                out.append("\n" + ("  " * indent))
        else:
            out.append(ch)
        i += 1

    return "".join(out)


def _walk_asar_entries(raw: bytes) -> tuple[int, list[dict[str, Any]]]:
    if len(raw) < 16:
        raise RecoverySandboxError("not an asar archive (too small)")
    payload0, header_size = struct.unpack_from("<II", raw, 0)
    if payload0 != 4 or header_size < 8 or 8 + header_size > len(raw):
        raise RecoverySandboxError("not an asar archive (bad pickle header)")
    json_len = struct.unpack_from("<I", raw, 12)[0]
    if json_len == 0 or 16 + json_len > len(raw):
        raise RecoverySandboxError("not an asar archive (bad header json length)")
    try:
        header = json.loads(raw[16:16 + json_len])
    except (ValueError, UnicodeDecodeError) as exc:
        raise RecoverySandboxError(f"asar header is not valid JSON: {exc}") from exc
    if not isinstance(header, dict) or "files" not in header:
        raise RecoverySandboxError("asar header missing 'files' map")

    data_start = 8 + header_size
    entries: list[dict[str, Any]] = []

    def walk(node: dict[str, Any], prefix: str) -> None:
        for name, child in (node.get("files") or {}).items():
            if not isinstance(child, dict):
                continue
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in child:
                walk(child, rel)
            else:
                entries.append(
                    {
                        "rel": rel,
                        "size": int(child.get("size", 0)),
                        "offset": int(child.get("offset", 0)),
                        "unpacked": bool(child.get("unpacked")),
                    }
                )

    walk(header, "")
    return data_start, entries


def _sanitize_sourcemap_source_path(raw_src: str) -> str:
    cleaned = re.sub(r"^webpack://[^/]*/?", "", raw_src.strip())
    cleaned = cleaned.replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".", "..") and ":" not in p]
    return "/".join(parts) if parts else "source.js"


def _unpack_sourcemap(
    map_text: str,
    sm_root: Path,
    out_root: Path,
    limits: RecoveryLimits,
    total_written: int,
    units: list[RecoveredUnit],
    seen_sources: set[str],
) -> tuple[int, bool]:
    try:
        sm = json.loads(map_text)
    except ValueError:
        return total_written, False
    if not isinstance(sm, dict):
        return total_written, False
    sources = sm.get("sources") or []
    contents = sm.get("sourcesContent") or []
    if not isinstance(sources, list) or not isinstance(contents, list):
        return total_written, False

    truncated = False
    for raw_src, content in zip(sources, contents):
        if len(units) >= limits.max_units:
            truncated = True
            break
        if not isinstance(raw_src, str) or not isinstance(content, str):
            continue
        norm_src = _sanitize_sourcemap_source_path(raw_src)
        if norm_src in seen_sources:
            continue
        seen_sources.add(norm_src)
        blob = content.encode("utf-8", errors="replace")
        if total_written + len(blob) > limits.max_output_bytes:
            truncated = True
            break
        dest = validate_relpath(f"__sourcemap__/{norm_src}", out_root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
        total_written += len(blob)
        rel = dest.relative_to(out_root.resolve()).as_posix()
        units.append(
            RecoveredUnit(
                unit_id=norm_src,
                kind="script",
                status="recovered",
                relpath=rel,
                sha256=hashlib.sha256(blob).hexdigest(),
                original_source_hint=raw_src,
            )
        )
    return total_written, truncated


def recover_asar(
    input_path: Path,
    out_dir: Path,
    limits: RecoveryLimits | None = None,
) -> RecoveryManifest:
    """Safely unpack Electron ``.asar``, beautify JS, and expand embedded source maps."""
    t0 = time.time()
    lim = limits or RecoveryLimits()
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = input_path.read_bytes()
    data_start, entries = _walk_asar_entries(raw)

    unpacked_root = out_dir / "unpacked"
    sm_root = out_dir / "__sourcemap__"
    total_written = 0
    truncated = False
    units: list[RecoveredUnit] = []
    sm_texts: list[str] = []
    seen_sm_sources: set[str] = set()

    for ent in entries:
        rel = ent["rel"]
        # Validate every entry path (even skipped ones) so Zip Slip fails fast
        dest = validate_relpath(f"unpacked/{rel}", out_dir)
        if len(units) >= lim.max_units:
            truncated = True
            break

        ext = Path(rel).suffix.lower()
        if ext == ".jsc":
            units.append(
                RecoveredUnit(
                    unit_id=rel,
                    kind="script",
                    status="failed",
                    reason="V8 bytecode (.jsc) requires runtime V8 disassembler",
                )
            )
            continue

        if ent["unpacked"]:
            units.append(
                RecoveredUnit(
                    unit_id=rel,
                    kind="resource",
                    status="partial",
                    reason="stored externally in app.asar.unpacked/",
                )
            )
            continue

        if ext not in _TEXT_EXTRACT_EXT:
            continue

        start = data_start + ent["offset"]
        end = start + ent["size"]
        if start < data_start or end > len(raw) or ent["size"] < 0:
            units.append(
                RecoveredUnit(
                    unit_id=rel,
                    kind="script",
                    status="failed",
                    reason="corrupt asar offset/size",
                )
            )
            continue

        blob = raw[start:end]
        if len(blob) > lim.max_file_bytes:
            units.append(
                RecoveredUnit(
                    unit_id=rel,
                    kind="script",
                    status="failed",
                    reason=f"exceeds max_file_bytes ({lim.max_file_bytes})",
                )
            )
            continue

        text = blob.decode("utf-8", errors="replace")
        if ext in _BEAUTIFY_EXT:
            inline_m = _INLINE_SM_RE.search(text)
            if inline_m:
                try:
                    sm_texts.append(
                        base64.b64decode(inline_m.group(1)).decode("utf-8", errors="replace")
                    )
                except Exception:
                    pass
            text = beautify_js(text)
            out_bytes = text.encode("utf-8", errors="replace")
        else:
            out_bytes = blob
            if ext == ".map":
                sm_texts.append(text)

        if total_written + len(out_bytes) > lim.max_output_bytes:
            truncated = True
            units.append(
                RecoveredUnit(
                    unit_id=rel,
                    kind="script",
                    status="failed",
                    reason="max_output_bytes reached",
                )
            )
            break

        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(out_bytes)
        total_written += len(out_bytes)
        units.append(
            RecoveredUnit(
                unit_id=rel,
                kind="script" if ext in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx") else "resource",
                status="recovered",
                relpath=dest.relative_to(out_dir.resolve()).as_posix(),
                sha256=hashlib.sha256(out_bytes).hexdigest(),
                original_source_hint=rel,
            )
        )

    for sm_txt in sm_texts:
        if truncated:
            break
        total_written, sm_trunc = _unpack_sourcemap(
            sm_txt, sm_root, out_dir, lim, total_written, units, seen_sm_sources
        )
        if sm_trunc:
            truncated = True

    return RecoveryManifest(
        input_format="asar",
        input_sha256=sha256_file(input_path),
        backend_name="inhouse-asar",
        backend_version="1.0",
        backend_status="ready",
        output_dir=str(out_dir),
        duration_seconds=time.time() - t0,
        truncated=truncated,
        total_bytes_written=total_written,
        units=units,
    )
