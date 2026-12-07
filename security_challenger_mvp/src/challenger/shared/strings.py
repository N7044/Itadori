"""Shared ASCII and UTF-16LE string sweep helpers for binary corpora."""

from __future__ import annotations

import re
from pathlib import Path

from challenger.reposcan import SourceFile

DEFAULT_MIN_STRING_LEN = 6
DEFAULT_MAX_CORPUS_CHARS = 4 * 1024 * 1024


def extract_printable_strings(
    raw: bytes,
    *,
    min_len: int = DEFAULT_MIN_STRING_LEN,
    max_chars: int = DEFAULT_MAX_CORPUS_CHARS,
) -> str:
    """Extract printable ASCII + UTF-16LE runs >= ``min_len`` chars, capped at ``max_chars``."""
    out: list[str] = []
    total = 0
    cur = bytearray()
    for b in raw:
        if 0x20 <= b < 0x7F or b == 0x09:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                s = cur.decode("ascii")
                out.append(s)
                total += len(s) + 1
                if total >= max_chars:
                    break
            cur = bytearray()
    if total < max_chars and len(cur) >= min_len:
        out.append(cur.decode("ascii"))
        total += len(cur) + 1

    if total < max_chars:
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, raw):
            s = m.group(0).decode("utf-16-le")
            out.append(s)
            total += len(s) + 1
            if total >= max_chars:
                break
    return "\n".join(out)


def strings_corpus(
    raw: bytes,
    relpath: str,
    *,
    min_len: int = DEFAULT_MIN_STRING_LEN,
    max_chars: int = DEFAULT_MAX_CORPUS_CHARS,
) -> SourceFile:
    """Build a single ``SourceFile`` pseudo-file from printable ASCII + UTF-16LE runs."""
    return SourceFile(
        relpath,
        Path(relpath),
        extract_printable_strings(raw, min_len=min_len, max_chars=max_chars),
    )


def quick_ascii_blob(
    raw: bytes,
    *,
    min_len: int = DEFAULT_MIN_STRING_LEN,
    cap: int = 2 * 1024 * 1024,
) -> bytes:
    """Extract printable ASCII runs >= ``min_len`` joined by NUL bytes (capped)."""
    out = bytearray()
    cur = bytearray()
    for b in raw:
        if 0x20 <= b < 0x7F:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out += cur + b"\x00"
                if len(out) >= cap:
                    break
            cur = bytearray()
    if len(cur) >= min_len and len(out) < cap:
        out += cur
    return bytes(out[:cap])
