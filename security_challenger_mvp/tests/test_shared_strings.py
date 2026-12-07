"""Unit tests for challenger.shared.strings (Phase 1 extraction)."""

from __future__ import annotations

from challenger.shared.strings import (
    extract_printable_strings,
    quick_ascii_blob,
    strings_corpus,
)


def test_extract_printable_strings_ascii_and_utf16le():
    blob = (
        b"\x00\x01hello_ascii_url\x00\x00"
        + "wide_secret_key".encode("utf-16-le")
        + b"\x00\x00short\x00"
    )
    text = extract_printable_strings(blob, min_len=6, max_chars=4096)
    lines = text.splitlines()
    assert "hello_ascii_url" in lines
    assert "wide_secret_key" in lines
    assert "short" not in lines


def test_strings_corpus_and_quick_ascii_blob():
    blob = b"\x00Go build ID: abcdef\x00" + "utf16_token".encode("utf-16-le")
    sf = strings_corpus(blob, "app.exe:raw", min_len=6, max_chars=4096)
    assert sf.relpath == "app.exe:raw"
    assert "Go build ID: abcdef" in sf.text
    assert "utf16_token" in sf.text

    ascii_blob = quick_ascii_blob(blob, min_len=6, cap=1024)
    assert b"Go build ID: abcdef" in ascii_blob
    assert b"utf16_token" not in ascii_blob
