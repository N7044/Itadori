"""Unit tests for challenger.shared.binary (Phase 1 extraction)."""

from __future__ import annotations

from pathlib import Path

import pytest

from challenger.checks.session_security import shannon_entropy_per_char
from challenger.secrets.entropy import shannon_entropy
from challenger.shared.binary import (
    BINARY_MAGICS,
    detect_binary_format,
    is_likely_packed,
    parse_pe_bytes,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "weapons"


def test_detect_binary_format_and_magics():
    assert detect_binary_format(b"MZ" + b"\x00" * 16) == "PE"
    assert detect_binary_format(b"\x7fELF" + b"\x00" * 16) == "ELF"
    assert detect_binary_format(b"\xcf\xfa\xed\xfe" + b"\x00" * 16) == "Mach-O"
    assert detect_binary_format(b"\xca\xfe\xba\xbe" + b"\x00" * 16) == "Mach-O-fat"
    assert detect_binary_format(b"\x00" * 16) == "unknown"
    assert len(BINARY_MAGICS) >= 5


def test_parse_pe_bytes_on_golden_pe():
    pytest.importorskip("pefile")
    raw = (FIXTURES / "sample_win.exe").read_bytes()
    facts = parse_pe_bytes(raw, path="sample_win.exe")
    assert facts.machine == "x86"
    assert facts.bits == 32
    assert facts.is_dotnet is False
    assert "msvcrt.dll!strcpy" in facts.imports
    assert len(facts.sections) == 1
    assert facts.sections[0].name == ".text"


def test_is_likely_packed_and_entropy_reuse():
    assert is_likely_packed([7.5, 4.1], import_count=3) == [7.5]
    assert is_likely_packed([7.5], import_count=20) == []
    assert is_likely_packed([6.8], import_count=2) == []
    assert shannon_entropy_per_char("abcdef123456") == shannon_entropy("abcdef123456")
