"""Shared native binary format detection, PE metadata parsing, and packing heuristics."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

BINARY_MAGICS: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)

_MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
}

_SUBSYSTEM_NAMES: dict[int, str] = {
    2: "windows-gui",
    3: "windows-console",
    7: "posix",
    9: "windows-ce",
}


def detect_binary_format(raw: bytes) -> str:
    """Magic-byte format detection: ``PE`` / ``ELF`` / ``Mach-O`` / ``Mach-O-fat`` / ``unknown``."""
    if raw[:2] == b"MZ":
        return "PE"
    if raw[:4] == b"\x7fELF":
        return "ELF"
    if raw[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                   b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    if raw[:4] == b"\xca\xfe\xba\xbe":
        return "Mach-O-fat"
    return "unknown"


@dataclass
class SectionFacts:
    name: str
    entropy: float
    raw_size: int
    executable: bool
    writable: bool


@dataclass
class PeFacts:
    path: str = ""
    sha256: str = ""
    size_bytes: int = 0
    machine: str = "?"
    machine_raw: int = 0
    bits: int = 0
    subsystem: str = "?"
    is_dotnet: bool = False
    dll_characteristics: int = 0
    import_count: int = 0
    imports: list[str] = field(default_factory=list)      # "dll!func", lowercase dll
    sections: list[SectionFacts] = field(default_factory=list)


def require_pefile(error_cls: type[Exception] = RuntimeError, purpose: str = "PE analysis"):
    """Import and return ``pefile`` or raise ``error_cls`` with install guidance."""
    try:
        import pefile
    except ImportError as exc:
        raise error_cls(
            f"{purpose} requires the optional 'desktop' extra: "
            "uv sync --extra desktop  (or: pip install pefile)"
        ) from exc
    return pefile


def parse_pe_bytes(
    raw: bytes,
    *,
    path: str = "",
    error_cls: type[Exception] = ValueError,
    max_imports: int = 5000,
) -> PeFacts:
    """Parse PE headers, sections (with entropy), CLR flag, and imports via ``pefile``."""
    pefile = require_pefile(error_cls, "PE parsing")
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        raise error_cls(f"failed to parse PE: {exc}") from exc

    opt = pe.OPTIONAL_HEADER
    raw_machine = int(pe.FILE_HEADER.Machine)
    facts = PeFacts(
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        machine=_MACHINE_NAMES.get(raw_machine, hex(raw_machine)),
        machine_raw=raw_machine,
        bits=64 if opt.Magic == 0x20B else 32,
        subsystem=_SUBSYSTEM_NAMES.get(getattr(opt, "Subsystem", 0), "?"),
        dll_characteristics=getattr(opt, "DllCharacteristics", 0),
    )

    try:
        clr_dir = opt.DATA_DIRECTORY[14]
        facts.is_dotnet = bool(clr_dir.VirtualAddress and clr_dir.Size)
    except (IndexError, AttributeError):
        facts.is_dotnet = False

    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        try:
            entropy = float(s.get_entropy())
        except Exception:
            entropy = 0.0
        facts.sections.append(SectionFacts(
            name=name,
            entropy=round(entropy, 3),
            raw_size=int(s.SizeOfRawData),
            executable=bool(s.Characteristics & 0x20000000),
            writable=bool(s.Characteristics & 0x80000000),
        ))

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", "replace").lower()
            for imp in entry.imports:
                if imp.name:
                    facts.imports.append(f"{dll}!{imp.name.decode('ascii', 'replace')}")
            if len(facts.imports) >= max_imports:
                break
    facts.import_count = len(facts.imports)
    return facts


def is_likely_packed(
    section_entropies: list[float],
    import_count: int,
    *,
    entropy_threshold: float = 7.2,
    max_imports: int = 10,
) -> list[float]:
    """Return high-entropy values if section entropy >= threshold and imports < max_imports."""
    hot = [e for e in section_entropies if e >= entropy_threshold]
    return hot if (hot and import_count < max_imports) else []
