"""Tests for clean-room PyInstaller CArchive extractor and .pyc recovery backend."""

from __future__ import annotations

import importlib.util
import marshal
import struct
import sys
import zlib
from pathlib import Path

import pytest

from challenger.recovery.base import RecoveryLimits, RecoverySandboxError, detect, feed_recovered_tree
from challenger.recovery.pyinstaller_backend import probe_pycdc, recover_pyinstaller


def _build_synthetic_pyinstaller_exe(
    entries: list[tuple[str, str, bytes, bool]],
    dest: Path,
) -> Path:
    """Build a valid synthetic PyInstaller v2.1 PE CArchive (never executed)."""
    prefix = b"MZ" + b"\x00" * 126
    cursor = len(prefix)
    body = bytearray(prefix)

    toc_bytes = bytearray()
    for tc, name, payload, compress in entries:
        stored = zlib.compress(payload) if compress else payload
        entry_pos = len(body) - cursor
        body.extend(stored)

        raw_name = name.encode("utf-8") + b"\x00"
        header_fixed = 18
        total_len = header_fixed + len(raw_name)
        pad = (-total_len) % 16
        entry_size = total_len + pad
        toc_bytes.extend(
            struct.pack(
                "<IIIIbb",
                entry_size,
                entry_pos,
                len(stored),
                len(payload),
                1 if compress else 0,
                ord(tc),
            )
        )
        toc_bytes.extend(raw_name + (b"\x00" * pad))

    toc_offset = len(body) - cursor
    body.extend(toc_bytes)
    pkg_length = (len(body) - cursor) + 88
    cookie = struct.pack(
        "<8siiii64s",
        b"MEI\x0c\x0b\x0a\x0b\x0e",
        pkg_length,
        toc_offset,
        len(toc_bytes),
        313,
        b"python313.dll",
    )
    body.extend(cookie)
    dest.write_bytes(bytes(body))
    return dest


def test_pyinstaller_extractor_recovers_pyc_and_resources_without_pycdc(monkeypatch, tmp_path: Path):
    code_obj = compile(
        "API_TOKEN = 'ghp_1234567890abcdefghij1234567890abcdef'\n"
        "def run(x):\n"
        "    return eval(x)\n",
        "secret_entry.py",
        "exec",
    )
    marshaled = marshal.dumps(code_obj)
    pyc_raw = importlib.util.MAGIC_NUMBER + struct.pack("<III", 0, 0, len(marshaled)) + marshaled
    cfg_env = b'DB_PASSWORD = "SuperSecretPassword123"\n'

    exe = _build_synthetic_pyinstaller_exe(
        [
            ("s", "secret_entry", pyc_raw, True),
            ("x", "config/settings.env", cfg_env, False),
        ],
        tmp_path / "app_pyinst.exe",
    )
    assert detect(exe) == "pyinstaller"

    monkeypatch.setattr("shutil.which", lambda _name: None)
    assert probe_pycdc().install_hint == "needs setup: install pycdc"

    out_dir = tmp_path / "rec_pyinst"
    manifest = recover_pyinstaller(exe, out_dir, RecoveryLimits(timeout_s=15.0), explicit_tool=None)
    assert manifest.input_format == "pyinstaller"
    assert manifest.fallback_used is True

    unit_map = {u.unit_id: u for u in manifest.units}
    assert unit_map["secret_entry"].status == "partial"
    assert "needs setup: install pycdc" in (unit_map["secret_entry"].reason or "")
    assert unit_map["config/settings.env"].status == "recovered"

    findings, _stats = feed_recovered_tree(
        out_dir, manifest, target_label=str(exe), source_fidelity="source", intel=False
    )
    rules = {f["rule"] for f in findings}
    assert "github-token" in rules
    assert "sink.generic.hardcoded-password" in rules


def test_pyinstaller_with_pycdc_stub_recovers_full_python_source(tmp_path: Path):
    code_obj = compile("def run(q):\n    return eval(q)\n", "worker.py", "exec")
    marshaled = marshal.dumps(code_obj)
    exe = _build_synthetic_pyinstaller_exe(
        [("s", "worker", marshaled, True)],  # raw code without .pyc header -> auto-prepended!
        tmp_path / "worker.exe",
    )

    stub = tmp_path / ("fake_pycdc.cmd" if sys.platform == "win32" else "fake_pycdc.sh")
    py_script = tmp_path / "fake_pycdc.py"
    py_script.write_text(
        """
import sys
if "--version" in sys.argv:
    print("pycdc 1.0")
    sys.exit(0)
print("TOKEN = 'ghp_1234567890abcdefghij1234567890abcdef'")
print("def run(q):\\n    return eval(q)")
""",
        encoding="utf-8",
    )
    if sys.platform == "win32":
        stub.write_text(f'@echo off\n"{sys.executable}" "{py_script}" %*\n', encoding="utf-8")
    else:
        stub.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}" "$@"\n', encoding="utf-8")
        stub.chmod(0o755)

    out_dir = tmp_path / "rec_pycdc"
    manifest = recover_pyinstaller(exe, out_dir, RecoveryLimits(timeout_s=15.0), explicit_tool=stub)
    assert manifest.backend_status == "ready"
    assert any(u.unit_id == "worker" and u.status == "recovered" for u in manifest.units)

    findings, _ = feed_recovered_tree(
        out_dir, manifest, target_label=str(exe), source_fidelity="source", intel=False
    )
    rules = {f["rule"] for f in findings}
    assert {"github-token", "sink.py.eval-exec"} <= rules


def test_pyinstaller_rejects_path_traversal(tmp_path: Path):
    bad = _build_synthetic_pyinstaller_exe(
        [("x", "../../pwn.txt", b"oops", False)],
        tmp_path / "evil_pyinst.exe",
    )
    with pytest.raises(RecoverySandboxError, match="traversal|escapes"):
        recover_pyinstaller(bad, tmp_path / "out", RecoveryLimits())
