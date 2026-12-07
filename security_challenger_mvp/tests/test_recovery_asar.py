"""Tests for Electron ASAR recovery backend (unpack + JS beautify + source maps)."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from challenger.desktopscan import run_desktop_scan
from challenger.recovery.asar import recover_asar
from challenger.recovery.base import RecoveryLimits, RecoverySandboxError, feed_recovered_tree


def _build_asar(files_map: dict[str, bytes], dest: Path) -> Path:
    header_files: dict[str, dict] = {}
    chunks: list[bytes] = []
    offset = 0
    for rel, blob in files_map.items():
        parts = rel.split("/")
        cur = header_files
        for part in parts[:-1]:
            node = cur.setdefault(part, {"files": {}})
            cur = node["files"]
        cur[parts[-1]] = {"size": len(blob), "offset": str(offset)}
        chunks.append(blob)
        offset += len(blob)

    header_json = json.dumps({"files": header_files}).encode("utf-8")
    pad = (-len(header_json)) % 4
    inner_len = 8 + len(header_json) + pad
    inner_pickle = struct.pack("<II", inner_len - 4, len(header_json)) + header_json + (b"\x00" * pad)
    outer = struct.pack("<II", 4, len(inner_pickle)) + inner_pickle
    dest.write_bytes(outer + b"".join(chunks))
    return dest


def test_asar_recovery_unpacks_beautifies_and_follows_sourcemaps(tmp_path: Path):
    # Minified bundle referencing an external .js.map with TypeScript sourcesContent
    minified_js = (
        'const a=1;function run(q){document.write(q);}//# sourceMappingURL=bundle.js.map\n'
    ).encode("utf-8")
    ts_original = (
        "export async function loadUser(id: string, db: any) {\n"
        "  const token = 'ghp_1234567890abcdefghij1234567890abcdef';\n"
        "  return db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "}\n"
    )
    source_map = json.dumps({
        "version": 3,
        "sources": ["src/db_loader.ts"],
        "sourcesContent": [ts_original],
        "mappings": "AAAA",
    }).encode("utf-8")
    pkg_json = json.dumps({
        "name": "demo-electron",
        "dependencies": {"lodash": "4.17.20"},
    }).encode("utf-8")

    asar_path = _build_asar(
        {
            "package.json": pkg_json,
            "dist/bundle.js": minified_js,
            "dist/bundle.js.map": source_map,
            "dist/native.jsc": b"\x00\x01V8CODE",
        },
        tmp_path / "app.asar",
    )

    out_dir = tmp_path / "rec_asar"
    manifest = recover_asar(asar_path, out_dir, RecoveryLimits())
    assert manifest.input_format == "asar"
    assert manifest.backend_status == "ready"
    assert manifest.backend_name == "inhouse-asar"

    unit_map = {u.unit_id: u for u in manifest.units}
    assert unit_map["dist/bundle.js"].status == "recovered"
    assert unit_map["dist/native.jsc"].status == "failed"
    assert "src/db_loader.ts" in unit_map
    assert unit_map["src/db_loader.ts"].original_source_hint == "src/db_loader.ts"

    # Beautified JS expanded past 1 line
    beautified = (out_dir / "unpacked" / "dist" / "bundle.js").read_text(encoding="utf-8")
    assert len(beautified.splitlines()) >= 3

    findings, _stats = feed_recovered_tree(
        out_dir, manifest, target_label=str(asar_path), source_fidelity="source", intel=False
    )
    rules = {f["rule"] for f in findings}
    assert "sink.js.document-write" in rules
    assert "sink.js.sql-template" in rules
    assert "github-token" in rules

    # Proof of delta vs baseline desktop-scan (desktopscan lacks JS/TS sink rules)
    base_rules = {f["rule"] for f in run_desktop_scan(str(asar_path))["findings"]}
    assert "sink.js.sql-template" not in base_rules
    assert len(findings) > len(run_desktop_scan(str(asar_path))["findings"])


def test_asar_recovery_blocks_path_traversal(tmp_path: Path):
    bad_asar = _build_asar({"../../evil.js": b"console.log(1);"}, tmp_path / "bad.asar")
    with pytest.raises(RecoverySandboxError, match="traversal|escapes"):
        recover_asar(bad_asar, tmp_path / "out", RecoveryLimits())
