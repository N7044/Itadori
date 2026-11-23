from pathlib import Path
import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.storage import Storage

runner = CliRunner()


def test_doctor_passes_on_valid_environment(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / "scans.sqlite3"

    # Initialize clean database
    Storage(db_path, storage_directory=storage_dir)

    res = runner.invoke(app, ["doctor", "-d", str(db_path)])
    assert res.exit_code == 0
    assert "ALL SYSTEMS HEALTHY" in res.output
    assert "[PASS] Python Version" in res.output
    assert ">= 3.12 required" in res.output
    assert "[PASS] Core Dependencies" in res.output
    assert "[PASS] Configuration" in res.output
    assert "[PASS] Storage Directory Write" in res.output
    assert "[PASS] Database Schema" in res.output
    assert "[PASS] Trust Store" in res.output
    assert "[PASS] Localhost DNS" in res.output
    assert "[PASS] Config Schema Version" in res.output
    assert "[PASS] Storage Disk Space" in res.output
    assert "[PASS] Optional Checks" in res.output
    assert "Strictly zero 3rd-party network calls" in res.output


def test_doctor_fails_on_corrupt_schema(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / "corrupt.sqlite3"

    # Write non-sqlite or empty file
    db_path.write_text("corrupted content", encoding="utf-8")

    res = runner.invoke(app, ["doctor", "-d", str(db_path)])
    assert res.exit_code == 1
    assert "[FAIL] Database Schema" in res.output
    assert "CHECK(S) FAILED" in res.output
