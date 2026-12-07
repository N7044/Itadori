from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import pytest

from challenger.audit import AuditEvent
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import PolicyBlock, ScanReport
from challenger.storage import CURRENT_SCHEMA_VERSION, SchemaVersionError, Storage


@pytest.fixture
def sample_report() -> ScanReport:
    now_iso = datetime.now(timezone.utc).isoformat()
    obs = Observation(
        id="obs-1",
        run_id="run-123",
        check="headers",
        kind="test_kind",
        timestamp=now_iso,
        evidence={"sample_key": "sample_val"},
        body_truncated=False,
    )
    finding = Finding(
        id="find-1",
        run_id="run-123",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.medium,
        confidence=Confidence.high,
        rationale="Test finding rationale",
        verification_predicate="test_predicate == True",
        observation_ids=["obs-1"],
        reason_code="test_reason",
        timestamp=now_iso,
        target_url="https://example.com/login?next=/dashboard",
    )
    ae = AuditEvent(
        timestamp=now_iso,
        event_type="connect",
        hostname="example.com",
        port=443,
        pinned_ip="93.184.216.34",
        decision="allowed",
        reason_code=None,
        status_code=200,
    )
    pb = PolicyBlock(
        target="https://blocked.test",
        reason="disallowed_host",
        message="Host not in scope",
    )
    return ScanReport(
        run_id="run-123",
        started_at=now_iso,
        finished_at=now_iso,
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://example.com/"],
        observations=[obs],
        findings=[finding],
        unsupported_checks=[],
        policy_blocks=[pb],
        audit_events=[ae],
        limitations=["limited"],
        config_summary={"storage_directory": "./data"},
    )


def test_storage_directory_traversal_rejection(tmp_path: Path):
    storage_dir = tmp_path / "data"
    storage_dir.mkdir()
    outside_db = tmp_path / "evil.sqlite3"

    with pytest.raises(ValueError, match="Directory traversal rejected"):
        Storage(outside_db, storage_directory=storage_dir)


def test_storage_init_creates_schema_and_version(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    with storage._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT version, applied_at FROM schema_version ORDER BY version ASC;")
        rows = cursor.fetchall()
        assert len(rows) == 6
        assert rows[0]["version"] == 1
        assert rows[1]["version"] == 2
        assert rows[2]["version"] == 3
        assert rows[3]["version"] == 4
        assert rows[4]["version"] == 5
        assert rows[5]["version"] == 6
        assert rows[-1]["version"] == CURRENT_SCHEMA_VERSION


def test_storage_newer_schema_version_raises(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    # Artificially set schema version to a future version (e.g. 99)
    with storage._connect() as conn:
        conn.execute("INSERT INTO schema_version (version, applied_at) VALUES (99, '2099-01-01');")

    # Creating a new Storage instance should fail with SchemaVersionError
    with pytest.raises(SchemaVersionError, match="newer than supported version"):
        Storage(db_path, storage_directory=tmp_path / "data")


def test_storage_migration_v1_to_v2_on_existing_db(tmp_path: Path):
    from challenger.storage import MIGRATION_1_SQL
    db_path = tmp_path / "data" / "scans.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # Create pure v1 database manually
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(MIGRATION_1_SQL)
        conn.execute("INSERT INTO schema_version (version, applied_at) VALUES (1, '2026-10-20T00:00:00Z');")
        # Insert a v1 scan run and finding (without v2 columns)
        conn.execute(
            """INSERT INTO scan_runs (run_id, started_at, finished_at, tool_version, trust_source, targets_scanned, unsupported_checks, limitations, config_summary, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""",
            ("run-v1", "2026-10-20T00:00:00Z", "2026-10-20T00:01:00Z", "0.1.0", "system", "[]", "[]", "[]", "{}", "2026-10-20T00:01:00Z"),
        )
        conn.execute(
            """INSERT INTO findings (id, run_id, check_name, status, severity, confidence, rationale, verification_predicate, reason_code, observation_ids, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""",
            ("find-v1", "run-v1", "headers", "confirmed", "medium", "high", "Missing CSP", "true", "missing_csp", "[]", "2026-10-20T00:00:30Z"),
        )
        conn.commit()

    # Now open with Storage - this should trigger migration 1 -> 2 -> 3 -> 4 -> 5 -> 6
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    with storage._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT version FROM schema_version ORDER BY version ASC;")
        versions = [row["version"] for row in cursor.fetchall()]
        assert versions == [1, 2, 3, 4, 5, 6]

        # Verify baselines table was created
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='baselines';")
        assert cursor.fetchone() is not None

        # Verify findings table has new columns
        cursor.execute("PRAGMA table_info(findings);")
        col_names = [col["name"] for col in cursor.fetchall()]
        for col in ["rule_id", "target_origin", "target_url", "stable_key", "fingerprint", "references_json", "kill_chain_phase"]:
            assert col in col_names

        cursor.execute("PRAGMA table_info(observations);")
        obs_col_names = [col["name"] for col in cursor.fetchall()]
        assert "kill_chain_phase" in obs_col_names

    # Verify v1 finding can still be read
    retrieved = storage.get_run("run-v1")
    assert retrieved is not None
    assert len(retrieved["findings"]) == 1
    assert retrieved["findings"][0]["id"] == "find-v1"
    assert retrieved["findings"][0]["status"] == "confirmed"


def test_storage_save_report_and_get_run(tmp_path: Path, sample_report: ScanReport):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    storage.save_report(sample_report)
    run_data = storage.get_run("run-123")
    assert run_data is not None
    assert run_data["run_id"] == "run-123"
    assert run_data["targets_scanned"] == ["https://example.com/"]
    assert len(run_data["observations"]) == 1
    assert run_data["observations"][0]["id"] == "obs-1"
    assert len(run_data["findings"]) == 1
    assert run_data["findings"][0]["id"] == "find-1"
    assert run_data["findings"][0]["severity"] == "medium"
    assert run_data["findings"][0]["target_url"] == "https://example.com/login?next=/dashboard"
    assert run_data["observations"][0]["kill_chain_phase"] == "delivery"
    assert run_data["findings"][0]["kill_chain_phase"] == "delivery"
    assert len(run_data["audit_events"]) == 1
    assert run_data["audit_events"][0]["pinned_ip"] == "93.184.216.34"
    assert len(run_data["policy_blocks"]) == 1
    assert run_data["policy_blocks"][0]["target"] == "https://blocked.test"


def test_storage_save_report_idempotency(tmp_path: Path, sample_report: ScanReport):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    # Save once
    storage.save_report(sample_report)
    # Save second time with same run_id
    storage.save_report(sample_report)

    # Verify no row duplication
    runs = storage.list_runs()
    assert len(runs) == 1
    assert runs[0]["run_id"] == "run-123"
    assert runs[0]["counts_by_status"]["confirmed"] == 1

    findings = storage.get_findings("run-123")
    assert len(findings) == 1

    with storage._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) AS c FROM observations WHERE run_id = 'run-123';")
        assert cursor.fetchone()["c"] == 1
        cursor.execute("SELECT COUNT(*) AS c FROM audit_events WHERE run_id = 'run-123';")
        assert cursor.fetchone()["c"] == 1
        cursor.execute("SELECT COUNT(*) AS c FROM policy_blocks WHERE run_id = 'run-123';")
        assert cursor.fetchone()["c"] == 1


def test_storage_list_runs_and_get_findings_filtering(tmp_path: Path, sample_report: ScanReport):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    storage.save_report(sample_report)

    # Test list_runs
    runs = storage.list_runs()
    assert len(runs) == 1
    assert runs[0]["run_id"] == "run-123"
    assert runs[0]["counts_by_status"]["confirmed"] == 1
    assert runs[0]["counts_by_status"]["rejected"] == 0

    # Test get_findings with filter
    confirmed = storage.get_findings("run-123", status="confirmed")
    assert len(confirmed) == 1

    rejected = storage.get_findings("run-123", status=FindingStatus.rejected)
    assert len(rejected) == 0

    all_finds = storage.get_findings("run-123")
    assert len(all_finds) == 1


def test_storage_hostile_strings_roundtrip_and_schema_intact(tmp_path: Path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    storage = Storage(db_path, storage_directory=tmp_path / "data")

    hostile_text = "'; DROP TABLE findings;-- \n \t ' \" ` ${} \\ <script>alert(1)</script> 🚀 日本語"
    now_iso = datetime.now(timezone.utc).isoformat()

    obs = Observation(
        id="obs-hostile",
        run_id="run-hostile",
        check="headers",
        kind="hostile_kind",
        timestamp=now_iso,
        evidence={"injected": hostile_text},
        body_truncated=False,
    )
    finding = Finding(
        id="find-hostile",
        run_id="run-hostile",
        check="headers",
        status=FindingStatus.confirmed,
        severity=Severity.high,
        confidence=Confidence.high,
        rationale=hostile_text,
        verification_predicate=hostile_text,
        observation_ids=["obs-hostile"],
        reason_code=hostile_text,
        timestamp=now_iso,
    )
    report = ScanReport(
        run_id="run-hostile",
        started_at=now_iso,
        finished_at=now_iso,
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=[f"https://example.com/{hostile_text}"],
        observations=[obs],
        findings=[finding],
        unsupported_checks=[],
        policy_blocks=[PolicyBlock(target=hostile_text, reason=hostile_text, message=hostile_text)],
        audit_events=[],
        limitations=[hostile_text],
        config_summary={"hostile": hostile_text},
    )

    storage.save_report(report)

    # 1. Verify schema is completely intact (findings table exists)
    with storage._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='findings';")
        assert cursor.fetchone() is not None

    # 2. Verify hostile strings round-trip identically
    retrieved = storage.get_run("run-hostile")
    assert retrieved is not None
    assert retrieved["findings"][0]["rationale"] == hostile_text
    assert retrieved["findings"][0]["verification_predicate"] == hostile_text
    assert retrieved["findings"][0]["reason_code"] == hostile_text
    assert retrieved["observations"][0]["evidence"]["injected"] == hostile_text
    assert retrieved["policy_blocks"][0]["message"] == hostile_text
