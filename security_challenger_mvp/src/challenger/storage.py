from collections.abc import Generator
import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

from challenger.audit import AuditEvent
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity
from challenger.report import PolicyBlock, ScanReport

CURRENT_SCHEMA_VERSION = 6

MIGRATION_1_SQL = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    trust_source TEXT NOT NULL,
    targets_scanned TEXT NOT NULL,
    unsupported_checks TEXT NOT NULL,
    limitations TEXT NOT NULL,
    config_summary TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    check_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    evidence TEXT NOT NULL,
    body_truncated INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    check_name TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT,
    confidence TEXT NOT NULL,
    rationale TEXT NOT NULL,
    verification_predicate TEXT NOT NULL,
    reason_code TEXT,
    observation_ids TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL,
    pinned_ip TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT,
    status_code INTEGER
);

CREATE TABLE IF NOT EXISTS policy_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    message TEXT NOT NULL
);
"""

MIGRATION_2_SQL = """
ALTER TABLE findings ADD COLUMN rule_id TEXT;
ALTER TABLE findings ADD COLUMN target_origin TEXT;
ALTER TABLE findings ADD COLUMN stable_key TEXT;
ALTER TABLE findings ADD COLUMN fingerprint TEXT;
ALTER TABLE findings ADD COLUMN references_json TEXT DEFAULT '[]';

CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS baselines (
    fingerprint TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    check_name TEXT NOT NULL,
    rule_id TEXT,
    target_origin TEXT,
    reason TEXT,
    accepted_at TEXT NOT NULL
);
"""

MIGRATION_3_SQL = """
ALTER TABLE observations ADD COLUMN kill_chain_phase TEXT;
ALTER TABLE findings ADD COLUMN kill_chain_phase TEXT;
"""

MIGRATION_4_SQL = """
ALTER TABLE findings ADD COLUMN target_url TEXT;
"""

MIGRATION_5_SQL = """
ALTER TABLE findings ADD COLUMN auth_context TEXT;
"""

MIGRATION_6_SQL = """
ALTER TABLE scan_runs ADD COLUMN kill_chain_json TEXT DEFAULT '{}';
ALTER TABLE scan_runs ADD COLUMN enrichment_json TEXT;
"""


class StorageError(Exception):
    """Base exception for challenger storage operations."""


class SchemaVersionError(StorageError):
    """Raised when the database schema version is newer than supported."""


class Storage:
    """SQLite persistence provider for Security Challenger scan reports."""

    def __init__(self, db_path: Path | str, storage_directory: Path | str | None = None) -> None:
        self.db_path = Path(db_path).resolve()

        if storage_directory is not None:
            base_dir = Path(storage_directory).resolve()
            if self.db_path == base_dir or base_dir not in self.db_path.parents:
                raise ValueError(
                    f"Directory traversal rejected: database path '{self.db_path}' must be inside storage directory '{base_dir}'"
                )

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            cursor = conn.cursor()
            # Check if schema_version table exists
            cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version';"
            )
            table_exists = cursor.fetchone() is not None

            if not table_exists:
                self._apply_migration_1(cursor)
                self._apply_migration_2(cursor)
                self._apply_migration_3(cursor)
                self._apply_migration_4(cursor)
                self._apply_migration_5(cursor)
                self._apply_migration_6(cursor)
            else:
                cursor.execute("SELECT MAX(version) AS max_v FROM schema_version;")
                row = cursor.fetchone()
                current_ver = row["max_v"] if row and row["max_v"] is not None else 0

                if current_ver > CURRENT_SCHEMA_VERSION:
                    raise SchemaVersionError(
                        f"Database schema version {current_ver} is newer than supported version {CURRENT_SCHEMA_VERSION}"
                    )
                if current_ver < 1:
                    self._apply_migration_1(cursor)
                if current_ver < 2:
                    self._apply_migration_2(cursor)
                if current_ver < 3:
                    self._apply_migration_3(cursor)
                if current_ver < 4:
                    self._apply_migration_4(cursor)
                if current_ver < 5:
                    self._apply_migration_5(cursor)
                if current_ver < 6:
                    self._apply_migration_6(cursor)

    def _apply_migration_1(self, cursor: sqlite3.Cursor) -> None:
        cursor.executescript(MIGRATION_1_SQL)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
            (1, now_iso),
        )

    def _apply_migration_2(self, cursor: sqlite3.Cursor) -> None:
        cursor.executescript(MIGRATION_2_SQL)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
            (2, now_iso),
        )

    def _apply_migration_3(self, cursor: sqlite3.Cursor) -> None:
        cursor.executescript(MIGRATION_3_SQL)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
            (3, now_iso),
        )

    def _apply_migration_4(self, cursor: sqlite3.Cursor) -> None:
        cursor.executescript(MIGRATION_4_SQL)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
            (4, now_iso),
        )

    def _apply_migration_5(self, cursor: sqlite3.Cursor) -> None:
        cursor.executescript(MIGRATION_5_SQL)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
            (5, now_iso),
        )

    def _apply_migration_6(self, cursor: sqlite3.Cursor) -> None:
        cursor.executescript(MIGRATION_6_SQL)
        now_iso = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
            (6, now_iso),
        )

    def save_report(self, report: ScanReport) -> None:
        """Atomically persist a ScanReport.
        
        Guarantees:
        - Parameterized SQL only.
        - Single transaction (all-or-nothing).
        - Idempotent on run_id: re-saving replaces existing data without duplicating rows.
        - Strictly adheres to allowlisted fields; never stores unwhitelisted data or raw secrets.
        """
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            cursor = conn.cursor()

            # Ensure idempotency: delete previous entries for this run_id if any exist
            cursor.execute("DELETE FROM scan_runs WHERE run_id = ?;", (report.run_id,))

            # 1. Insert scan_runs
            cursor.execute(
                """
                INSERT INTO scan_runs (
                    run_id, started_at, finished_at, tool_version,
                    trust_source, targets_scanned, unsupported_checks,
                    limitations, config_summary, created_at,
                    kill_chain_json, enrichment_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    report.run_id,
                    report.started_at,
                    report.finished_at,
                    report.tool_version,
                    report.trust_source,
                    json.dumps(report.targets_scanned),
                    json.dumps(report.unsupported_checks),
                    json.dumps(report.limitations),
                    json.dumps(report.config_summary),
                    now_iso,
                    json.dumps(report.kill_chain or {}),
                    json.dumps(report.enrichment) if report.enrichment is not None else None,
                ),
            )

            # 2. Insert observations
            if report.observations:
                obs_rows = [
                    (
                        obs.id,
                        report.run_id,
                        obs.check,
                        obs.kind,
                        obs.timestamp,
                        json.dumps(obs.evidence),
                        1 if obs.body_truncated else 0,
                        getattr(obs.kill_chain_phase, "value", obs.kill_chain_phase),
                    )
                    for obs in report.observations
                ]
                cursor.executemany(
                    """
                    INSERT INTO observations (
                        id, run_id, check_name, kind, timestamp, evidence, body_truncated, kill_chain_phase
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    obs_rows,
                )

            # 3. Insert findings
            if report.findings:
                find_rows = [
                    (
                        f.id,
                        report.run_id,
                        f.check,
                        f.status.value if isinstance(f.status, FindingStatus) else str(f.status),
                        f.severity.value if isinstance(f.severity, Severity) else (str(f.severity) if f.severity else None),
                        f.confidence.value if isinstance(f.confidence, Confidence) else str(f.confidence),
                        f.rationale,
                        f.verification_predicate,
                        f.reason_code,
                        json.dumps(f.observation_ids),
                        f.timestamp,
                        f.rule_id,
                        f.target_origin,
                        f.target_url,
                        f.stable_key,
                        f.fingerprint,
                        json.dumps(f.references),
                        getattr(f.kill_chain_phase, "value", f.kill_chain_phase),
                        f.auth_context,
                    )
                    for f in report.findings
                ]
                cursor.executemany(
                    """
                    INSERT INTO findings (
                        id, run_id, check_name, status, severity, confidence,
                        rationale, verification_predicate, reason_code,
                        observation_ids, timestamp, rule_id, target_origin,
                        target_url, stable_key, fingerprint, references_json, kill_chain_phase, auth_context
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    find_rows,
                )

            # 4. Insert audit_events
            if report.audit_events:
                audit_rows = [
                    (
                        report.run_id,
                        ae.timestamp,
                        ae.event_type,
                        ae.hostname,
                        ae.port,
                        ae.pinned_ip,
                        ae.decision,
                        ae.reason_code,
                        ae.status_code,
                    )
                    for ae in report.audit_events
                ]
                cursor.executemany(
                    """
                    INSERT INTO audit_events (
                        run_id, timestamp, event_type, hostname, port,
                        pinned_ip, decision, reason_code, status_code
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    audit_rows,
                )

            # 5. Insert policy_blocks
            if report.policy_blocks:
                policy_rows = [
                    (
                        report.run_id,
                        pb.target,
                        pb.reason,
                        pb.message,
                    )
                    for pb in report.policy_blocks
                ]
                cursor.executemany(
                    """
                    INSERT INTO policy_blocks (
                        run_id, target, reason, message
                    ) VALUES (?, ?, ?, ?);
                    """,
                    policy_rows,
                )

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Retrieve a scan run by run_id, returning a dictionary representation."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scan_runs WHERE run_id = ?;", (run_id,))
            run_row = cursor.fetchone()
            if not run_row:
                return None

            # Fetch child tables
            cursor.execute("SELECT * FROM observations WHERE run_id = ? ORDER BY id;", (run_id,))
            obs_rows = cursor.fetchall()

            cursor.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY id;", (run_id,))
            find_rows = cursor.fetchall()

            cursor.execute("SELECT * FROM audit_events WHERE run_id = ? ORDER BY id;", (run_id,))
            audit_rows = cursor.fetchall()

            cursor.execute("SELECT * FROM policy_blocks WHERE run_id = ? ORDER BY id;", (run_id,))
            policy_rows = cursor.fetchall()

            observations = [
                {
                    "id": o["id"],
                    "run_id": o["run_id"],
                    "check": o["check_name"],
                    "kind": o["kind"],
                    "timestamp": o["timestamp"],
                    "evidence": json.loads(o["evidence"]),
                    "body_truncated": bool(o["body_truncated"]),
                    "kill_chain_phase": o["kill_chain_phase"] if "kill_chain_phase" in o.keys() else None,
                }
                for o in obs_rows
            ]

            findings = [
                {
                    "id": f["id"],
                    "run_id": f["run_id"],
                    "check": f["check_name"],
                    "status": f["status"],
                    "severity": f["severity"],
                    "confidence": f["confidence"],
                    "rationale": f["rationale"],
                    "verification_predicate": f["verification_predicate"],
                    "reason_code": f["reason_code"],
                    "observation_ids": json.loads(f["observation_ids"]),
                    "timestamp": f["timestamp"],
                    "rule_id": f["rule_id"] if "rule_id" in f.keys() else None,
                    "target_origin": f["target_origin"] if "target_origin" in f.keys() else None,
                    "target_url": f["target_url"] if "target_url" in f.keys() else None,
                    "stable_key": f["stable_key"] if "stable_key" in f.keys() else None,
                    "fingerprint": f["fingerprint"] if "fingerprint" in f.keys() else None,
                    "references": json.loads(f["references_json"]) if "references_json" in f.keys() and f["references_json"] else [],
                    "kill_chain_phase": f["kill_chain_phase"] if "kill_chain_phase" in f.keys() else None,
                    "auth_context": f["auth_context"] if "auth_context" in f.keys() else None,
                }
                for f in find_rows
            ]

            audit_events = [
                {
                    "timestamp": ae["timestamp"],
                    "event_type": ae["event_type"],
                    "hostname": ae["hostname"],
                    "port": ae["port"],
                    "pinned_ip": ae["pinned_ip"],
                    "decision": ae["decision"],
                    "reason_code": ae["reason_code"],
                    "status_code": ae["status_code"],
                }
                for ae in audit_rows
            ]

            policy_blocks = [
                {
                    "target": pb["target"],
                    "reason": pb["reason"],
                    "message": pb["message"],
                }
                for pb in policy_rows
            ]

            return {
                "run_id": run_row["run_id"],
                "started_at": run_row["started_at"],
                "finished_at": run_row["finished_at"],
                "tool_version": run_row["tool_version"],
                "trust_source": run_row["trust_source"],
                "targets_scanned": json.loads(run_row["targets_scanned"]),
                "unsupported_checks": json.loads(run_row["unsupported_checks"]),
                "limitations": json.loads(run_row["limitations"]),
                "config_summary": json.loads(run_row["config_summary"]),
                "created_at": run_row["created_at"],
                "observations": observations,
                "findings": findings,
                "audit_events": audit_events,
                "policy_blocks": policy_blocks,
                "kill_chain": (
                    json.loads(run_row["kill_chain_json"])
                    if "kill_chain_json" in run_row.keys() and run_row["kill_chain_json"]
                    else {}
                ),
                "enrichment": (
                    json.loads(run_row["enrichment_json"])
                    if "enrichment_json" in run_row.keys() and run_row["enrichment_json"]
                    else None
                ),
            }

    def list_runs(self) -> list[dict[str, Any]]:
        """List all scan runs with summary counts of findings by status."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT run_id, started_at, finished_at, tool_version,
                       targets_scanned, created_at
                FROM scan_runs
                ORDER BY started_at DESC;
                """
            )
            runs = []
            for row in cursor.fetchall():
                r_id = row["run_id"]
                # Count findings by status
                cursor.execute(
                    """
                    SELECT status, COUNT(*) AS cnt
                    FROM findings
                    WHERE run_id = ?
                    GROUP BY status;
                    """,
                    (r_id,),
                )
                counts: dict[str, int] = {
                    "confirmed": 0,
                    "candidate": 0,
                    "rejected": 0,
                    "inconclusive": 0,
                    "error": 0,
                }
                for s_row in cursor.fetchall():
                    st = s_row["status"]
                    counts[st] = s_row["cnt"]

                runs.append(
                    {
                        "run_id": r_id,
                        "started_at": row["started_at"],
                        "finished_at": row["finished_at"],
                        "tool_version": row["tool_version"],
                        "targets_scanned": json.loads(row["targets_scanned"]),
                        "created_at": row["created_at"],
                        "counts_by_status": counts,
                    }
                )
            return runs

    def get_findings(
        self,
        run_id: str,
        status: FindingStatus | str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve findings for a specific run, optionally filtered by status."""
        with self._connect() as conn:
            cursor = conn.cursor()
            if status is not None:
                st_val = status.value if isinstance(status, FindingStatus) else str(status)
                cursor.execute(
                    "SELECT * FROM findings WHERE run_id = ? AND status = ? ORDER BY id;",
                    (run_id, st_val),
                )
            else:
                cursor.execute(
                    "SELECT * FROM findings WHERE run_id = ? ORDER BY id;",
                    (run_id,),
                )
            rows = cursor.fetchall()
            return [
                {
                    "id": f["id"],
                    "run_id": f["run_id"],
                    "check": f["check_name"],
                    "status": f["status"],
                    "severity": f["severity"],
                    "confidence": f["confidence"],
                    "rationale": f["rationale"],
                    "verification_predicate": f["verification_predicate"],
                    "reason_code": f["reason_code"],
                    "observation_ids": json.loads(f["observation_ids"]),
                    "timestamp": f["timestamp"],
                    "rule_id": f["rule_id"] if "rule_id" in f.keys() else None,
                    "target_origin": f["target_origin"] if "target_origin" in f.keys() else None,
                    "target_url": f["target_url"] if "target_url" in f.keys() else None,
                    "stable_key": f["stable_key"] if "stable_key" in f.keys() else None,
                    "fingerprint": f["fingerprint"] if "fingerprint" in f.keys() else None,
                    "references": json.loads(f["references_json"]) if "references_json" in f.keys() and f["references_json"] else [],
                    "kill_chain_phase": f["kill_chain_phase"] if "kill_chain_phase" in f.keys() else None,
                    "auth_context": f["auth_context"] if "auth_context" in f.keys() else None,
                }
                for f in rows
            ]

    def accept_baseline(self, run_id: str, reason: str | None = None) -> list[str]:
        """Record all confirmed findings from run_id into the baselines table."""
        confirmed_findings = self.get_findings(run_id, status="confirmed")
        now_iso = datetime.now(timezone.utc).isoformat()
        accepted_fps = []

        with self._connect() as conn:
            cursor = conn.cursor()
            for f in confirmed_findings:
                fp = f.get("fingerprint")
                if not fp:
                    continue
                cursor.execute(
                    """
                    INSERT OR REPLACE INTO baselines (
                        fingerprint, run_id, check_name, rule_id, target_origin, reason, accepted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        fp,
                        run_id,
                        f["check"],
                        f.get("rule_id"),
                        f.get("target_origin"),
                        reason,
                        now_iso,
                    ),
                )
                accepted_fps.append(fp)
        return accepted_fps

    def get_baseline_fingerprints(self) -> set[str]:
        """Return the set of accepted baseline fingerprints."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT fingerprint FROM baselines;")
            return {row["fingerprint"] for row in cursor.fetchall()}

    def accept_finding(self, identifier: str, reason: str | None = None) -> str | None:
        """Record a single finding (by id or fingerprint) into the baselines
        table. Returns the accepted fingerprint, or None if not found."""
        finding = self.get_finding_by_id_or_fingerprint(identifier)
        if finding is None or not finding.get("fingerprint"):
            return None
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT OR REPLACE INTO baselines (
                    fingerprint, run_id, check_name, rule_id, target_origin, reason, accepted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    finding["fingerprint"],
                    finding["run_id"],
                    finding["check"],
                    finding.get("rule_id"),
                    finding.get("target_origin"),
                    reason,
                    now_iso,
                ),
            )
        return finding["fingerprint"]

    def remove_baseline(self, fingerprint: str) -> bool:
        """Remove a baseline entry by fingerprint. Returns True if removed."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM baselines WHERE fingerprint = ?;", (fingerprint,))
            return cursor.rowcount > 0

    def list_baseline(self) -> list[dict[str, Any]]:
        """List all entries in the baselines table."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT fingerprint, run_id, check_name, rule_id, target_origin, reason, accepted_at
                FROM baselines
                ORDER BY accepted_at DESC;
                """
            )
            return [dict(row) for row in cursor.fetchall()]

    def diff_runs(self, run_a_id: str, run_b_id: str) -> dict[str, Any]:
        """Compute diff of confirmed findings between run_a (baseline) and run_b (target).

        Returns:
            {
                "run_a": run_a_id,
                "run_b": run_b_id,
                "new": list[dict],       # In B but not in A
                "resolved": list[dict],  # In A but not in B
                "unchanged": list[dict], # In both A and B
            }
        """
        findings_a = {
            f["fingerprint"]: f
            for f in self.get_findings(run_a_id, status="confirmed")
            if f.get("fingerprint")
        }
        findings_b = {
            f["fingerprint"]: f
            for f in self.get_findings(run_b_id, status="confirmed")
            if f.get("fingerprint")
        }

        fps_a = set(findings_a.keys())
        fps_b = set(findings_b.keys())

        new_fps = fps_b - fps_a
        resolved_fps = fps_a - fps_b
        unchanged_fps = fps_a & fps_b

        return {
            "run_a": run_a_id,
            "run_b": run_b_id,
            "new": [findings_b[fp] for fp in sorted(new_fps)],
            "resolved": [findings_a[fp] for fp in sorted(resolved_fps)],
            "unchanged": [findings_b[fp] for fp in sorted(unchanged_fps)],
        }

    def get_finding_by_id_or_fingerprint(self, identifier: str) -> dict[str, Any] | None:
        """Find a finding by its unique ID or SHA-256 fingerprint."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM findings WHERE id = ? OR fingerprint = ? LIMIT 1;",
                (identifier, identifier),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "run_id": row["run_id"],
                "check": row["check_name"],
                "status": row["status"],
                "severity": row["severity"],
                "confidence": row["confidence"],
                "rationale": row["rationale"],
                "verification_predicate": row["verification_predicate"],
                "reason_code": row["reason_code"],
                "observation_ids": json.loads(row["observation_ids"]),
                "timestamp": row["timestamp"],
                "rule_id": row["rule_id"] if "rule_id" in row.keys() else None,
                "target_origin": row["target_origin"] if "target_origin" in row.keys() else None,
                "target_url": row["target_url"] if "target_url" in row.keys() else None,
                "stable_key": row["stable_key"] if "stable_key" in row.keys() else None,
                "fingerprint": row["fingerprint"] if "fingerprint" in row.keys() else None,
                "references": json.loads(row["references_json"]) if "references_json" in row.keys() and row["references_json"] else [],
                "kill_chain_phase": row["kill_chain_phase"] if "kill_chain_phase" in row.keys() else None,
            }
