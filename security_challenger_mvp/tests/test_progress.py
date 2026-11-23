"""Tests for scan progress observability: runner events, the CLI --progress
flag, dashboard log folding, and the report endpoint.

Runner tests use a mocked transport (no sockets). The CLI test uses the lab
TLS fixture. The dashboard report-endpoint test boots a real server on an
ephemeral port with a synthetic finished job.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from typer.testing import CliRunner

from challenger.cli import app
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    LimitsConfig,
    ScopeConfig,
    SensitivePathsConfig,
    ToggleCheckConfig,
)
from challenger.dashboard import _parse_progress, _report_files, make_server
from challenger.net.transport import NetworkResponse, PinnedTransport
from challenger.runner import run_scan
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

runner = CliRunner()


# --------------------------------------------------------------------- runner

def _config(targets, max_concurrent=1):
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test", "other.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        limits=LimitsConfig(max_concurrent_targets=max_concurrent),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=True),
            cookies=ToggleCheckConfig(enabled=True),
            cors=ToggleCheckConfig(enabled=True),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sensitive_paths=SensitivePathsConfig(enabled=True),
        ),
        targets=targets,
    )


def _mock_transport():
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None
    transport_mock.request.side_effect = lambda method, target, **kw: NetworkResponse(
        status_code=200, headers=[], body=b"OK",
        final_url=f"https://{target.hostname}{target.path}")
    return transport_mock


TARGETS = ["https://lab.test/a", "https://other.test/x"]


class TestRunnerProgressEvents:
    def test_serial_event_sequence(self):
        events: list[dict] = []
        report = run_scan(_config(TARGETS), transport=_mock_transport(),
                          progress_cb=events.append)

        kinds = [e["event"] for e in events]
        assert kinds[0] == "start"
        assert kinds[-1] == "finished"
        assert events[0]["targets"] == 2
        assert events[0]["run_id"] == report.run_id

        starts = [e for e in events if e["event"] == "target_start"]
        assert len(starts) == 2
        assert {e["index"] for e in starts} == {0, 1}
        assert all(e["total"] == 2 for e in starts)
        assert all(e["planned"] > 0 for e in starts)

        checks = [e for e in events if e["event"] == "check"]
        for target in TARGETS:
            tchecks = [e for e in checks if e["target"] == target]
            seqs = [e["seq"] for e in tchecks]
            assert seqs == list(range(1, len(tchecks) + 1))
            assert all(e["status"] in ("done", "error", "skipped_origin")
                       for e in tchecks)
            assert all(e["phase"] in ("reconnaissance", "weaponization",
                                      "delivery", "exploitation_confirmation")
                       for e in tchecks)

        dones = [e for e in events if e["event"] == "target_done"]
        assert [e["done"] for e in dones] == [1, 2]
        assert all(e["total"] == 2 for e in dones)

        assert events[-1]["findings"] == len(report.findings)

    def test_check_count_matches_plan(self):
        events: list[dict] = []
        run_scan(_config(TARGETS), transport=_mock_transport(),
                 progress_cb=events.append)
        for target in TARGETS:
            planned = next(e["planned"] for e in events
                           if e["event"] == "target_start"
                           and e["target"] == target)
            emitted = len([e for e in events
                           if e["event"] == "check" and e["target"] == target])
            assert emitted == planned

    def test_parallel_emits_same_coverage(self):
        events: list[dict] = []
        run_scan(_config(TARGETS, max_concurrent=2),
                 transport=_mock_transport(), progress_cb=events.append)
        dones = [e for e in events if e["event"] == "target_done"]
        assert len(dones) == 2
        assert {e["target"] for e in dones} == set(TARGETS)
        assert max(e["done"] for e in dones) == 2
        assert events[-1]["event"] == "finished"

    def test_no_callback_no_crash(self):
        report = run_scan(_config(TARGETS), transport=_mock_transport())
        assert len(report.targets_scanned) == 2

    def test_raising_callback_never_breaks_scan(self):
        def boom(event):
            raise RuntimeError("progress sink exploded")
        report = run_scan(_config(TARGETS), transport=_mock_transport(),
                          progress_cb=boom)
        assert len(report.targets_scanned) == 2


# ------------------------------------------------------------------- parsing

def _plog(*events: dict) -> str:
    return "\n".join(f"[PROGRESS] {json.dumps(e)}" for e in events)


class TestParseProgress:
    def test_single_target_flow(self):
        text = _plog(
            {"event": "start", "run_id": "run-abc123def456", "targets": 1},
            {"event": "target_start", "target": "https://t", "index": 0,
             "total": 1, "planned": 4},
            {"event": "check", "target": "https://t", "check": "headers",
             "phase": "reconnaissance", "status": "done", "seq": 1, "planned": 4},
            {"event": "check", "target": "https://t", "check": "xss",
             "phase": "delivery", "status": "done", "seq": 2, "planned": 4},
        )
        p = _parse_progress(text)
        assert p["run_id"] == "run-abc123def456"
        assert p["targets_total"] == 1
        assert p["targets_done"] == 0
        assert p["current_target"] == "https://t"
        assert p["seq"] == 2 and p["planned"] == 4
        assert p["pct"] == 50.0
        assert p["phases"]["reconnaissance"]["done"] == 1
        assert p["phases"]["delivery"]["done"] == 1
        assert p["finished"] is None
        ns = [e["n"] for e in p["recent_events"]]
        assert ns == sorted(ns)

    def test_multi_target_pct_with_live_fraction(self):
        text = _plog(
            {"event": "start", "run_id": "run-abc123def456", "targets": 2},
            {"event": "target_start", "target": "https://a", "index": 0,
             "total": 2, "planned": 2},
            {"event": "check", "target": "https://a", "check": "c1",
             "phase": "delivery", "status": "done", "seq": 1, "planned": 2},
            {"event": "check", "target": "https://a", "check": "c2",
             "phase": "delivery", "status": "done", "seq": 2, "planned": 2},
            {"event": "target_done", "target": "https://a", "done": 1, "total": 2},
            {"event": "target_start", "target": "https://b", "index": 1,
             "total": 2, "planned": 4},
            {"event": "check", "target": "https://b", "check": "c1",
             "phase": "delivery", "status": "done", "seq": 2, "planned": 4},
        )
        p = _parse_progress(text)
        assert p["targets_done"] == 1
        assert p["pct"] == 75.0

    def test_finished_and_errors(self):
        text = _plog(
            {"event": "start", "run_id": "run-abc123def456", "targets": 1},
            {"event": "target_start", "target": "https://t", "index": 0,
             "total": 1, "planned": 1},
            {"event": "check", "target": "https://t", "check": "sqli",
             "phase": "delivery", "status": "error", "seq": 1, "planned": 1},
            {"event": "target_done", "target": "https://t", "done": 1, "total": 1},
            {"event": "finished", "run_id": "run-abc123def456", "findings": 7,
             "finished_at": "2026-11-23T00:00:00"},
        )
        p = _parse_progress(text)
        assert p["pct"] == 100.0
        assert p["phases"]["delivery"]["errors"] == 1
        assert p["finished"]["findings"] == 7

    def test_malformed_lines_skipped(self):
        text = "[PROGRESS] {not json\n" + _plog(
            {"event": "start", "run_id": "run-abc123def456", "targets": 1})
        p = _parse_progress(text)
        assert p["run_id"] == "run-abc123def456"

    def test_no_progress_returns_none(self):
        assert _parse_progress("ordinary log output\nnothing here") is None

    def test_recent_events_capped(self):
        events = [{"event": "start", "run_id": "run-abc123def456", "targets": 1},
                  {"event": "target_start", "target": "t", "index": 0,
                   "total": 1, "planned": 100}]
        events += [{"event": "check", "target": "t", "check": f"c{i}",
                    "phase": "delivery", "status": "done", "seq": i,
                    "planned": 100} for i in range(1, 101)]
        p = _parse_progress(_plog(*events))
        assert len(p["recent_events"]) == 60


# --------------------------------------------------------------- report files

class TestReportFiles:
    def test_flags_existing_formats(self, tmp_path):
        (tmp_path / "scan-run-abc123def456.json").write_text("{}")
        (tmp_path / "scan-run-abc123def456.html").write_text("<html>")
        flags = _report_files(tmp_path, "run-abc123def456")
        assert flags["json"] is True and flags["html"] is True
        assert flags["pdf"] is False and flags["sarif"] is False


# ------------------------------------------------------- report endpoint e2e

class TestReportEndpoint:
    @pytest.fixture()
    def server(self, tmp_path):
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        srv = make_server("127.0.0.1", 0, data_dir / "scans.sqlite3",
                          data_dir, allow_remote=False, auth_token=None,
                          cwd=tmp_path)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        yield srv, data_dir
        srv.shutdown()
        srv.server_close()

    def _plant_finished_job(self, srv, data_dir, run_id="run-abc123def456"):
        log = data_dir / "jobs" / "scan-job-fakejob1.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(_plog(
            {"event": "start", "run_id": run_id, "targets": 1},
            {"event": "finished", "run_id": run_id, "findings": 0,
             "finished_at": "2026-11-23T00:00:00"},
        ) + f"\nRun ID:          {run_id}\n", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()
        job = {"job_id": "fakejob1", "config": "config.test.yaml",
               "pid": proc.pid, "started_epoch": time.time(),
               "log_file": str(log), "proc": proc, "log_fh": None}
        srv.RequestHandlerClass.scan_jobs.jobs["fakejob1"] = job
        return job

    def _get(self, srv, path):
        port = srv.server_address[1]
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_serve_json_report(self, server):
        srv, data_dir = server
        run_id = "run-abc123def456"
        self._plant_finished_job(srv, data_dir, run_id)
        (data_dir / f"scan-{run_id}.json").write_text(
            '{"run_id": "%s"}' % run_id, encoding="utf-8")
        status, body = self._get(srv, "/api/scan/fakejob1/report?format=json")
        assert status == 200
        assert json.loads(body)["run_id"] == run_id

    def test_missing_format_file_404(self, server):
        srv, data_dir = server
        self._plant_finished_job(srv, data_dir)
        status, body = self._get(srv, "/api/scan/fakejob1/report?format=pdf")
        assert status == 404
        assert b"may not be enabled" in body

    def test_unknown_format_400(self, server):
        srv, data_dir = server
        self._plant_finished_job(srv, data_dir)
        status, body = self._get(srv, "/api/scan/fakejob1/report?format=exe")
        assert status == 400
        assert b"unknown format" in body

    def test_unknown_job_404(self, server):
        srv, _ = server
        status, _ = self._get(srv, "/api/scan/nope/report?format=json")
        assert status == 404

    def test_running_job_no_runid_404(self, server):
        srv, data_dir = server
        log = data_dir / "jobs" / "scan-job-livejob.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("[*] starting\n", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, "-c",
                                 "import time; time.sleep(30)"])
        job = {"job_id": "livejob", "config": "config.test.yaml",
               "pid": proc.pid, "started_epoch": time.time(),
               "log_file": str(log), "proc": proc, "log_fh": None}
        srv.RequestHandlerClass.scan_jobs.jobs["livejob"] = job
        try:
            status, body = self._get(srv, "/api/scan/livejob/report?format=json")
            assert status == 404
            assert b"still running" in body
        finally:
            proc.kill()
            proc.wait()

    def test_describe_includes_progress_and_reports(self, server):
        srv, data_dir = server
        run_id = "run-abc123def456"
        self._plant_finished_job(srv, data_dir, run_id)
        (data_dir / f"scan-{run_id}.json").write_text("{}", encoding="utf-8")
        status, body = self._get(srv, "/api/scan/fakejob1")
        assert status == 200
        job = json.loads(body)
        assert job["run_id"] == run_id
        assert job["reports"]["json"] is True
        assert job["reports"]["pdf"] is False
        assert job["progress"]["run_id"] == run_id
        assert job["progress"]["finished"]["findings"] == 0
        assert "[PROGRESS]" not in job["log_tail"]


# ------------------------------------------------------------------ CLI flag

@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("progress-pki")
    return PKIFixture(tmp_path)


def test_cli_progress_flag_emits_events(tmp_path, pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, response_body=b"OK")
    try:
        storage_dir = tmp_path / "data"
        storage_dir.mkdir(parents=True, exist_ok=True)
        config_data = {
            "authorization": {"acknowledged": True},
            "scope": {
                "allowed_hosts": ["lab.test"],
                "allowed_schemes": ["https"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "lab": {
                "enabled": True,
                "allow_loopback": True,
                "allowed_hosts": ["lab.test"],
                "allowed_ports_by_scheme": {"https": [server.port]},
            },
            "limits": {"timeout_seconds": 5.0},
            "checks": {
                "headers": {"enabled": True},
                "cookies": {"enabled": True},
                "cors": {"enabled": False},
                "tls_certificate": {"enabled": False},
                "open_redirect": {"enabled": False},
            },
            "storage": {
                "directory": str(storage_dir),
                "database": str(storage_dir / "scans.sqlite3"),
            },
            "reporting": {"severity_threshold": "low", "formats": ["json"]},
            "targets": [f"https://lab.test:{server.port}/"],
        }
        config_file = tmp_path / "lab_progress.yaml"
        config_file.write_text(yaml.dump(config_data), encoding="utf-8")

        import ssl
        from challenger.net.transport import PinnedTransport
        from challenger.net.resolver import SystemResolver
        real_init = PinnedTransport.__init__

        def custom_init(self, *args, **kwargs):
            def ssl_ctx():
                ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx
            kwargs["ssl_context_factory"] = ssl_ctx
            real_init(self, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(PinnedTransport, "__init__", custom_init)
            mp.setattr(SystemResolver, "resolve",
                       lambda self, host, port: ["127.0.0.1"])
            result = runner.invoke(app, ["scan", str(config_file), "--progress"])

        # exit 0 (clean) or 1 (findings) are both fine — we test progress
        # emission, not triage outcome
        assert result.exit_code in (0, 1), result.output[-2000:]
        progress_lines = [l for l in result.output.splitlines()
                          if l.startswith("[PROGRESS] ")]
        assert len(progress_lines) >= 4  # start, target_start, checks…, finished
        events = [json.loads(l[len("[PROGRESS] "):]) for l in progress_lines]
        assert events[0]["event"] == "start"
        assert events[-1]["event"] == "finished"
        assert any(e["event"] == "check" for e in events)
    finally:
        server.close()
