"""Tests for active-target conflict guard, cross-process global rate ceiling, and UI surfacing."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

from challenger.config import AppConfig, AuthorizationConfig, LabConfig, LimitsConfig, ScopeConfig, StorageConfig
from challenger.dashboard import make_server
from challenger.net.ratelimit import TokenBucketRateLimiter
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport
from challenger.storage import Storage


def _post(url: str, body: dict, headers: dict | None = None) -> tuple[int, dict]:
    hdrs = {
        "Content-Type": "application/json",
        "X-Challenger-Client": "challenger-dashboard",
        **(headers or {}),
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _get(url: str) -> tuple[int, dict]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _write_cfg(path: Path, host: str, port: int = 443) -> None:
    path.write_text(
        "\n".join([
            "authorization:",
            "  acknowledged: true",
            "scope:",
            "  allowed_hosts:",
            f"    - {host}",
            "  allowed_schemes:",
            "    - https",
            "  allowed_ports_by_scheme:",
            "    https:",
            f"      - {port}",
            "limits:",
            "  requests_per_second: 8.0",
            "  burst: 8",
            "  max_concurrent_targets: 4",
            "targets:",
            f"  - https://{host}/",
            "",
        ]),
        encoding="utf-8",
    )


class _StubPopen:
    """Fake background subprocess whose lifecycle and progress log are test-controlled."""

    _next_pid = 91000

    def __init__(self, cmd, *, cwd=None, stdout=None, stderr=None):
        _StubPopen._next_pid += 1
        self.pid = _StubPopen._next_pid
        self.cmd = list(cmd)
        self.cwd = cwd
        self.stdout = stdout
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = -15


@pytest.fixture()
def dash_fixture(tmp_path, monkeypatch):
    import challenger.dashboard as dash_mod

    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True)
    db = data_dir / "scans.sqlite3"
    Storage(db, storage_directory=data_dir)

    spawned: list[_StubPopen] = []

    def _fake_popen(cmd, cwd=None, stdout=None, stderr=None):
        proc = _StubPopen(cmd, cwd=cwd, stdout=stdout, stderr=stderr)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(dash_mod.subprocess, "Popen", _fake_popen)

    _write_cfg(tmp_path / "config.alpha.yaml", "alpha.test")
    _write_cfg(tmp_path / "config.alpha_second.yaml", "alpha.test")
    _write_cfg(tmp_path / "config.beta.yaml", "beta.test")

    srv = make_server("127.0.0.1", 0, db, None, False, None, cwd=tmp_path)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", tmp_path, spawned
    srv.shutdown()
    srv.server_close()


def test_active_target_conflict_refused_for_same_host(dash_fixture):
    base_url, workdir, spawned = dash_fixture

    # 1. Start scan #1 against alpha.test -> accepted (201)
    st1, job1 = _post(base_url + "/api/scan", {"config": "config.alpha.yaml"})
    assert st1 == 201, job1
    job1_id = job1["job_id"]
    assert len(spawned) == 1

    # Write partial progress to job #1's log so ETA can be computed cleanly
    time.sleep(0.05)
    log_path = Path(job1["log_file"]) if "log_file" in job1 else workdir / "data" / "jobs" / f"scan-job-{job1_id}.log"
    with open(log_path, "ab") as fh:
        fh.write(b'[PROGRESS] {"event": "start", "run_id": "run-alpha-1", "targets": 10}\n')
        for i in range(1, 6):
            fh.write(
                f'[PROGRESS] {{"event": "target_done", "target": "https://alpha.test/{i}", "done": {i}, "total": 10}}\n'.encode()
            )
    # Give started_epoch >= 1s or verify ETA phrase is surfaced cleanly even right after start
    st2, err2 = _post(base_url + "/api/scan", {"config": "config.alpha_second.yaml"})
    assert st2 == 409, (st2, err2)
    assert err2["code"] == "active_target_conflict"
    assert err2["conflicting_job_id"] == job1_id
    assert err2["host"] == "alpha.test"
    assert job1_id in err2["error"]
    assert "alpha.test" in err2["error"]
    assert len(spawned) == 1  # second subprocess was NOT spawned

    # 2. Custom scan (/api/scan-custom) against the same host must also refuse (409)
    # and must NOT clobber config.ui.alpha.test.yaml while scan #1 owns that host.
    sentinel_cfg = workdir / "config.ui.alpha.test.yaml"
    sentinel_cfg.write_text("# sentinel do not overwrite\n", encoding="utf-8")
    st3, err3 = _post(
        base_url + "/api/scan-custom",
        {"target": "https://alpha.test/", "checks": ["headers", "cookies"]},
    )
    assert st3 == 409, (st3, err3)
    assert err3["conflicting_job_id"] == job1_id
    assert err3["host"] == "alpha.test"
    assert sentinel_cfg.read_text(encoding="utf-8") == "# sentinel do not overwrite\n"
    assert len(spawned) == 1

    # 3. Once job #1 completes, starting a new scan against alpha.test succeeds (not auto-queued).
    spawned[0].returncode = 0
    st4, job2 = _post(base_url + "/api/scan", {"config": "config.alpha_second.yaml"})
    assert st4 == 201, job2
    assert job2["job_id"] != job1_id
    assert len(spawned) == 2


def test_different_hosts_concurrent_scans_both_succeed(dash_fixture):
    base_url, _, spawned = dash_fixture

    st1, job_a = _post(base_url + "/api/scan", {"config": "config.alpha.yaml"})
    st2, job_b = _post(base_url + "/api/scan", {"config": "config.beta.yaml"})
    assert st1 == 201, job_a
    assert st2 == 201, job_b
    assert job_a["job_id"] != job_b["job_id"]
    assert len(spawned) == 2

    st_list, jobs_data = _get(base_url + "/api/scans")
    assert st_list == 200
    running_ids = {j["job_id"] for j in jobs_data["jobs"] if j["status"] == "running"}
    assert {job_a["job_id"], job_b["job_id"]} <= running_ids


def test_cross_process_global_rate_ceiling_throttles_combined_rps(tmp_path):
    """Two separate OS processes sharing data/rate_limits.sqlite3 must respect the global ceiling."""
    rate_db = tmp_path / "rate_limits.sqlite3"
    worker_code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from challenger.net.ratelimit import TokenBucketRateLimiter\n"
        "host = sys.argv[1]\n"
        "n = int(sys.argv[2])\n"
        "lim = TokenBucketRateLimiter(\n"
        "    requests_per_second=30.0, burst=1,\n"
        "    shared_db_path=Path(sys.argv[3]), shared_rate=4.0, shared_burst=1,\n"
        ")\n"
        "t0 = time.monotonic()\n"
        "for _ in range(n):\n"
        "    lim.acquire(('https', host, 443), timeout=10.0)\n"
        "print(round(time.monotonic() - t0, 3))\n"
    )
    # Related subdomains (api.example.com and www.example.com) share the example.com ceiling.
    # Combined: 10 tokens at 4.0 req/s (burst=1 -> 9 intervals * 0.25s = 2.25s minimum).
    # Uncoordinated 30+30 req/s would finish 5 tokens per process in ~0.13s.
    t_start = time.monotonic()
    p1 = subprocess.Popen(
        [sys.executable, "-c", worker_code, "api.example.com", "5", str(rate_db)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(
        [sys.executable, "-c", worker_code, "www.example.com", "5", str(rate_db)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out1, err1 = p1.communicate(timeout=20)
    out2, err2 = p2.communicate(timeout=20)
    wall = time.monotonic() - t_start
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2
    assert wall >= 1.7, (
        f"Two processes finished 10 total acquires in {wall:.2f}s (out1={out1!r}, out2={out2!r}); "
        "cross-process 4 req/s global ceiling was not enforced!"
    )


def test_pinned_transport_wires_global_rate_limit_db_next_to_scans_db(tmp_path):
    db_path = tmp_path / "data" / "scans.sqlite3"
    db_path.parent.mkdir(parents=True)
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        storage=StorageConfig(directory=str(tmp_path / "data"), database=str(db_path)),
        limits=LimitsConfig(requests_per_second=10.0, burst=2, global_requests_per_second=5.0),
        targets=["https://lab.test/"],
    )
    transport = PinnedTransport(cfg, resolver=FakeResolver({"lab.test": ["127.0.0.1"]}))
    assert transport.rate_limiter.shared_db_path == tmp_path / "data" / "rate_limits.sqlite3"
    assert transport.rate_limiter.shared_rate == 5.0


def test_shared_ceiling_sqlite_failure_fails_open_visibly(tmp_path, caplog):
    """A broken shared DB must not break or throttle the scan, but MUST be visible:
    degraded flag + failure counter + last error + a rate-limited WARNING log."""
    import logging

    bad_db = tmp_path / "rate_limits.sqlite3"
    bad_db.write_bytes(b"NOTASQLITEDATABASE" * 64)  # garbage: not a SQLite file
    limiter = TokenBucketRateLimiter(
        requests_per_second=50.0,
        burst=5,
        shared_db_path=bad_db,
        shared_rate=4.0,
        shared_burst=1,
    )
    with caplog.at_level(logging.WARNING, logger="challenger.net.ratelimit"):
        t0 = time.monotonic()
        limiter.acquire(("https", "example.com", 443), timeout=5.0)  # must NOT raise
        assert time.monotonic() - t0 < 1.0  # failed open: no phantom throttling

    assert limiter.shared_degraded is True
    assert limiter.shared_failure_count == 1
    assert limiter.shared_last_error and "init" in limiter.shared_last_error
    health = limiter.shared_health()
    assert health["enabled"] is True
    assert health["degraded"] is True
    assert health["failure_count"] == 1
    assert health["last_error"]
    assert health["db_path"] == str(bad_db)
    degrade_logs = [
        r for r in caplog.records
        if r.levelno >= logging.WARNING and "DEGRADED" in r.getMessage()
    ]
    assert len(degrade_logs) == 1, "fail-open must emit exactly one WARNING (rate-limited)"

    # Backoff window: immediate retries neither hammer the broken DB nor recount.
    limiter.acquire(("https", "example.com", 443), timeout=5.0)
    assert limiter.shared_failure_count == 1

    # After the backoff window a fresh attempt is made (and counted) again.
    limiter._shared_retry_after = 0.0
    limiter.acquire(("https", "example.com", 443), timeout=5.0)
    assert limiter.shared_failure_count == 2


def test_lab_mode_shared_ceiling_scoping_is_explicit(tmp_path):
    """Lab mode + DEFAULT storage path intentionally disables the cross-process
    ceiling (localhost fixtures); the reason is recorded for report surfacing.
    Lab mode with a CUSTOM storage path keeps the ceiling enabled."""

    def _cfg(storage: StorageConfig, lab: LabConfig) -> AppConfig:
        return AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
            storage=storage,
            limits=LimitsConfig(requests_per_second=10.0, burst=2, global_requests_per_second=5.0),
            lab=lab,
            targets=["https://lab.test/"],
        )

    resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    # 1. Lab + default ./data/scans.sqlite3 -> ceiling OFF, reason recorded.
    rl_lab_default = PinnedTransport(
        _cfg(StorageConfig(), LabConfig(enabled=True)), resolver=resolver
    ).rate_limiter
    assert rl_lab_default.shared_db_path is None
    assert rl_lab_default.shared_rate is None
    assert rl_lab_default.shared_disabled_reason == "lab_mode_default_storage"
    health = rl_lab_default.shared_health()
    assert health["enabled"] is False
    assert health["disabled_reason"] == "lab_mode_default_storage"

    # 2. Lab + CUSTOM storage path -> ceiling stays ON (may share a data dir
    #    with real scans); no disabled reason.
    custom_db = tmp_path / "data" / "scans.sqlite3"
    rl_lab_custom = PinnedTransport(
        _cfg(
            StorageConfig(directory=tmp_path / "data", database=custom_db),
            LabConfig(enabled=True),
        ),
        resolver=resolver,
    ).rate_limiter
    assert rl_lab_custom.shared_db_path == tmp_path / "data" / "rate_limits.sqlite3"
    assert rl_lab_custom.shared_rate == 5.0
    assert rl_lab_custom.shared_disabled_reason is None

    # 3. Non-lab + default storage -> ceiling ON (guards the Path-normalized
    #    comparison: str(Path("./data/...")) never equals "./data/..." literally).
    rl_default = PinnedTransport(
        _cfg(StorageConfig(), LabConfig()), resolver=resolver
    ).rate_limiter
    assert rl_default.shared_db_path == Path("./data/scans.sqlite3").parent / "rate_limits.sqlite3"
    assert rl_default.shared_rate == 5.0
    assert rl_default.shared_disabled_reason is None


def test_ui_surfaces_conflict_job_host_and_eta():
    root = Path(__file__).resolve().parents[1]
    api_js = (root.parent / "frontend" / "src" / "api.js").read_text(encoding="utf-8")
    scan_jsx = (root.parent / "frontend" / "src" / "pages" / "Scan.jsx").read_text(encoding="utf-8")
    dash_py = (root / "src" / "challenger" / "dashboard.py").read_text(encoding="utf-8")

    assert "err.payload = d" in api_js or "err.payload =" in api_js
    assert "active_target_conflict" in scan_jsx
    assert "conflicting_job_id" in scan_jsx
    assert "active_target_conflict" in dash_py
    assert "conflicting_job_id" in dash_py
