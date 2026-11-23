"""Concurrency invariants for the parallel target runner.

The runner scans targets through a bounded ThreadPoolExecutor when
limits.max_concurrent_targets > 1. These tests pin the contract:
parallel output must equal serial output, origin-scoped checks must still
probe once per origin, and the rate limiter must hold its per-endpoint
spacing under thread contention.
"""

from datetime import datetime, timezone
import threading
import time
from unittest.mock import MagicMock

from challenger.checks.base import CheckContext  # noqa: F401  (import sanity for mock spec chain)
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    LimitsConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
    SensitivePathsConfig,
    ToggleCheckConfig,
    VerificationConfig,
)
from challenger.models import FindingStatus  # noqa: F401
from challenger.net.ratelimit import TokenBucketRateLimiter
from challenger.net.transport import NetworkResponse, PinnedTransport, Target  # noqa: F401
from challenger.runner import run_scan


def _config(targets, max_concurrent):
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


def _mock_transport(resp_by_path, request_log=None):
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None

    def _request(method, target, **kwargs):
        if request_log is not None:
            request_log.append((target.hostname, target.path))
        return resp_by_path[target.path]

    transport_mock.request.side_effect = _request
    return transport_mock


TARGETS = [
    "https://lab.test/a",
    "https://lab.test/b",
    "https://other.test/x",
    "https://other.test/y",
]

RESPONSES = {
    "/a": NetworkResponse(status_code=200, headers=[("Content-Security-Policy", "default-src 'self'")], body=b"A", final_url="https://lab.test/a"),
    "/b": NetworkResponse(status_code=200, headers=[], body=b"B", final_url="https://lab.test/b"),
    "/x": NetworkResponse(status_code=200, headers=[], body=b"X", final_url="https://other.test/x"),
    "/y": NetworkResponse(status_code=301, headers=[("Location", "/x")], body=b"", final_url="https://other.test/y"),
}


def _finding_key(f):
    return (f.check, f.rule_id, f.status.value, f.stable_key, f.rationale, f.target_origin)


def test_parallel_output_matches_serial_output():
    serial = run_scan(_config(TARGETS, 1), transport=_mock_transport(RESPONSES))
    parallel = run_scan(_config(TARGETS, 4), transport=_mock_transport(RESPONSES))

    assert serial.targets_scanned == parallel.targets_scanned == TARGETS
    assert sorted(_finding_key(f) for f in serial.findings) == sorted(_finding_key(f) for f in parallel.findings)
    assert serial.policy_blocks == parallel.policy_blocks

    # Kill-chain phase accounting identical (order-insensitive: origin-scoped
    # claims may be won by a different target under parallelism)
    for phase in serial.kill_chain["phases"]:
        s = serial.kill_chain["phases"][phase]
        p = parallel.kill_chain["phases"][phase]
        assert sorted(s["checks_run"]) == sorted(p["checks_run"]), phase
        assert sorted(s["checks_skipped"]) == sorted(p["checks_skipped"]), phase
        assert s["findings"] == p["findings"], phase


def test_origin_scoped_checks_still_probe_once_per_origin_under_parallelism():
    log: list[tuple[str, str]] = []
    run_scan(_config(TARGETS, 4), transport=_mock_transport(RESPONSES, request_log=log))

    for host in ("lab.test", "other.test"):
        git_probes = [p for h, p in log if h == host and p == "/.git/config"]
        assert len(git_probes) == 1, f"{host}: probed {len(git_probes)}x, expected 1"


def test_parallel_report_has_no_lost_targets_on_mixed_outcomes():
    """A 301 target and normal targets mixed: all four targets must appear in
    the report."""
    report = run_scan(_config(TARGETS, 4), transport=_mock_transport(RESPONSES))
    assert len(report.targets_scanned) == 4


def test_redirect_target_headers_findings_inconclusive_in_parallel():
    """The 301 target's header-absence findings must be inconclusive, never
    confirmed (non-final response says nothing about the real page)."""
    report = run_scan(_config(["https://other.test/y"], 4), transport=_mock_transport(RESPONSES))
    headers_findings = [f for f in report.findings if f.check == "headers"]
    assert len(headers_findings) == 5
    assert all(f.status.value == "inconclusive" for f in headers_findings)
    assert all(f.reason_code == "non_200_response" for f in headers_findings)


def test_rate_limiter_holds_spacing_under_thread_contention():
    """20 token acquisitions across 4 threads at 50 rps, burst 1: the last
    reservation cannot fire earlier than (20-1)/50s after the first."""
    limiter = TokenBucketRateLimiter(requests_per_second=50.0, burst=1)
    key = ("https", "lab.test", 443)

    def worker():
        for _ in range(5):
            limiter.acquire(key)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    elapsed = time.monotonic() - t0

    assert all(not t.is_alive() for t in threads), "acquire deadlocked"
    assert elapsed >= 0.3, f"rate limit breached: 20 tokens in {elapsed:.3f}s (min ~0.38s)"
    assert elapsed < 5.0, f"limiter suspiciously slow: {elapsed:.3f}s"


def test_rate_limiter_endpoints_are_independent_under_threads():
    """Contention on one endpoint must not delay another endpoint's tokens."""
    limiter = TokenBucketRateLimiter(requests_per_second=50.0, burst=1)
    slow_key = ("https", "slow.test", 443)
    fast_key = ("https", "fast.test", 443)

    barrier = threading.Barrier(2)
    fast_done: list[float] = []

    def hammer_slow():
        barrier.wait()
        for _ in range(8):
            limiter.acquire(slow_key)

    def single_fast():
        barrier.wait()
        time.sleep(0.05)  # let the slow hammer queue up reservations
        limiter.acquire(fast_key)
        fast_done.append(time.monotonic())

    t_slow = threading.Thread(target=hammer_slow)
    t_fast = threading.Thread(target=single_fast)
    t0 = time.monotonic()
    t_slow.start()
    t_fast.start()
    t_slow.join(timeout=10)
    t_fast.join(timeout=10)

    assert fast_done and fast_done[0] - t0 < 0.3, "fast endpoint was blocked by slow endpoint contention"


def test_findings_and_observations_carry_target_url():
    """Triage contract: every finding and observation records the FULL probed
    URL, not just the origin — 'which page was this on' must be answerable."""
    report = run_scan(_config(TARGETS, 4), transport=_mock_transport(RESPONSES))
    assert report.findings, "expected findings from the stub responses"
    for f in report.findings:
        assert f.target_url in TARGETS, (f.check, f.rule_id, f.target_url)
    for o in report.observations:
        assert o.target_url is not None


def _cmdi_noise_transport():
    """Timing-check stub: the FIRST pass (parallel scan) shows a reproducible
    sleep-payload delay; by the serial re-verify pass the 'load' is gone and
    no payload delays. Models the xdcrpc windows_ping false-positive shape."""
    state = {"sleep_probes": 0}
    transport_mock = MagicMock(spec=PinnedTransport)
    transport_mock.audit_log = MagicMock(events=[])
    transport_mock.ssl_context_factory = None

    def _request(method, target, **kwargs):
        q = target.query or ""
        elapsed = 40.0
        if "sleep" in q:
            state["sleep_probes"] += 1
            # First confirmation pass uses exactly 2 sleep probes (t1, t2 of
            # the first POSIX family). Every later probe = the serial re-run.
            if state["sleep_probes"] <= 2:
                elapsed = 2500.0
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "text/html")],
            body=b"ok",
            final_url="https://lab.test/ping",
            elapsed_ms=elapsed,
        )

    transport_mock.request.side_effect = _request
    return transport_mock


def test_timing_confirmation_downgraded_when_serial_reverify_fails():
    """A cmdi time-based confirmation under parallelism that does NOT
    reproduce in the quiet serial re-run must be downgraded to rejected."""
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        limits=LimitsConfig(max_concurrent_targets=2, requests_per_second=100.0),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sensitive_paths=SensitivePathsConfig(enabled=False),
            cmdi=ParamProbeCheckConfig(enabled=True),
        ),
        verification=VerificationConfig(timing_reverify_enabled=True),
        targets=["https://lab.test/ping?host=127.0.0.1"],
    )
    report = run_scan(cfg, transport=_cmdi_noise_transport())
    cmdi = [f for f in report.findings if f.rule_id == "cmdi_time_based"]
    assert cmdi, "expected a cmdi finding"
    assert all(f.status == FindingStatus.rejected for f in cmdi), [
        (f.status, f.reason_code) for f in cmdi
    ]
    assert any(
        f.reason_code == "cmdi_time_differential_reverify_failed" for f in cmdi
    ), [f.reason_code for f in cmdi]
    # The downgrade is recorded on the exact probed URL.
    assert all(f.target_url == "https://lab.test/ping?host=127.0.0.1" for f in cmdi)
