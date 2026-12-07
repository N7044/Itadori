"""Tests for bounded serial timing re-verification and post-pool progress events."""

from __future__ import annotations

import json

from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    CrawlerConfig,
    HeaderCheckConfig,
    LabConfig,
    LimitsConfig,
    ParamProbeCheckConfig,
    ScopeConfig,
    ToggleCheckConfig,
    VerificationConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport
from challenger.runner import run_scan


def test_timing_reverify_caps_serial_reruns_and_emits_post_pool_progress():
    """When parallel load causes >8 timing findings across many URLs, serial reverify is capped
    and emits post-pool [PROGRESS] events instead of hanging silently."""
    targets = [f"https://lab.test/page-{i}?cmd=1" for i in range(12)]
    call_count_per_path: dict[str, int] = {}

    class FlakyTimingTransport(PinnedTransport):
        def __init__(self, cfg):
            super().__init__(cfg, resolver=FakeResolver({"lab.test": ["127.0.0.1"]}))

        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            p = target.path or "/"
            q = target.query or ""
            # First time each page sees sleep payloads in parallel pool -> fake 2100ms noise;
            # during serial re-verification -> fast 15ms response (noise didn't reproduce).
            if "sleep" in q:
                n = call_count_per_path.get(p, 0) + 1
                call_count_per_path[p] = n
                elapsed = 2100.0 if n <= 2 else 15.0
                return NetworkResponse(
                    status_code=200,
                    headers=[("Content-Type", "text/html")],
                    body=b"<html>ok</html>",
                    final_url=f"https://lab.test{p}",
                    elapsed_ms=elapsed,
                )
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=b"<html>ok</html>",
                final_url=f"https://lab.test{p}",
                elapsed_ms=15.0,
            )

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["lab.test"]),
        crawler=CrawlerConfig(enabled=False),
        limits=LimitsConfig(timeout_seconds=5.0, requests_per_second=100.0, burst=100, max_concurrent_targets=4),
        verification=VerificationConfig(timing_reverify_enabled=True, refute_votes_enabled=False),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            cmdi=ParamProbeCheckConfig(enabled=True, parameters=["cmd"]),
        ),
        targets=targets,
    )

    events: list[dict] = []
    report = run_scan(cfg, transport=FlakyTimingTransport(cfg), progress_cb=events.append)

    cmdi_findings = [f for f in report.findings if f.check == "cmdi"]
    assert cmdi_findings
    assert all(f.status.value == "rejected" for f in cmdi_findings)

    # At most 8 distinct paths should have been re-probed serially (paths with n > 2)
    reverifies = [p for p, count in call_count_per_path.items() if count > 2]
    assert len(reverifies) <= 8, f"Expected <=8 serial reverifies, saw {len(reverifies)}: {reverifies}"

    # Post-pool progress stage event emitted before finished
    stages = [e.get("stage") for e in events if e.get("event") == "stage"]
    assert "timing_reverify" in stages, f"Missing timing_reverify stage event in: {events}"
