"""Tests enforcing docs/status-policy.md, CheckContext soft404 reachability, and shared A3 fixtures."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from challenger.checks.base import CheckContext
from challenger.config import AppConfig
from challenger.models import Confidence, Finding, FindingStatus, Severity
from challenger.net.soft404 import Soft404Baseline, Soft404Cache
from challenger.net.transport import Target
from challenger.report import is_exploitable_by_anyone
from tests.fixtures.credibility_servers import (
    AuthRequiredTransport,
    CatchAllSPATransport,
    JsonEchoTransport,
    PublicResourceTransport,
    build_lab_config,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_STATUS_POLICY_DOC = _REPO_ROOT / "docs" / "status-policy.md"
_RUNNER_PATH = _REPO_ROOT / "src" / "challenger" / "runner.py"


def test_status_policy_doc_exists_and_covers_all_statuses():
    assert _STATUS_POLICY_DOC.is_file(), "docs/status-policy.md (A1) must exist"
    text = _STATUS_POLICY_DOC.read_text(encoding="utf-8").lower()
    for status in FindingStatus:
        assert f"`{status.value}`" in text, f"status-policy.md missing `{status.value}`"
    for phrase in (
        "severity",
        "exploitable_by_anyone",
        "soft-404",
        "catch-all",
        "public-resource",
    ):
        assert phrase in text, f"status-policy.md missing policy rule for '{phrase}'"


def test_finding_model_enforces_status_policy_invariants():
    base_kwargs = dict(
        id="f-1",
        run_id="run-1",
        check="headers",
        confidence=Confidence.high,
        rationale="Policy check",
        verification_predicate="ok == True",
        observation_ids=["obs-1"],
        timestamp="2026-12-01T00:00:00Z",
    )
    for st in (
        FindingStatus.candidate,
        FindingStatus.rejected,
        FindingStatus.inconclusive,
        FindingStatus.error,
    ):
        with pytest.raises(ValidationError):
            Finding(status=st, severity=Severity.low, **base_kwargs)
        f = Finding(status=st, severity=None, **base_kwargs)
        if st != FindingStatus.candidate:
            with pytest.raises(ValueError, match="Illegal transition"):
                f.transition(FindingStatus.confirmed, severity=Severity.high)

    with pytest.raises(ValidationError):
        Finding(status=FindingStatus.confirmed, severity=None, **base_kwargs)

    cand = Finding(status=FindingStatus.candidate, severity=None, auth_context="unauthenticated", **base_kwargs)
    assert is_exploitable_by_anyone(cand) is False
    conf = cand.transition(FindingStatus.confirmed, severity=Severity.high)
    assert is_exploitable_by_anyone(conf) is True


def test_check_context_exposes_soft404_helper():
    transport = CatchAllSPATransport()
    cache = Soft404Cache()
    target = Target(scheme="https", hostname="localhost", port=443, path="/", query="")
    ctx = CheckContext(
        run_id="run-p0",
        target=target,
        response=transport.request("GET", target),
        config=build_lab_config(),
        transport=transport,
        soft_404_cache=cache,
    )
    baseline = ctx.get_soft404_baseline()
    assert isinstance(baseline, Soft404Baseline)
    assert baseline.available is True
    assert baseline.matches_response(200, CatchAllSPATransport.DEFAULT_HTML, probed_path="/anything")

    # Caching avoids a second probe on the same origin
    calls_before = transport.soft404_probe_count
    baseline2 = ctx.get_soft404_baseline()
    assert baseline2 is baseline
    assert transport.soft404_probe_count == calls_before

    # Offline context degrades cleanly
    offline_ctx = CheckContext(
        run_id="run-p0-off",
        target=target,
        response=None,
        config=build_lab_config(),
        transport=None,
    )
    assert offline_ctx.get_soft404_baseline().available is False


def test_every_check_context_in_runner_wires_soft_404_cache():
    tree = ast.parse(_RUNNER_PATH.read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "CheckContext"
    ]
    assert len(calls) >= 5
    missing = [
        c.lineno
        for c in calls
        if not any(kw.arg == "soft_404_cache" for kw in c.keywords)
    ]
    assert not missing, f"runner.py CheckContext() missing soft_404_cache at line(s): {missing}"


def test_shared_a3_fixtures_behavior(
    catchall_spa_transport: CatchAllSPATransport,
    json_echo_transport: JsonEchoTransport,
    auth_required_transport: AuthRequiredTransport,
    public_resource_transport: PublicResourceTransport,
):
    target = Target(scheme="https", hostname="localhost", port=443, path="/items/1", query="id=1")

    r_spa = catchall_spa_transport.request("GET", target)
    assert r_spa.status_code == 200
    assert b"<div id=\"root\">" in r_spa.body

    r_echo = json_echo_transport.request(
        "POST",
        Target(scheme="https", hostname="localhost", port=443, path="/api/chat", query=""),
        body=b'{"prompt":"CANARY_123"}',
    )
    assert r_echo.status_code == 200
    assert b"CANARY_123" in r_echo.body

    r_anon = auth_required_transport.request("GET", Target(scheme="https", hostname="localhost", port=443, path="/api/profile", query=""))
    assert r_anon.status_code == 401
    r_auth = auth_required_transport.request(
        "GET",
        Target(scheme="https", hostname="localhost", port=443, path="/api/profile", query=""),
        headers={"Authorization": "Bearer valid-user-a-token"},
    )
    assert r_auth.status_code == 200

    r_pub1 = public_resource_transport.request("GET", Target(scheme="https", hostname="localhost", port=443, path="/items/1", query=""))
    r_pub2 = public_resource_transport.request("GET", Target(scheme="https", hostname="localhost", port=443, path="/items/2", query=""))
    assert r_pub1.status_code == 200 and r_pub2.status_code == 200
    assert b"Widget Alpha" in r_pub1.body
    assert b"Widget Beta" in r_pub2.body
