"""Tests for dependency manifest parsing and the dependency_audit check."""

import json

from challenger.checks.base import CheckContext
from challenger.checks.dependency_audit import DependencyAuditCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    DependencyAuditConfig,
    ScopeConfig,
)
from challenger.intel.enrich import _extract_technologies
from challenger.intel.manifests import (
    parse_go_mod,
    parse_manifest,
    parse_package_lock,
    parse_requirements_txt,
)
from challenger.models import FindingStatus, Observation
from challenger.net.transport import NetworkResponse, Target
from challenger.report import ScanReport


# ---------- parsers ----------

def test_parse_requirements_txt():
    text = """
# comment
flask==2.3.3
requests>=2.0
Django
-r other.txt
git+https://example.com/repo.git
numpy==1.26.0  # inline comment
"""
    deps = {d.name: d for d in parse_requirements_txt(text)}
    assert deps["flask"].version == "2.3.3"
    assert deps["requests"].version is None  # range, not an exact pin
    assert deps["django"].ecosystem == "pypi"
    assert "other.txt" not in deps
    assert deps["numpy"].version == "1.26.0"


def test_parse_package_lock_v3():
    data = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root"},
            "node_modules/express": {"version": "4.18.2"},
            "node_modules/@scope/pkg": {"version": "1.0.0"},
            "node_modules/a/node_modules/b": {"version": "2.0.0"},
        },
    }
    deps = {d.name: d for d in parse_package_lock(json.dumps(data))}
    assert deps["express"].version == "4.18.2"
    assert deps["@scope/pkg"].version == "1.0.0"
    assert deps["b"].version == "2.0.0"


def test_parse_package_lock_v1_nested():
    data = {
        "lockfileVersion": 1,
        "dependencies": {
            "lodash": {"version": "4.17.20"},
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
        },
    }
    deps = {d.name: d for d in parse_package_lock(json.dumps(data))}
    assert deps["lodash"].version == "4.17.20"
    assert deps["b"].version == "2.0.0"


def test_parse_go_mod():
    text = """module example.com/app

go 1.21

require (
\tgithub.com/gin-gonic/gin v1.9.1
\tgithub.com/stretchr/testify v1.8.4 // indirect
)

require golang.org/x/text v0.13.0
"""
    deps = {d.name: d for d in parse_go_mod(text)}
    assert deps["github.com/gin-gonic/gin"].version == "v1.9.1"
    assert deps["github.com/stretchr/testify"].version == "v1.8.4"
    assert deps["golang.org/x/text"].version == "v0.13.0"
    assert all(d.ecosystem == "golang" for d in deps.values())


def test_parse_manifest_dispatch_and_garbage():
    assert parse_manifest("requirements.txt", "flask==1.0")
    assert parse_manifest("package-lock.json", "not json") == []
    assert parse_manifest("unknown.lock", "flask==1.0") == []
    assert parse_go_mod("garbage text") == []


# ---------- check ----------

class StubTransport:
    def __init__(self, routes: dict[str, NetworkResponse]):
        self.routes = routes
        self.requested: list[str] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.requested.append(target.path)
        return self.routes.get(
            target.path,
            NetworkResponse(status_code=404, headers=[], body=b"", final_url=""),
        )

    def inspect_tls(self, target):
        return None


def _ctx(tmp_path, *, probe_remote: bool, manifest_paths: list[str],
         transport=None) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            dependency_audit=DependencyAuditConfig(
                enabled=True,
                manifest_paths=manifest_paths,
                probe_remote=probe_remote,
            )
        ),
        targets=["https://lab.test"],
    )
    return CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_check_local_manifest_inventory(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("flask==2.3.3\nrequests==2.31.0\n", encoding="utf-8")
    ctx = _ctx(tmp_path, probe_remote=False, manifest_paths=[str(manifest)])
    result = DependencyAuditCheck().run(ctx)

    assert len(result.observations) == 1
    obs = result.observations[0]
    assert obs.kind == "dependency_manifest"
    names = {d["name"] for d in obs.evidence["dependencies"]}
    assert names == {"flask", "requests"}
    inv = [f for f in result.findings if f.rule_id == "dependency_inventory"]
    assert inv and inv[0].status == FindingStatus.inconclusive
    # no exposure finding for local files
    assert not any(f.rule_id == "exposed_dependency_manifest" for f in result.findings)


def test_check_remote_exposed_manifest_confirmed(tmp_path):
    body = b'{"lockfileVersion": 3, "packages": {"node_modules/express": {"version": "4.18.2"}}}'
    transport = StubTransport(
        {"/package-lock.json": NetworkResponse(
            status_code=200, headers=[], body=body, final_url="")}
    )
    ctx = _ctx(tmp_path, probe_remote=True, manifest_paths=[], transport=transport)
    result = DependencyAuditCheck().run(ctx)

    exposure = [f for f in result.findings if f.rule_id == "exposed_dependency_manifest"]
    assert exposure and exposure[0].status == FindingStatus.confirmed
    assert transport.requested  # probed remote paths


def test_check_skips_html_error_pages(tmp_path):
    transport = StubTransport(
        {"/requirements.txt": NetworkResponse(
            status_code=200, headers=[], body=b"<html>not found</html>", final_url="")}
    )
    ctx = _ctx(tmp_path, probe_remote=True, manifest_paths=[], transport=transport)
    result = DependencyAuditCheck().run(ctx)
    assert result.observations == []
    assert result.findings == []


def test_check_disabled_by_default(tmp_path):
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
    )
    result = DependencyAuditCheck().run(ctx)
    assert result.observations == [] and result.findings == []


def test_enrich_extracts_dependency_manifest_techs():
    obs = Observation(
        id="o1",
        run_id="r1",
        check="dependency_audit",
        timestamp="2026-01-01T00:00:00+00:00",
        kind="dependency_manifest",
        evidence={
            "source": "local:requirements.txt",
            "dependency_count": 2,
            "dependencies": [
                {"name": "flask", "version": "2.3.3", "ecosystem": "pypi"},
                {"name": "requests", "version": None, "ecosystem": "pypi"},
            ],
        },
        body_truncated=False,
    )
    report = ScanReport(
        run_id="r1",
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:01:00+00:00",
        targets_scanned=["https://lab.test"],
        observations=[obs],
        findings=[],
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=[],
        config_summary={},
    )
    techs = _extract_technologies(report)
    assert techs == {"flask": "2.3.3", "requests": None}
