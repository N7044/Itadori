from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.sensitive_paths import SensitivePathsCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, DEFAULT_SENSITIVE_PATHS, LabConfig, ScopeConfig, SensitivePathsConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_context(server_port: int, ca_path: Path, paths: list[str]) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        checks=ChecksConfig(
            sensitive_paths=SensitivePathsConfig(enabled=True, paths=paths),
        ),
        targets=[f"https://lab.test:{server_port}/"],
    )
    import ssl
    transport = PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(ca_path)),
    )
    return CheckContext(
        run_id="test-sensitive-paths",
        target=Target("https", "lab.test", server_port),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_sensitive_paths_exposed_returns_confirmed(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="exposed")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, [".git/config", ".env"])
        res = SensitivePathsCheck().run(ctx)
        findings = {f.stable_key: f for f in res.findings}

        assert ".git/config" in findings
        assert findings[".git/config"].status == FindingStatus.confirmed
        assert findings[".git/config"].severity.value == "high"
        assert findings[".git/config"].rule_id == "sensitive_path_exposed"

        assert ".env" in findings
        assert findings[".env"].status == FindingStatus.confirmed
        assert findings[".env"].severity.value == "high"
    finally:
        srv.close()


def test_sensitive_paths_safe_returns_rejected(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="safe")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, [".git/config", ".env"])
        res = SensitivePathsCheck().run(ctx)
        findings = {f.stable_key: f for f in res.findings}

        assert findings[".git/config"].status == FindingStatus.rejected
        assert findings[".git/config"].severity is None
        assert findings[".git/config"].reason_code == "path_not_exposed"

        assert findings[".env"].status == FindingStatus.rejected
    finally:
        srv.close()


def test_security_txt_presence_emits_observation_not_finding(pki):
    srv = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="exposed")
    try:
        ctx = _make_context(srv.port, pki.ca_cert_path, [".well-known/security.txt"])
        res = SensitivePathsCheck().run(ctx)
        assert len(res.findings) == 0
        assert len(res.observations) == 1
        obs = res.observations[0]
        assert obs.kind == "security_txt_presence"
        assert obs.evidence["present"] is True
    finally:
        srv.close()


def _mock_ctx(routes: dict[str, tuple[int, str, bytes]], paths: list[str] | None = None) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(
            sensitive_paths=SensitivePathsConfig(
                enabled=True,
                **({"paths": paths} if paths is not None else {}),
            )
        ),
        targets=["https://lab.test/"],
    )

    class _MockTransport:
        def request(self, method: str, target: Target, **kwargs) -> NetworkResponse:
            status, ct, body = routes.get(target.path, (404, "text/plain", b"not found"))
            return NetworkResponse(
                status_code=status,
                headers=[("Content-Type", ct)],
                body=body,
                final_url=f"{target.origin}{target.path}",
            )

    return CheckContext(
        run_id="test-sp-mock",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        transport=_MockTransport(),
    )


def test_default_sensitive_paths_has_general_entries_only():
    paths = set(DEFAULT_SENSITIVE_PATHS)
    for expected in (
        "metrics",
        "actuator",
        "actuator/env",
        "swagger.json",
        "openapi.json",
        "api-docs",
        "server-status",
        ".git/",
        "backup.sql",
        "backup.zip",
    ):
        assert expected in paths
    # App-specific paths must NEVER be in DEFAULT_SENSITIVE_PATHS (Rule C)
    for forbidden in ("ftp", "support/logs", "encryptionkeys"):
        assert forbidden not in paths


def test_sensitive_paths_spa_catchall_produces_zero_findings():
    spa_html = (
        b"<!doctype html><html><head><title>App</title></head>"
        b"<body><app-root></app-root><div id=\"root\"></div></body></html>"
    )
    routes = {f"/{p.lstrip('/')}": (200, "text/html; charset=utf-8", spa_html) for p in DEFAULT_SENSITIVE_PATHS}
    res = SensitivePathsCheck().run(_mock_ctx(routes))
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
    assert confirmed == [], [f.stable_key for f in confirmed]


def test_sensitive_paths_real_artifacts_and_severity_calibration():
    routes = {
        "/metrics": (
            200,
            "text/plain; version=0.0.4",
            b"# HELP process_cpu_seconds_total Total user and system CPU time.\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 12.5\n",
        ),
        "/actuator": (
            200,
            "application/json",
            b'{"_links":{"self":{"href":"https://lab.test/actuator"},"health":{"href":"https://lab.test/actuator/health"}}}',
        ),
        "/actuator/env": (
            200,
            "application/json",
            b'{"activeProfiles":["prod"],"propertySources":[{"name":"env","properties":{"DB_PASS":{"value":"SUPER_SECRET_PW_999"}}}]}',
        ),
        "/swagger.json": (
            200,
            "application/json",
            b'{"swagger":"2.0","info":{"title":"API"},"paths":{"/users":{"get":{}}}}',
        ),
        "/openapi.json": (
            200,
            "application/json",
            b'{"openapi":"3.0.1","info":{"title":"API"},"paths":{}}',
        ),
        "/api-docs": (
            200,
            "application/json",
            b'{"openapi":"3.0.0","paths":{"/v1/items":{}}}',
        ),
        "/server-status": (
            200,
            "text/html",
            b"<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for lab.test</h1><dl><dt>Total accesses: 100</dt></dl></body></html>",
        ),
        "/.git/": (
            200,
            "text/html",
            b"<html><head><title>Index of /.git/</title></head><body><h1>Index of /.git/</h1><a href='HEAD'>HEAD</a></body></html>",
        ),
        "/backup.sql": (
            200,
            "text/plain",
            b"-- MySQL dump\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1, 'pw_secret_val');\n",
        ),
        "/backup.zip": (
            200,
            "application/zip",
            b"PK\x03\x04\x14\x00\x00\x00dummyzipbytes",
        ),
        "/dir-listing": (
            200,
            "text/html",
            b'<html><head><title>listing directory /dir-listing</title></head><body><ul id="files" class="view-tiles"><li><a href="a.txt">a.txt</a></li></ul></body></html>',
        ),
        "/app.log": (
            200,
            "text/plain",
            b"2026-01-01 12:00:00 [ERROR] Auth failed for password=SUPER_LOG_SECRET\n2026-01-01 12:00:01 [INFO] retry\n",
        ),
    }
    paths = [p.lstrip("/") for p in routes]
    res = SensitivePathsCheck().run(_mock_ctx(routes, paths=paths))
    findings = {f.stable_key: f for f in res.findings}
    obs_by_path = {o.evidence["path"]: o.evidence for o in res.observations}

    for key in paths:
        assert findings[key].status == FindingStatus.confirmed, f"{key} failed: {findings[key]}"

    # Severity calibration: metrics/logs/keys/env higher than plain swagger/openapi
    assert findings["swagger.json"].severity.value == "low"
    assert findings["openapi.json"].severity.value == "low"
    assert findings["api-docs"].severity.value == "low"
    assert findings["metrics"].severity.value == "medium"
    assert findings["actuator"].severity.value == "medium"
    assert findings["actuator/env"].severity.value == "high"
    assert findings[".git/"].severity.value == "high"
    assert findings["backup.sql"].severity.value == "high"
    assert findings["backup.zip"].severity.value == "high"
    assert findings["app.log"].severity.value == "high"

    # Secrets must NEVER leak unredacted into stored evidence
    assert "SUPER_SECRET_PW_999" not in str(obs_by_path["actuator/env"]["snippet"])
    assert "SUPER_LOG_SECRET" not in str(obs_by_path["app.log"]["snippet"])
    assert "dummyzipbytes" not in str(obs_by_path["backup.zip"]["snippet"])


def test_sensitive_paths_rejects_unverified_200_text_payloads():
    bogus = b"just some generic plain text response"
    paths = ["metrics", "actuator", "actuator/env", "swagger.json", "openapi.json", "backup.sql", "backup.zip", "app.log"]
    routes = {f"/{p}": (200, "text/plain", bogus) for p in paths}
    res = SensitivePathsCheck().run(_mock_ctx(routes, paths=paths))
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
    assert confirmed == [], [f.stable_key for f in confirmed]
