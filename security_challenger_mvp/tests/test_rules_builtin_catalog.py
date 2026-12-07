"""Catalog tests for Item 2.2: every new builtin rule has a positive and catch-all negative test."""

from pathlib import Path
import ssl
import tempfile

import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    RuleEngineConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.soft404 import Soft404Cache
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.rules.engine import RuleEngineCheck
from challenger.rules.model import builtin_rules_directory, load_rules_from_paths
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


# Positive payloads for every new Item 2.2 rule:
# rule_id -> (path, status_code, headers, body_bytes)
POSITIVE_FIXTURES: dict[str, tuple[str, int, list[tuple[str, str]], bytes]] = {
    "prometheus-metrics-exposure": (
        "/metrics",
        200,
        [("Content-Type", "text/plain")],
        b"# HELP http_requests_total Total HTTP requests\n# TYPE http_requests_total counter\nhttp_requests_total 42\n",
    ),
    "spring-actuator-prometheus": (
        "/actuator/prometheus",
        200,
        [("Content-Type", "text/plain")],
        b"# HELP jvm_memory_used_bytes Used memory\n# TYPE jvm_memory_used_bytes gauge\njvm_memory_used_bytes 1024\n",
    ),
    "go-expvar-vars": (
        "/debug/vars",
        200,
        [("Content-Type", "application/json")],
        b'{"cmdline":["/app/server"],"memstats":{"Alloc":12345}}',
    ),
    "spring-actuator-mappings": (
        "/actuator/mappings",
        200,
        [("Content-Type", "application/json")],
        b'{"contexts":{"application":{"mappings":{"dispatcherServlets":{"dispatcherServlet":[]}}}}}',
    ),
    "spring-actuator-beans": (
        "/actuator/beans",
        200,
        [("Content-Type", "application/json")],
        b'{"contexts":{"application":{"beans":{"userController":{"scope":"singleton"}}}}}',
    ),
    "spring-actuator-configprops": (
        "/actuator/configprops",
        200,
        [("Content-Type", "application/json")],
        b'{"contexts":{"application":{"beans":{"spring.datasource":{"prefix":"spring.datasource","properties":{"url":"jdbc:h2:mem:db"}}}}}}',
    ),
    "spring-actuator-threaddump": (
        "/actuator/threaddump",
        200,
        [("Content-Type", "application/json")],
        b'{"threads":[{"threadName":"main","stackTrace":[]}]}',
    ),
    "spring-actuator-heapdump": (
        "/actuator/heapdump",
        206,
        [("Content-Type", "application/octet-stream")],
        b"JAVA PROFILE 1.0.2\x00\x00\x00\x08",
    ),
    "openapi-json-exposure": (
        "/openapi.json",
        200,
        [("Content-Type", "application/json")],
        b'{"openapi":"3.0.3","paths":{"/users":{}}}',
    ),
    "swagger-json-exposure": (
        "/swagger.json",
        200,
        [("Content-Type", "application/json")],
        b'{"swagger":"2.0","paths":{"/items":{}}}',
    ),
    "openapi-yaml-exposure": (
        "/openapi.yaml",
        200,
        [("Content-Type", "text/yaml")],
        b"openapi: 3.0.1\npaths:\n  /health:\n    get:\n      responses: {}\n",
    ),
    "swagger-ui-exposure": (
        "/swagger-ui.html",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Swagger UI</title><link rel='stylesheet' href='swagger-ui.css'></head><body><script>SwaggerUIBundle({})</script></body></html>",
    ),
    "redoc-ui-exposure": (
        "/redoc",
        200,
        [("Content-Type", "text/html")],
        b"<html><body><redoc spec-url='/openapi.json'></redoc><script src='redoc.standalone.js'></script></body></html>",
    ),
    "graphiql-ide-exposure": (
        "/graphiql",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>GraphiQL</title></head><body><script>GraphiQL.createFetcher({url:'/graphql'})</script></body></html>",
    ),
    "graphql-playground-exposure": (
        "/playground",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>GraphQL Playground</title></head><body><script>window.addEventListener('load',()=>initGraphQLPlayground())</script></body></html>",
    ),
    "directory-listing-ftp-uploads": (
        "/ftp/",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Index of /ftp/</title></head><body><h1>Index of /ftp/</h1><a href='notes.txt'>notes.txt</a></body></html>",
    ),
    "directory-listing-webroot": (
        "/logs/",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Directory listing for /logs/</title></head><body><h1>Directory listing for /logs/</h1><a href='app.log'>app.log</a></body></html>",
    ),
    "git-head-exposure": (
        "/.git/HEAD",
        200,
        [("Content-Type", "text/plain")],
        b"ref: refs/heads/main\n",
    ),
    "svn-entries-exposure": (
        "/.svn/wc.db",
        206,
        [("Content-Type", "application/octet-stream")],
        b"SQLite format 3\x00\x10\x00\x01\x01",
    ),
    "hg-repo-exposure": (
        "/.hg/requires",
        200,
        [("Content-Type", "text/plain")],
        b"dotencode\nfncache\nrevlogv1\nstore\n",
    ),
    "bzr-repo-exposure": (
        "/.bzr/branch/format",
        200,
        [("Content-Type", "text/plain")],
        b"Bazaar Branch Format 7 (needs bzr 1.6)\n",
    ),
    "idea-workspace-exposure": (
        "/.idea/workspace.xml",
        200,
        [("Content-Type", "application/xml")],
        b'<?xml version="1.0" encoding="UTF-8"?>\n<project version="4"><component name="ChangeListManager"/></project>\n',
    ),
    "vscode-settings-exposure": (
        "/.vscode/settings.json",
        200,
        [("Content-Type", "application/json")],
        b'{\n  "editor.tabSize": 2,\n  "python.defaultInterpreterPath": ".venv/bin/python"\n}\n',
    ),
    "ds-store-exposure": (
        "/.DS_Store",
        206,
        [("Content-Type", "application/octet-stream")],
        b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00",
    ),
    "env-variant-exposure": (
        "/.env.local",
        200,
        [("Content-Type", "text/plain")],
        b"APP_ENV=local\nJWT_SECRET=placeholder_value_here\n",
    ),
    "web-config-exposure": (
        "/web.config",
        200,
        [("Content-Type", "application/xml")],
        b'<?xml version="1.0"?><configuration><system.web><compilation debug="true"/></system.web></configuration>',
    ),
    "appsettings-json-exposure": (
        "/appsettings.json",
        200,
        [("Content-Type", "application/json")],
        b'{"Logging":{"LogLevel":{"Default":"Information"}},"ConnectionStrings":{"Default":"Server=db"}}',
    ),
    "wp-config-backup-exposure": (
        "/wp-config.php.bak",
        200,
        [("Content-Type", "text/plain")],
        b"<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_PASSWORD', 's3cret_placeholder');\n",
    ),
    "docker-compose-exposure": (
        "/docker-compose.yml",
        200,
        [("Content-Type", "text/yaml")],
        b"version: '3.8'\nservices:\n  web:\n    image: node:18\n    ports:\n      - '3000:3000'\n",
    ),
    "dockerfile-exposure": (
        "/Dockerfile",
        200,
        [("Content-Type", "text/plain")],
        b"FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD [\"python\", \"app.py\"]\n",
    ),
    "package-json-exposure": (
        "/package.json",
        200,
        [("Content-Type", "application/json")],
        b'{"name":"demo-app","version":"1.2.3","dependencies":{"express":"4.18.2"}}',
    ),
    "npmrc-pypirc-exposure": (
        "/.npmrc",
        200,
        [("Content-Type", "text/plain")],
        b"registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_fake123\n",
    ),
    "zip-backup-exposure": (
        "/backup.zip",
        206,
        [("Content-Type", "application/zip")],
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00backup.txt",
    ),
    "gzip-tarball-backup-exposure": (
        "/backup.tar.gz",
        206,
        [("Content-Type", "application/gzip")],
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03backup.tar",
    ),
    "sqlite-db-exposure": (
        "/db.sqlite3",
        206,
        [("Content-Type", "application/octet-stream")],
        b"SQLite format 3\x00\x10\x00\x01\x01",
    ),
    "sql-dump-exposure": (
        "/dump.sql",
        200,
        [("Content-Type", "text/plain")],
        b"-- MySQL dump 10.13\nCREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(255));\n",
    ),
    "php-config-backup-exposure": (
        "/config.php.bak",
        200,
        [("Content-Type", "text/plain")],
        b"<?php\n$db_host = 'localhost';\n",
    ),
    "application-log-exposure": (
        "/error.log",
        200,
        [("Content-Type", "text/plain")],
        b"2026-11-30 10:00:00 ERROR Unhandled Exception in handler\n",
    ),
    "werkzeug-console-exposure": (
        "/console",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Console // Werkzeug Debugger</title></head><body><script>EVALEX = true;</script></body></html>",
    ),
    "django-debug-exposure": (
        "/__debug__/",
        200,
        [("Content-Type", "text/html")],
        b"<html><body><div id='djDebug' class='djdt-panelContent'>Django Debug Toolbar</div></body></html>",
    ),
    "aspnet-trace-elmah-exposure": (
        "/trace.axd",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Application Trace</title></head><body><h1>Application Trace</h1><p>Requests to this Application</p></body></html>",
    ),
    "go-pprof-exposure": (
        "/debug/pprof/",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>/debug/pprof/</title></head><body><a href='goroutine?debug=1'>goroutine</a><a href='heap?debug=1'>heap</a></body></html>",
    ),
    "symfony-profiler-exposure": (
        "/_profiler/",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Symfony Profiler</title></head><body><div class='sf-toolbar'>Symfony Profiler</div></body></html>",
    ),
    "admin-login-panel": (
        "/admin/login",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Admin Login</title></head><body><form method='post'><input type='password' name='pass'/></form></body></html>",
    ),
    "grafana-panel": (
        "/grafana/login",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Grafana</title></head><body><script>window.grafanaBootData={};</script></body></html>",
    ),
    "kibana-panel": (
        "/app/kibana",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Elastic</title></head><body><kbn-injected-metadata></kbn-injected-metadata></body></html>",
    ),
    "jenkins-panel": (
        "/jenkins/login",
        200,
        [("Content-Type", "text/html"), ("X-Jenkins", "2.440.1")],
        b"<html><head><title>Sign in [Jenkins]</title></head><body><form><input name='j_username'/></form></body></html>",
    ),
    "phpmyadmin-panel": (
        "/phpmyadmin/",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>phpMyAdmin</title></head><body><form><input name='pma_username'/></form></body></html>",
    ),
    "adminer-panel": (
        "/adminer.php",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Login - Adminer</title></head><body><form><input name='auth[server]'/></form></body></html>",
    ),
    "prometheus-ui-panel": (
        "/graph",
        200,
        [("Content-Type", "text/html")],
        b"<html><head><title>Prometheus Time Series Collection and Processing Server</title></head><body></body></html>",
    ),
    "js-sourcemap-root-exposure": (
        "/main.js.map",
        200,
        [("Content-Type", "application/json")],
        b'{"version":3,"sources":["src/index.ts"],"mappings":"AAAA"}',
    ),
    "js-sourcemap-static-exposure": (
        "/static/js/main.js.map",
        200,
        [("Content-Type", "application/json")],
        b'{"version":3,"sources":["src/app.tsx"],"mappings":"AAAA,CAAC"}',
    ),
}


class _RouterTransport:
    def __init__(self, handler):
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        hdrs_dict = dict(headers or {})
        self.requests.append((method, target.path, hdrs_dict))
        status, resp_hdrs, resp_body = self.handler(method, target.path, hdrs_dict)
        return NetworkResponse(
            status_code=status,
            headers=list(resp_hdrs),
            body=resp_body,
            final_url=f"https://lab.test:443{target.path}",
        )

    def inspect_tls(self, target):
        return None


def _cfg() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(rule_engine=RuleEngineConfig(enabled=True, strict=True, max_rule_requests=10)),
        targets=["https://lab.test/"],
    )


def test_builtin_catalog_loads_cleanly_with_all_52_new_rules():
    rules, errors = load_rules_from_paths([builtin_rules_directory()])
    assert errors == []
    by_id = {r.id: r for r in rules}
    assert len(rules) >= 61  # 9 original + 52 new rules
    for rule_id in POSITIVE_FIXTURES:
        assert rule_id in by_id, f"Missing planned rule: {rule_id}"
        assert all(req.method == "GET" for req in by_id[rule_id].requests)


@pytest.mark.parametrize("rule_id", sorted(POSITIVE_FIXTURES.keys()))
def test_each_new_rule_positive_and_catchall_negative(rule_id: str):
    """Every new rule confirms on real output and rejects a 200 index.html catch-all."""
    path, status, resp_headers, body = POSITIVE_FIXTURES[rule_id]
    rules, errors = load_rules_from_paths([builtin_rules_directory()])
    assert errors == []
    target_rule = next(r for r in rules if r.id == rule_id)

    # 1. Positive case: target route returns genuine signature, unknown routes return 404
    def _pos(method, req_path, req_hdrs):
        if req_path == path:
            return status, resp_headers, body
        return 404, [("Content-Type", "text/html")], b"<html>Not Found</html>"

    t_pos = _RouterTransport(_pos)
    res_pos = RuleEngineCheck(rules=[target_rule]).run(
        CheckContext(
            run_id="pos",
            target=Target("https", "lab.test", 443),
            response=None,
            config=_cfg(),
            transport=t_pos,
            soft_404_cache=Soft404Cache(),
        )
    )
    f_pos = next(f for f in res_pos.findings if f.rule_id == rule_id)
    assert f_pos.status == FindingStatus.confirmed, f"{rule_id} failed positive confirmation: {f_pos}"

    # 2. Catch-all negative case: EVERY path returns identical 200 index.html
    catchall_html = (
        b"<!DOCTYPE html><html><head><title>App</title></head>"
        b"<body><div id='root'>SPA Fallback Page with Swagger, Grafana, phpMyAdmin, GraphiQL</div></body></html>"
    )
    t_neg = _RouterTransport(lambda m, p, h: (200, [("Content-Type", "text/html")], catchall_html))
    res_neg = RuleEngineCheck(rules=[target_rule]).run(
        CheckContext(
            run_id="neg",
            target=Target("https", "lab.test", 443),
            response=None,
            config=_cfg(),
            transport=t_neg,
            soft_404_cache=Soft404Cache(),
        )
    )
    f_neg = next(f for f in res_neg.findings if f.rule_id == rule_id)
    assert f_neg.status != FindingStatus.confirmed, f"{rule_id} false-positived on catch-all!"


def test_backup_dump_rule_caps_socket_read_even_without_range_support():
    """Backup/dump rules send Range: bytes=0-4095 and PinnedTransport caps read if server sends oversized 200."""
    with tempfile.TemporaryDirectory() as td:
        pki = PKIFixture(Path(td))
        huge_zip = b"PK\x03\x04" + (b"Z" * 32768)

        def router(method, path):
            if path == "/backup.zip":
                # Ignore Range header and send full 32KB 200 payload
                return 200, [("Content-Type", "application/zip")], huge_zip
            return 404, [("Content-Type", "text/html")], b"<html>not found</html>"

        srv = ThreadedTLSServer(*pki.cert_files["valid"])
        srv.router = router
        try:
            cfg = AppConfig(
                authorization=AuthorizationConfig(acknowledged=True),
                scope=ScopeConfig(
                    allowed_hosts=["lab.test"],
                    allowed_schemes=["https"],
                    allowed_ports_by_scheme={"https": [srv.port]},
                ),
                lab=LabConfig(
                    enabled=True,
                    allow_loopback=True,
                    allowed_hosts=["lab.test"],
                    allowed_ports_by_scheme={"https": [srv.port]},
                ),
                checks=ChecksConfig(rule_engine=RuleEngineConfig(enabled=True)),
                targets=[f"https://lab.test:{srv.port}/"],
            )
            transport = PinnedTransport(
                cfg,
                resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
                ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
            )
            rules, _ = load_rules_from_paths([builtin_rules_directory()])
            zip_rule = next(r for r in rules if r.id == "zip-backup-exposure")
            res = RuleEngineCheck(rules=[zip_rule]).run(
                CheckContext(
                    run_id="zip-cap",
                    target=Target("https", "lab.test", srv.port),
                    response=None,
                    config=cfg,
                    transport=transport,
                    soft_404_cache=Soft404Cache(),
                )
            )
            finding = next(f for f in res.findings if f.rule_id == "zip-backup-exposure")
            assert finding.status == FindingStatus.confirmed
            zip_obs = next(
                o for o in res.observations
                if o.kind == "rule_request" and o.evidence.get("path") == "/backup.zip"
            )
            assert zip_obs.evidence["content_length"] <= 4096
        finally:
            srv.close()


@pytest.mark.parametrize(
    "console_body,expected_severity,expected_pin_locked,expected_phrase",
    [
        (
            b"<html><title>Console // Werkzeug Debugger</title>"
            b"<script>EVALEX = true, EVALEX_TRUSTED = true;</script></html>",
            "critical",
            False,
            "EVALEX_TRUSTED=true",
        ),
        (
            b"<html><title>Console // Werkzeug Debugger</title>"
            b"<div class='pin-prompt'>Console Locked</div>"
            b"<script>EVALEX = true, EVALEX_TRUSTED = false;</script></html>",
            "medium",
            True,
            "PIN-locked",
        ),
    ],
)
def test_werkzeug_console_distinguishes_pin_locked_vs_unlocked_severity(
    console_body, expected_severity, expected_pin_locked, expected_phrase
):
    with tempfile.TemporaryDirectory() as td:
        pki = PKIFixture(Path(td))
        srv = ThreadedTLSServer(*pki.cert_files["valid"])
        srv.router = lambda method, path: (
            (200, [("Content-Type", "text/html")], console_body)
            if path.split("?", 1)[0] == "/console"
            else (404, [("Content-Type", "text/html")], b"<html>not found</html>")
        )
        try:
            cfg = AppConfig(
                authorization=AuthorizationConfig(acknowledged=True),
                scope=ScopeConfig(
                    allowed_hosts=["lab.test"],
                    allowed_schemes=["https"],
                    allowed_ports_by_scheme={"https": [srv.port]},
                ),
                lab=LabConfig(
                    enabled=True,
                    allow_loopback=True,
                    allowed_hosts=["lab.test"],
                    allowed_ports_by_scheme={"https": [srv.port]},
                ),
                checks=ChecksConfig(rule_engine=RuleEngineConfig(enabled=True)),
                targets=[f"https://lab.test:{srv.port}/"],
            )
            transport = PinnedTransport(
                cfg,
                resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
                ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
            )
            rules, _ = load_rules_from_paths([builtin_rules_directory()])
            w_rule = next(r for r in rules if r.id == "werkzeug-console-exposure")
            res = RuleEngineCheck(rules=[w_rule]).run(
                CheckContext(
                    run_id="werkzeug-pin",
                    target=Target("https", "lab.test", srv.port),
                    response=None,
                    config=cfg,
                    transport=transport,
                    soft_404_cache=Soft404Cache(),
                )
            )
            finding = next(f for f in res.findings if f.rule_id == "werkzeug-console-exposure")
            assert finding.status == FindingStatus.confirmed
            assert finding.severity.value == expected_severity
            assert expected_phrase in finding.rationale
            obs = next(
                o for o in res.observations
                if o.kind == "rule_request" and o.evidence.get("path") == "/console"
            )
            assert obs.evidence["pin_locked"] is expected_pin_locked
        finally:
            srv.close()
