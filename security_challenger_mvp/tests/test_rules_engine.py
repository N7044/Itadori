"""Rule engine execution tests: verdicts, budgets, clustering, phase gating."""

from pathlib import Path
import ssl
import tempfile

import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    KillChainConfig,
    LabConfig,
    RuleEngineConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.rules.engine import RuleEngineCheck, build_target
from challenger.rules.model import RuleLoadError, parse_rule
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

GIT_RULE = """
id: git-config-exposure
info:
  name: Exposed Git configuration
  severity: high
  references: [CWE-200]
requests:
  - method: GET
    paths: ["{{BaseURL}}/.git/config"]
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["[core]"]
"""

GIT_BODY = b"[core]\nrepositoryformatversion = 0\n[remote \"origin\"]\nurl = https://git.example/repo.git\n"


class StubTransport:
    """Canned-response transport implementing the check-facing protocol."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls: list[tuple[str, str]] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.calls.append((method, target.path))
        key = (method, target.path)
        if key not in self.routes:
            raise ConnectionError(f"no route for {key}")
        status, hdrs, resp_body = self.routes[key]
        return NetworkResponse(
            status_code=status,
            headers=list(hdrs),
            body=resp_body,
            final_url=f"https://lab.test:443{target.path}",
        )

    def inspect_tls(self, target):
        return None


def _cfg(**engine_kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(rule_engine=RuleEngineConfig(enabled=True, **engine_kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg: AppConfig, transport) -> CheckContext:
    return CheckContext(
        run_id="test-rules",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        transport=transport,
    )


def _run(rules_yaml, routes, **engine_kwargs):
    rules = [parse_rule(y) for y in (rules_yaml if isinstance(rules_yaml, list) else [rules_yaml])]
    transport = StubTransport(routes)
    ctx = _ctx(_cfg(**engine_kwargs), transport)
    result = RuleEngineCheck(rules=rules).run(ctx)
    return result, transport


def _finding_for(result, rule_id):
    return next(f for f in result.findings if f.rule_id == rule_id)


def test_confirmed_on_matcher_hit():
    result, _ = _run(GIT_RULE, {("GET", "/.git/config"): (200, [], GIT_BODY)})
    finding = _finding_for(result, "git-config-exposure")
    assert finding.status == FindingStatus.confirmed
    assert finding.severity.value == "high"
    assert finding.reason_code == "rule_matched"
    assert finding.stable_key == "git-config-exposure:/.git/config"
    assert finding.kill_chain_phase.value == "delivery"
    assert "CWE-200" in finding.references


def test_rejected_when_no_match():
    result, _ = _run(GIT_RULE, {("GET", "/.git/config"): (200, [], b"<html>custom 404</html>")})
    finding = _finding_for(result, "git-config-exposure")
    assert finding.status == FindingStatus.rejected
    assert finding.severity is None
    assert finding.reason_code == "rule_not_matched"


def test_rejected_on_404():
    result, _ = _run(GIT_RULE, {("GET", "/.git/config"): (404, [], b"not found")})
    assert _finding_for(result, "git-config-exposure").status == FindingStatus.rejected


def test_error_when_all_requests_fail():
    result, _ = _run(GIT_RULE, {})
    finding = _finding_for(result, "git-config-exposure")
    assert finding.status == FindingStatus.error
    assert finding.reason_code == "request_failed"


def test_inconclusive_on_partial_failure():
    rule = GIT_RULE.replace(
        'paths: ["{{BaseURL}}/.git/config"]',
        'paths: ["{{BaseURL}}/.git/config", "{{BaseURL}}/.git/HEAD"]',
    )
    result, _ = _run(rule, {("GET", "/.git/config"): (200, [], b"<html>nope</html>")})
    finding = _finding_for(result, "git-config-exposure")
    assert finding.status == FindingStatus.inconclusive
    assert finding.reason_code == "partial_evaluation"


def test_inconclusive_on_budget_stop():
    rule = GIT_RULE.replace(
        'paths: ["{{BaseURL}}/.git/config"]',
        'paths: ["{{BaseURL}}/a", "{{BaseURL}}/b", "{{BaseURL}}/c"]',
    ).replace("info:", "max_requests: 1\ninfo:")
    routes = {("GET", p): (404, [], b"") for p in ("/a", "/b", "/c")}
    result, transport = _run(rule, routes)
    finding = _finding_for(result, "git-config-exposure")
    assert finding.status == FindingStatus.inconclusive
    assert len(transport.calls) == 1  # budget stopped further network fetches


def test_request_clustering_dedupes_network_fetches():
    second = GIT_RULE.replace("id: git-config-exposure", "id: git-config-exposure-copy")
    routes = {("GET", "/.git/config"): (200, [], GIT_BODY)}
    result, transport = _run([GIT_RULE, second], routes)
    assert len(transport.calls) == 1
    summary = next(o for o in result.observations if o.kind == "rule_engine_summary")
    assert summary.evidence["requests_fired"] == 1
    assert summary.evidence["cache_hits"] == 1
    assert sum(1 for f in result.findings if f.status == FindingStatus.confirmed) == 2


def test_phase_gating_skips_later_phase_rules():
    rule = GIT_RULE + "\nphase: exploitation_confirmation\n"
    cfg = _cfg()
    cfg = cfg.model_copy(update={"kill_chain": KillChainConfig(max_phase="delivery")})
    transport = StubTransport({("GET", "/.git/config"): (200, [], GIT_BODY)})
    ctx = _ctx(cfg, transport)
    result = RuleEngineCheck(rules=[parse_rule(rule)]).run(ctx)
    assert result.findings == []
    assert transport.calls == []
    summary = next(o for o in result.observations if o.kind == "rule_engine_summary")
    assert summary.evidence["rules_skipped_phase"] == 1
    assert summary.evidence["rules_executed"] == 0


def test_load_errors_become_error_findings():
    transport = StubTransport({})
    ctx = _ctx(_cfg(), transport)
    errors = [RuleLoadError(path="bad.yaml", error="YAML parse error: nope")]
    result = RuleEngineCheck(rules=[], load_errors=errors).run(ctx)
    assert len(result.findings) == 1
    assert result.findings[0].status == FindingStatus.error
    assert result.findings[0].reason_code == "rule_load_error"


def test_strict_mode_raises_on_load_errors():
    transport = StubTransport({})
    ctx = _ctx(_cfg(strict=True), transport)
    errors = [RuleLoadError(path="bad.yaml", error="nope")]
    with pytest.raises(ValueError, match="strict mode"):
        RuleEngineCheck(rules=[], load_errors=errors).run(ctx)


def test_disabled_config_returns_empty_result():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"rule_engine": RuleEngineConfig(enabled=False)})}
    )
    ctx = _ctx(cfg, StubTransport({}))
    result = RuleEngineCheck(rules=[parse_rule(GIT_RULE)]).run(ctx)
    assert result.findings == [] and result.observations == []


def test_extractor_only_rule_confirms_on_evidence():
    rule = """
id: version-disclosure
info: {name: Server version disclosed, severity: low}
requests:
  - paths: ["{{BaseURL}}/"]
    extractors:
      - type: regex
        part: header
        name: server
        regex: ["Server: ([^\\r\\n]+)"]
        group: 1
"""
    routes = {("GET", "/"): (200, [("Server", "test-httpd/1.0")], b"")}
    result, _ = _run(rule, routes)
    finding = _finding_for(result, "version-disclosure")
    assert finding.status == FindingStatus.confirmed
    obs = next(o for o in result.observations if o.kind == "rule_request")
    assert obs.evidence["extractors"]["server"] == ["test-httpd/1.0"]


def test_evidence_snippet_redacts_credentials():
    body = b"user=admin\npassword=hunter2\ndebug=true\n"
    rule = """
id: debug-config
info: {name: Debug config exposed, severity: medium}
requests:
  - paths: ["{{BaseURL}}/debug.conf"]
    matchers:
      - type: word
        words: ["debug=true"]
"""
    routes = {("GET", "/debug.conf"): (200, [], body)}
    result, _ = _run(rule, routes)
    obs = next(o for o in result.observations if o.kind == "rule_request")
    assert "hunter2" not in obs.evidence["snippet"]
    assert "[REDACTED]" in obs.evidence["snippet"]


def test_summary_observation_always_emitted():
    result, _ = _run(GIT_RULE, {("GET", "/.git/config"): (200, [], GIT_BODY)})
    summary = next(o for o in result.observations if o.kind == "rule_engine_summary")
    assert summary.evidence["rules_loaded"] == 1
    assert summary.evidence["rules_executed"] == 1
    assert summary.evidence["load_errors"] == 0


def test_build_target_resolves_paths_and_queries():
    base = Target("https", "lab.test", 443)
    t = build_target(base, "{{BaseURL}}/x/y?a=1&b=2")
    assert (t.path, t.query, t.hostname, t.port) == ("/x/y", "a=1&b=2", "lab.test", 443)
    t2 = build_target(base, "/plain")
    assert (t2.path, t2.query) == ("/plain", "")


def test_builtin_rules_execute_against_stub():
    routes = {("GET", "/.git/config"): (200, [], GIT_BODY)}
    transport = StubTransport(routes)
    ctx = _ctx(_cfg(), transport)
    result = RuleEngineCheck().run(ctx)  # loads builtin directory
    finding = _finding_for(result, "git-config-exposure")
    assert finding.status == FindingStatus.confirmed


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def test_engine_end_to_end_over_tls(pki):
    """Full path: real PinnedTransport + TLS fixture with a router hook."""

    def router(method, path):
        if path == "/.git/config":
            return 200, [("Content-Type", "text/plain")], GIT_BODY
        return 404, [("Content-Type", "text/html")], b"<html>missing</html>"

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
        ctx = CheckContext(
            run_id="test-rules-tls",
            target=Target("https", "lab.test", srv.port),
            response=None,
            config=cfg,
            transport=transport,
        )
        result = RuleEngineCheck(rules=[parse_rule(GIT_RULE)]).run(ctx)
        finding = _finding_for(result, "git-config-exposure")
        assert finding.status == FindingStatus.confirmed
        assert finding.target_origin == f"https://lab.test:{srv.port}"
        assert any(o.kind == "rule_engine_summary" for o in result.observations)
    finally:
        srv.close()


def test_builtin_wellknown_rules_load():
    from challenger.rules.model import builtin_rules_directory, load_rules_from_paths

    rules, errors = load_rules_from_paths([builtin_rules_directory()])
    assert errors == []
    by_id = {r.id: r for r in rules}
    for rid in ("security-txt", "openid-configuration", "assetlinks-json"):
        assert rid in by_id, rid
        assert by_id[rid].info.severity == "informational"
        assert by_id[rid].phase.value == "delivery"


SECURITY_TXT_BODY = (
    b"Contact: mailto:security@lab.test\nExpires: 2030-01-01T00:00:00.000Z\n"
)


def test_security_txt_confirmed_with_contact_extractor():
    routes = {
        ("GET", "/.well-known/security.txt"): (200, [], SECURITY_TXT_BODY),
        ("GET", "/security.txt"): (404, [], b"<html>nf</html>"),
    }
    transport = StubTransport(routes)
    ctx = _ctx(_cfg(), transport)
    result = RuleEngineCheck().run(ctx)  # builtin directory, includes security-txt
    finding = _finding_for(result, "security-txt")
    assert finding.status == FindingStatus.confirmed
    assert finding.severity.value == "informational"
    obs = next(
        o
        for o in result.observations
        if o.kind == "rule_request" and "security_contact" in o.evidence.get("extractors", {})
    )
    assert obs.evidence["extractors"]["security_contact"] == ["mailto:security@lab.test"]


def test_security_txt_rejected_on_spa_html_fallback():
    """SPAs answer 200-with-HTML for everything; the not-html DSL guard must
    reject that so well-known probes stay honest."""
    routes = {
        ("GET", "/.well-known/security.txt"): (200, [], b"<html><body>Contact: x</body></html>"),
        ("GET", "/security.txt"): (200, [], b"<html><body>Contact: x</body></html>"),
    }
    transport = StubTransport(routes)
    ctx = _ctx(_cfg(), transport)
    result = RuleEngineCheck().run(ctx)
    finding = _finding_for(result, "security-txt")
    assert finding.status == FindingStatus.rejected
