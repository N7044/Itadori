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
    rule_calls = [c for c in transport.calls if not c[1].startswith("/__challenger_soft404_")]
    baseline_calls = [c for c in transport.calls if c[1].startswith("/__challenger_soft404_")]
    assert len(rule_calls) == 1
    assert len(baseline_calls) == 1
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


class _CatchAllTransport:
    """Mock transport returning identical 200 catch-all HTML for every path."""

    def __init__(self, html_body: bytes, overrides: dict[tuple[str, str], tuple[int, list, bytes]] | None = None):
        self.html_body = html_body
        self.overrides = overrides or {}
        self.calls: list[tuple[str, str]] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.calls.append((method, target.path))
        key = (method, target.path)
        if key in self.overrides:
            status, hdrs, resp_body = self.overrides[key]
        else:
            status, hdrs, resp_body = 200, [("Content-Type", "text/html")], self.html_body
        return NetworkResponse(
            status_code=status,
            headers=list(hdrs),
            body=resp_body,
            final_url=f"https://lab.test:443{target.path}",
        )

    def inspect_tls(self, target):
        return None


def test_soft404_catchall_blocks_content_only_rule_and_is_cached_per_origin():
    """Item 2.1: Shared soft-404 baseline suppresses catch-all matches and caches once per origin."""
    from challenger.net.soft404 import Soft404Cache

    content_only_rule = parse_rule(
        """
id: content-only-catchall-test
info: {name: Content signature only, severity: medium}
requests:
  - method: GET
    paths: ["{{BaseURL}}/anything"]
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["SPA fallback"]
"""
    )

    catchall = b'<html><body><div id="root">SPA fallback</div><pre>[core]\nPHP Version\nApache Status</pre></body></html>'
    transport = _CatchAllTransport(catchall)
    cfg = _cfg()
    cache = Soft404Cache()

    ctx1 = CheckContext(run_id="r1", target=Target("https", "lab.test", 443), response=None, config=cfg, transport=transport, soft_404_cache=cache)
    res1 = RuleEngineCheck(rules=[content_only_rule]).run(ctx1)
    assert _finding_for(res1, "content-only-catchall-test").status == FindingStatus.rejected

    calls_after_first = len(transport.calls)
    baseline_calls_1 = [c for c in transport.calls if "soft404" in c[1]]
    assert len(baseline_calls_1) == 1

    # Second CheckContext sharing the same cache must NOT issue another baseline probe
    ctx2 = CheckContext(run_id="r2", target=Target("https", "lab.test", 443, "/sub"), response=None, config=cfg, transport=transport, soft_404_cache=cache)
    res2 = RuleEngineCheck(rules=[content_only_rule]).run(ctx2)
    assert _finding_for(res2, "content-only-catchall-test").status == FindingStatus.rejected
    baseline_calls_2 = [c for c in transport.calls[calls_after_first:] if "soft404" in c[1]]
    assert baseline_calls_2 == []


def test_phpinfo_and_server_status_positive_and_catchall_negative():
    """Item 2.1: phpinfo-exposure and server-status-exposure allow real HTML output without HTML exclusion, yet reject catch-all pages."""
    phpinfo_html = (
        b"<!DOCTYPE html><html><head><title>phpinfo()</title></head>"
        b'<body><h1 class="p">PHP Version 8.2.10</h1>'
        b"<table><tr><td class='e'>System</td><td class='v'>Linux</td></tr>"
        b"<tr><td class='e'>Zend Engine</td><td class='v'>4.2.10</td></tr></table></body></html>"
    )
    apache_status_html = (
        b"<!DOCTYPE HTML><html><head><title>Apache Status</title></head>"
        b"<body><h1>Apache Server Status for lab.test</h1>"
        b"<dt>Server uptime: 3 hours 12 minutes</dt>"
        b"<dt>Total accesses: 42 - requests/sec: 0.5</dt></body></html>"
    )
    nginx_status_txt = (
        b"Active connections: 7 \n"
        b"server accepts handled requests\n"
        b" 100 100 250 \n"
        b"Reading: 0 Writing: 1 Waiting: 6 \n"
    )

    # 1. Real HTML phpinfo & Apache status must confirm cleanly (404 fallback baseline)
    t_pos = _CatchAllTransport(
        b"<html><body>Not Found</body></html>",
        overrides={
            ("GET", "/phpinfo.php"): (200, [("Content-Type", "text/html")], phpinfo_html),
            ("GET", "/server-status"): (200, [("Content-Type", "text/html")], apache_status_html),
        },
    )
    # Give baseline an actual 404
    orig_req = t_pos.request

    def _req_with_404(method, target, **kwargs):
        if "soft404" in target.path:
            t_pos.calls.append((method, target.path))
            return NetworkResponse(status_code=404, headers=[("Content-Type", "text/html")], body=b"not found", final_url=f"https://lab.test:443{target.path}")
        return orig_req(method, target, **kwargs)

    t_pos.request = _req_with_404
    res_pos = RuleEngineCheck().run(_ctx(_cfg(), t_pos))
    assert _finding_for(res_pos, "phpinfo-exposure").status == FindingStatus.confirmed
    assert _finding_for(res_pos, "server-status-exposure").status == FindingStatus.confirmed

    # 2. Nginx plaintext status must also confirm
    t_nginx = _CatchAllTransport(
        b"404",
        overrides={("GET", "/nginx_status"): (200, [("Content-Type", "text/plain")], nginx_status_txt)},
    )
    res_nginx = RuleEngineCheck().run(_ctx(_cfg(), t_nginx))
    assert _finding_for(res_nginx, "server-status-exposure").status == FindingStatus.confirmed

    # 3. Catch-all returning 200 index.html everywhere (even mentioning PHP Version or Apache Status) -> zero confirmed
    catchall_spa = b'<html><body><div id="root">SPA</div><p>PHP Version info and Apache Status monitor</p></body></html>'
    t_neg = _CatchAllTransport(catchall_spa)
    res_neg = RuleEngineCheck().run(_ctx(_cfg(), t_neg))
    assert [f for f in res_neg.findings if f.status == FindingStatus.confirmed] == []


def test_rule_budget_skip_visible_as_skipped_budget():
    """Item 2.1: Rules stopped/skipped by max_rule_requests or max_total_requests appear as 'skipped: budget'."""
    from challenger.report import MANDATORY_LIMITATIONS, ScanReport, render_html, render_markdown, render_sarif, render_txt, write_pdf
    from pypdf import PdfReader
    import tempfile

    multi_rule = GIT_RULE.replace(
        'paths: ["{{BaseURL}}/.git/config"]',
        'paths: ["{{BaseURL}}/p1", "{{BaseURL}}/p2", "{{BaseURL}}/p3"]',
    ).replace("info:", "max_requests: 5\ninfo:")
    second_rule = GIT_RULE.replace("id: git-config-exposure", "id: second-rule")

    routes = {
        ("GET", "/p1"): (404, [], b""),
        ("GET", "/p2"): (404, [], b""),
        ("GET", "/p3"): (404, [], b""),
        ("GET", "/.git/config"): (404, [], b""),
    }

    # Case A: per-rule max_rule_requests=1 caps a 3-path rule
    res_a, _ = _run([multi_rule], routes, max_rule_requests=1)
    f_a = _finding_for(res_a, "git-config-exposure")
    assert f_a.status == FindingStatus.inconclusive
    assert f_a.reason_code == "skipped_budget"
    assert "skipped: budget" in f_a.rationale.lower()
    summary_a = next(o for o in res_a.observations if o.kind == "rule_engine_summary")
    assert summary_a.evidence["rules_skipped_budget"] == 1
    assert any(r["rule_id"] == "git-config-exposure" for r in summary_a.evidence["skipped_budget_rules"])

    # Case B: total budget max_total_requests=1 leaves second_rule unexecuted cleanly (not vanished)
    res_b, _ = _run([GIT_RULE, second_rule], routes, max_total_requests=1)
    f_b = _finding_for(res_b, "second-rule")
    assert f_b.status == FindingStatus.inconclusive
    assert f_b.reason_code == "skipped_budget"
    assert "skipped: budget" in f_b.rationale.lower()

    rep = ScanReport(
        run_id="r-budget",
        started_at="2026-11-30T00:00:00Z",
        finished_at="2026-11-30T00:00:01Z",
        targets_scanned=["https://lab.test/"],
        observations=res_b.observations,
        findings=res_b.findings,
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        limitations=list(MANDATORY_LIMITATIONS),
        config_summary={},
    )
    for rendered in (render_html(rep), render_markdown(rep), render_txt(rep)):
        assert "skipped: budget" in rendered.lower()
    sarif = render_sarif(rep)
    inconc = sarif["runs"][0]["properties"]["inconclusive_findings"]
    assert any("skipped: budget" in item["rationale"].lower() for item in inconc)
    with tempfile.TemporaryDirectory() as td:
        sdir = Path(td)
        pdf_path = write_pdf(rep, sdir / "budget.pdf", storage_directory=sdir)
        pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(pdf_path)).pages)
        assert "skipped: budget" in pdf_text.lower()

