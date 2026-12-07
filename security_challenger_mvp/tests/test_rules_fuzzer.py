"""Rule-engine fuzzing modes: marker expansion, substitution, engine verdicts."""

import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    RuleEngineConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target
from challenger.rules.engine import RuleEngineCheck
from challenger.rules.fuzzer import (
    expand_request_variants,
    find_markers,
    payload_assignments,
    substitute,
)
from challenger.rules.model import parse_rule


def test_find_markers_excludes_baseurl_and_dedupes():
    markers = find_markers("{{BaseURL}}/u/{{id}}", "x={{id}}&y={{name}}", None)
    assert markers == ["id", "name"]


def test_substitute_leaves_baseurl_and_unknown():
    assert substitute("{{BaseURL}}/{{id}}", {"id": "7"}) == "{{BaseURL}}/7"
    assert substitute("/{{missing}}", {}) == "/{{missing}}"
    assert substitute(None, {"a": "b"}) is None


def test_assignments_sniper():
    out = list(payload_assignments("sniper", ["id"], {"id": ["1", "2", "3"]}))
    assert out == [{"id": "1"}, {"id": "2"}, {"id": "3"}]


def test_assignments_battering_ram_same_value_all_positions():
    out = list(payload_assignments("battering_ram", ["a", "b"], {"a": ["x", "y"]}))
    assert out == [{"a": "x", "b": "x"}, {"a": "y", "b": "y"}]


def test_assignments_pitchfork_lockstep():
    out = list(payload_assignments(
        "pitchfork", ["u", "p"], {"u": ["a", "b"], "p": ["1", "2", "3"]}
    ))
    assert out == [{"u": "a", "p": "1"}, {"u": "b", "p": "2"}]  # min length wins


def test_assignments_cluster_bomb_cartesian():
    out = list(payload_assignments(
        "cluster_bomb", ["u", "p"], {"u": ["a", "b"], "p": ["1", "2"]}
    ))
    assert out == [
        {"u": "a", "p": "1"}, {"u": "a", "p": "2"},
        {"u": "b", "p": "1"}, {"u": "b", "p": "2"},
    ]


def test_model_rejects_payloads_without_attack():
    with pytest.raises(ValueError, match="attack mode"):
        parse_rule("""
id: bad-fuzz
info: {name: x, severity: low}
requests:
  - paths: ["{{BaseURL}}/{{id}}"]
    payloads: {id: ["1"]}
""")


def test_model_rejects_attack_without_markers():
    with pytest.raises(ValueError, match="placeholders"):
        parse_rule("""
id: bad-fuzz
info: {name: x, severity: low}
requests:
  - paths: ["{{BaseURL}}/static"]
    attack: sniper
    payloads: {id: ["1"]}
""")


def test_model_rejects_sniper_multi_marker():
    with pytest.raises(ValueError, match="exactly one marker"):
        parse_rule("""
id: bad-fuzz
info: {name: x, severity: low}
requests:
  - paths: ["{{BaseURL}}/{{a}}/{{b}}"]
    attack: sniper
    payloads: {a: ["1"], b: ["2"]}
""")


def test_model_rejects_cluster_bomb_missing_list():
    with pytest.raises(ValueError, match="payload list per marker"):
        parse_rule("""
id: bad-fuzz
info: {name: x, severity: low}
requests:
  - paths: ["{{BaseURL}}/{{a}}/{{b}}"]
    attack: cluster_bomb
    payloads: {a: ["1"]}
""")


def test_model_rejects_crlf_payload():
    with pytest.raises(ValueError, match="CR/LF"):
        parse_rule("""
id: bad-fuzz
info: {name: x, severity: low}
requests:
  - paths: ["{{BaseURL}}/{{id}}"]
    attack: sniper
    payloads: {id: ["ok", "evil\\r\\nX-Injected: 1"]}
""")


class StubTransport:
    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls: list[tuple[str, str, str | None]] = []

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        self.calls.append((method, target.path, body.decode() if body else None))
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


def _run(rule_yaml: str, routes: dict):
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(rule_engine=RuleEngineConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    transport = StubTransport(routes)
    ctx = CheckContext(
        run_id="test-fuzz",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        transport=transport,
    )
    return RuleEngineCheck(rules=[parse_rule(rule_yaml)]).run(ctx), transport


SNIPER_RULE = """
id: user-id-enum
info: {name: User id enumeration, severity: medium}
requests:
  - paths: ["{{BaseURL}}/rest/user/{{id}}"]
    attack: sniper
    payloads: {id: ["1", "2", "3"]}
    matchers:
      - type: status
        status: [200]
"""


def test_sniper_confirms_on_payload_hit_with_evidence():
    routes = {
        ("GET", "/rest/user/1"): (404, [], b""),
        ("GET", "/rest/user/2"): (200, [], b'{"id":2}'),
        ("GET", "/rest/user/3"): (404, [], b""),
    }
    result, transport = _run(SNIPER_RULE, routes)
    finding = next(f for f in result.findings if f.rule_id == "user-id-enum")
    assert finding.status == FindingStatus.confirmed
    assert finding.stable_key == "user-id-enum:/rest/user/2"
    hit = next(o for o in result.observations if o.evidence.get("matched"))
    assert hit.evidence["attack"] == "sniper"
    assert hit.evidence["payload"] == "id=2"
    rule_calls = [c for c in transport.calls if not c[1].startswith("/__challenger_soft404_")]
    baseline_calls = [c for c in transport.calls if c[1].startswith("/__challenger_soft404_")]
    assert len(rule_calls) == 3
    assert len(baseline_calls) == 1


def test_budget_stop_on_fuzzing_is_inconclusive_not_rejected():
    rule = SNIPER_RULE.replace("info:", "max_requests: 1\ninfo:")
    routes = {("GET", "/rest/user/1"): (404, [], b"")}
    result, transport = _run(rule, routes)
    finding = next(f for f in result.findings if f.rule_id == "user-id-enum")
    # Only 1 of 3 payloads probed: claiming 'rejected' would be dishonest.
    assert finding.status == FindingStatus.inconclusive
    assert finding.reason_code == "partial_evaluation"


def test_all_payloads_clean_is_honest_rejected():
    routes = {("GET", f"/rest/user/{n}"): (404, [], b"") for n in "123"}
    result, _ = _run(SNIPER_RULE, routes)
    finding = next(f for f in result.findings if f.rule_id == "user-id-enum")
    assert finding.status == FindingStatus.rejected


PITCHFORK_RULE = """
id: credential-pair-check
info: {name: Credential pair check, severity: high}
requests:
  - method: POST
    paths: ["{{BaseURL}}/login"]
    body: 'user={{user}}&pass={{passwd}}'
    attack: pitchfork
    payloads:
      user: [admin, guest]
      passwd: [pw1, pw2]
    matchers:
      - type: word
        words: ["welcome"]
"""


def test_pitchfork_pairs_bodies_in_lockstep():
    routes = {
        ("POST", "/login"): (200, [], b"try again"),
    }
    result, transport = _run(PITCHFORK_RULE, routes)
    bodies = [b for m, _, b in transport.calls if m == "POST"]
    assert bodies == ["user=admin&pass=pw1", "user=guest&pass=pw2"]
    finding = next(f for f in result.findings if f.rule_id == "credential-pair-check")
    assert finding.status == FindingStatus.rejected


def test_cluster_bomb_fires_all_combinations():
    rule = PITCHFORK_RULE.replace("attack: pitchfork", "attack: cluster_bomb")
    result, transport = _run(rule, {("POST", "/login"): (200, [], b"no")})
    bodies = sorted(b for m, _, b in transport.calls if m == "POST")
    assert bodies == [
        "user=admin&pass=pw1", "user=admin&pass=pw2",
        "user=guest&pass=pw1", "user=guest&pass=pw2",
    ]


def test_header_marker_substitution():
    rule = """
id: header-fuzz
info: {name: Header fuzz, severity: low}
requests:
  - paths: ["{{BaseURL}}/"]
    headers: {X-Tenant: "{{tenant}}"}
    attack: sniper
    payloads: {tenant: [acme]}
    matchers:
      - type: status
        status: [200]
"""
    routes = {("GET", "/"): (200, [], b"ok")}
    result, _ = _run(rule, routes)
    finding = next(f for f in result.findings if f.rule_id == "header-fuzz")
    assert finding.status == FindingStatus.confirmed


def test_non_fuzzing_rules_unaffected_by_expansion():
    rule = """
id: plain-rule
info: {name: Plain, severity: low}
requests:
  - paths: ["{{BaseURL}}/a", "{{BaseURL}}/b"]
    matchers:
      - type: status
        status: [200]
"""
    routes = {("GET", "/a"): (404, [], b""), ("GET", "/b"): (404, [], b"")}
    result, transport = _run(rule, routes)
    assert len(transport.calls) == 2
    finding = next(f for f in result.findings if f.rule_id == "plain-rule")
    assert finding.status == FindingStatus.rejected
    for obs in result.observations:
        assert "attack" not in obs.evidence
