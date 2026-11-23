"""Rule schema and loader tests."""

from pathlib import Path

import pytest

from challenger.rules.model import (
    RuleLoadError,
    builtin_rules_directory,
    load_rules_from_paths,
    parse_rule,
)

VALID_RULE = """
id: git-config-exposure
info:
  name: Exposed Git configuration
  severity: high
  tags: [config, exposure]
requests:
  - method: GET
    paths:
      - "{{BaseURL}}/.git/config"
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["[core]"]
"""


def test_parse_valid_rule():
    rule = parse_rule(VALID_RULE)
    assert rule.id == "git-config-exposure"
    assert rule.info.severity == "high"
    assert rule.phase.value == "delivery"
    assert rule.max_requests == 10
    assert rule.requests[0].matchers_condition == "and"


def test_parse_rejects_non_mapping_yaml():
    with pytest.raises(ValueError, match="mapping"):
        parse_rule("- just\n- a\n- list\n")


def test_parse_rejects_bad_yaml():
    with pytest.raises(ValueError, match="YAML parse error"):
        parse_rule("id: [unclosed\n")


def test_matcher_requires_words_for_word_type():
    text = VALID_RULE.replace('words: ["[core]"]', "words: []")
    with pytest.raises(ValueError, match="non-empty 'words'"):
        parse_rule(text)


def test_matcher_rejects_invalid_status_code():
    text = VALID_RULE.replace("status: [200]", "status: [99]")
    with pytest.raises(ValueError, match="invalid HTTP status code"):
        parse_rule(text)


def test_matcher_rejects_bad_regex():
    text = """
id: some-rule
info: {name: X, severity: low}
requests:
  - paths: ["/x"]
    matchers:
      - type: regex
        regex: ["([unclosed"]
"""
    with pytest.raises(ValueError, match="invalid matcher regex"):
        parse_rule(text)


def test_matcher_rejects_bad_dsl_at_load_time():
    text = """
id: some-rule
info: {name: X, severity: low}
requests:
  - paths: ["/x"]
    matchers:
      - type: dsl
        dsl: ["__import__('os').system('id')"]
"""
    with pytest.raises(ValueError, match="invalid dsl expression"):
        parse_rule(text)


def test_path_rejects_absolute_url():
    text = VALID_RULE.replace('"{{BaseURL}}/.git/config"', '"https://evil.example/.git/config"')
    with pytest.raises(ValueError, match="absolute URLs to other hosts"):
        parse_rule(text)


def test_path_rejects_relative_remainder():
    text = VALID_RULE.replace('"{{BaseURL}}/.git/config"', '"{{BaseURL}}git/config"')
    with pytest.raises(ValueError, match="absolute path"):
        parse_rule(text)


def test_rule_id_must_be_slug():
    text = VALID_RULE.replace("id: git-config-exposure", "id: Git_Config_BAD")
    with pytest.raises(ValueError, match="lowercase slug"):
        parse_rule(text)


def test_rule_headers_reject_crlf_injection():
    text = """
id: some-rule
info: {name: X, severity: low}
requests:
  - paths: ["/x"]
    headers: {"X-Test": "ok\\r\\nInjected: yes"}
    matchers:
      - type: status
        status: [200]
"""
    with pytest.raises(ValueError, match="CR/LF"):
        parse_rule(text)


def test_rule_headers_reject_transport_managed_names():
    text = """
id: some-rule
info: {name: X, severity: low}
requests:
  - paths: ["/x"]
    headers: {"Host": "evil.example"}
    matchers:
      - type: status
        status: [200]
"""
    with pytest.raises(ValueError, match="transport-managed"):
        parse_rule(text)


def test_phase_coerced_and_validated():
    text = VALID_RULE + "\nphase: reconnaissance\n"
    rule = parse_rule(text)
    assert rule.phase.value == "reconnaissance"

    bad = VALID_RULE + "\nphase: installation\n"
    with pytest.raises(ValueError, match="Unsupported kill chain phase"):
        parse_rule(bad)


def test_loader_collects_errors_and_dedupes(tmp_path: Path):
    (tmp_path / "good.yaml").write_text(VALID_RULE, encoding="utf-8")
    (tmp_path / "dupe.yaml").write_text(VALID_RULE, encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("id: [nope\n", encoding="utf-8")

    rules, errors = load_rules_from_paths([tmp_path])
    assert [r.id for r in rules] == ["git-config-exposure"]
    assert len(errors) == 2
    assert any("duplicate rule id" in e.error for e in errors)
    assert all(isinstance(e, RuleLoadError) for e in errors)


def test_builtin_rules_all_valid():
    rules, errors = load_rules_from_paths([builtin_rules_directory()])
    assert errors == []
    assert len(rules) >= 6
    ids = {r.id for r in rules}
    assert "git-config-exposure" in ids
    # Every builtin rule must carry metadata needed for honest findings.
    for rule in rules:
        assert rule.info.name
        assert rule.info.severity in ("informational", "low", "medium", "high", "critical")
        assert rule.max_requests >= 1
