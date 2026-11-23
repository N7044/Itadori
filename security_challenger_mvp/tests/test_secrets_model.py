"""Secret rule schema and loader tests."""

from pathlib import Path

import pytest

from challenger.secrets.model import (
    builtin_secret_rules_directory,
    load_secret_rules,
    parse_secret_rules,
)

ONE_RULE = """
id: aws-access-key-id
description: AWS access key ID exposed
severity: high
regex: '\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b'
secret_group: 1
"""


def test_parse_single_mapping_rule():
    rules = parse_secret_rules(ONE_RULE)
    assert len(rules) == 1
    assert rules[0].id == "aws-access-key-id"
    assert rules[0].secret_group == 1
    assert rules[0].entropy_floor == 0.0


def test_parse_rules_list_document():
    text = "rules:\n" + "\n".join(
        f"  - id: rule-{n}\n    description: d\n    regex: 'x{n}'" for n in range(3)
    )
    rules = parse_secret_rules(text)
    assert [r.id for r in rules] == ["rule-0", "rule-1", "rule-2"]


def test_rejects_non_mapping():
    with pytest.raises(ValueError, match="mapping or list"):
        parse_secret_rules("42")


def test_rejects_bad_regex():
    with pytest.raises(ValueError, match="invalid rule regex"):
        parse_secret_rules("id: bad\ndescription: d\nregex: '([unclosed'")


def test_secret_group_must_exist():
    text = "id: bad\ndescription: d\nregex: '(a)(b)'\nsecret_group: 5"
    with pytest.raises(ValueError, match="exceeds capture groups"):
        parse_secret_rules(text)


def test_rejects_bad_id():
    with pytest.raises(ValueError, match="lowercase slug"):
        parse_secret_rules("id: BAD_ID\ndescription: d\nregex: 'x'")


def test_rejects_empty_keyword():
    text = "id: k\ndescription: d\nregex: 'x'\nkeywords: ['ok', '  ']"
    with pytest.raises(ValueError, match="non-empty"):
        parse_secret_rules(text)


def test_rejects_bad_allowlist_path_regex():
    text = "id: k\ndescription: d\nregex: 'x'\nallowlist:\n  paths: ['([bad']"
    with pytest.raises(ValueError, match="allowlist regex"):
        parse_secret_rules(text)


def test_rejects_bad_allowlist_candidate_regex():
    text = "id: k\ndescription: d\nregex: 'x'\nallowlist:\n  regexes: ['([bad']"
    with pytest.raises(ValueError, match="allowlist regex"):
        parse_secret_rules(text)


def test_rejects_bad_include_paths_regex():
    text = "id: k\ndescription: d\nregex: 'x'\ninclude_paths: ['([bad']"
    with pytest.raises(ValueError, match="include_paths regex"):
        parse_secret_rules(text)


def test_rule_applies_to_path_gate():
    from challenger.secrets.model import rule_applies_to_path

    gated = parse_secret_rules("id: kk\ndescription: d\nregex: 'x'\ninclude_paths: ['\\.npmrc$']")[0]
    assert rule_applies_to_path(gated, "/home/app/.npmrc")
    assert not rule_applies_to_path(gated, "/app.js")
    open_rule = parse_secret_rules("id: k2\ndescription: d\nregex: 'x'")[0]
    assert rule_applies_to_path(open_rule, "/anything")


def test_loader_dedupes_and_collects_errors(tmp_path: Path):
    (tmp_path / "a.yaml").write_text(ONE_RULE, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(ONE_RULE, encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("regex: [", encoding="utf-8")
    rules, errors = load_secret_rules([tmp_path])
    assert len(rules) == 1
    assert len(errors) == 2
    assert any("duplicate rule id" in e.error for e in errors)


def test_builtin_rules_all_valid_and_curated():
    rules, errors = load_secret_rules([builtin_secret_rules_directory()])
    assert errors == []
    assert len(rules) >= 40
    ids = {r.id for r in rules}
    for expected in (
        "aws-access-key-id", "github-token", "private-key-block",
        "stripe-live-key", "generic-api-key-assignment", "jwt-token",
    ):
        assert expected in ids
    # Every rule must carry a description and references for honest findings.
    for rule in rules:
        assert rule.description
        assert rule.references
