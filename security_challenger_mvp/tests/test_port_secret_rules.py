"""Converter tests: research TOML ruleset -> native secrets YAML schema."""

import importlib.util
from pathlib import Path

import pytest

from challenger.secrets.model import load_secret_rules

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "port_secret_rules.py"
_spec = importlib.util.spec_from_file_location("port_secret_rules", _SCRIPT)
port = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(port)


def test_fix_regex_hoists_mid_pattern_global_flags():
    fixed, fixes = port.fix_regex(r"acme_(?i)[a-z0-9]{32}")
    assert fixed.startswith("(?i)")
    assert "(?i)" not in fixed[4:]
    assert "hoisted-global-flags-i" in fixes
    import re
    assert re.search(fixed, "ACME_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456")


def test_fix_regex_rewrites_z_anchor():
    fixed, fixes = port.fix_regex(r"token-[a-z]+\z")
    assert fixed.endswith(r"\Z")
    assert "anchor-z-to-Z" in fixes


def test_fix_regex_translates_posix_classes():
    fixed, fixes = port.fix_regex(r"\b(pat[[:alnum:]]{14}\.[a-f0-9]{64})\b")
    assert "[[:alnum:]]" not in fixed
    assert "[A-Za-z0-9]{14}" in fixed
    assert any(f.startswith("posix-class-") for f in fixes)
    import re
    assert re.search(fixed, "pat" + "a1" * 7 + "." + "a" * 64)


def test_convert_rule_maps_fields_and_coerces_entropy():
    raw = {
        "id": "acme-api-token",
        "description": "Acme token",
        "regex": r"\b(acme_[A-Za-z0-9]{32})\b",
        "secretGroup": 1,
        "entropy": "3.5",
        "keywords": ["acme_"],
        "tags": ["acme"],
    }
    rule, reason, _ = port.convert_rule(raw)
    assert reason is None
    assert rule["id"] == "acme-api-token"
    assert rule["secret_group"] == 1
    assert rule["entropy_floor"] == 3.5 and isinstance(rule["entropy_floor"], float)
    assert rule["severity"] == "high"
    assert rule["keywords"] == ["acme_"]


def test_convert_rule_skips_core_duplicates():
    raw = {"id": "github-pat", "description": "dup", "regex": "ghp_[A-Za-z0-9]{36}", "keywords": ["ghp_"]}
    rule, reason, _ = port.convert_rule(raw)
    assert rule is None and reason == "duplicates curated core rule"


def test_convert_rule_skips_path_only_rules():
    raw = {"id": "some-file", "description": "path only", "keywords": ["x"], "path": "\\.p12$"}
    rule, reason, _ = port.convert_rule(raw)
    assert rule is None and "no content regex" in reason


def test_convert_rule_maps_path_and_allowlists():
    raw = {
        "id": "acme-config-secret",
        "description": "d",
        "regex": "secret=[A-Za-z0-9]{20}",
        "keywords": ["secret"],
        "path": "\\.acme-config$",
        "allowlists": [{"regexes": [".+EXAMPLE$"], "stopwords": ["dummy"], "paths": ["fixtures"]}],
    }
    rule, reason, _ = port.convert_rule(raw)
    assert reason is None
    assert rule["include_paths"] == ["\\.acme-config$"]
    assert rule["allowlist"]["regexes"] == [".+EXAMPLE$"]
    assert rule["allowlist"]["stopwords"] == ["dummy"]
    assert rule["allowlist"]["paths"] == ["fixtures"]


def test_convert_rule_skips_unfixable_regex():
    raw = {"id": "broken", "description": "d", "regex": "([unclosed", "keywords": ["x"]}
    rule, reason, _ = port.convert_rule(raw)
    assert rule is None and "schema validation failed" in reason


def test_severity_heuristic():
    assert port.severity_for("microsoft-teams-webhook") == "medium"
    assert port.severity_for("discord-client-id") == "low"
    assert port.severity_for("vault-service-token") == "high"


def test_end_to_end_toml_to_loadable_yaml(tmp_path, monkeypatch):
    toml_text = """
[[rules]]
id = "acme-api-token"
description = "Acme token"
regex = '''acme_(?i)[a-z0-9]{32}\\z'''
entropy = "3.5"
keywords = ["acme_"]

[[rules]]
id = "github-pat"
description = "dup"
regex = "ghp_[A-Za-z0-9]{36}"
keywords = ["ghp_"]

[[rules]]
id = "path-only-rule"
description = "no regex"
keywords = ["x"]
"""
    src = tmp_path / "in.toml"
    dst = tmp_path / "out.yaml"
    src.write_text(toml_text, encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["port_secret_rules.py", str(src), str(dst)])
    assert port.main() == 0

    rules, errors = load_secret_rules([dst])
    assert errors == []
    assert [r.id for r in rules] == ["acme-api-token"]
    rule = rules[0]
    assert rule.entropy_floor == 3.5
    import re
    assert rule.regex.startswith("(?i)") and rule.regex.endswith(r"\Z")
    assert re.search(rule.regex, "ACME_" + "a1" * 16)
