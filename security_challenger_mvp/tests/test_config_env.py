import os
from pathlib import Path
import pytest
import yaml

from challenger.config import load_config, resolve_env_vars


def test_env_var_substitution(monkeypatch):
    monkeypatch.setenv("TEST_ALLOWED_HOST", "secret.lab.test")
    raw_yaml = "scope:\n  allowed_hosts: ['${ENV:TEST_ALLOWED_HOST}']\n"
    resolved = resolve_env_vars(raw_yaml)
    assert "secret.lab.test" in resolved
    assert "${ENV:" not in resolved


def test_env_var_default_used(monkeypatch):
    monkeypatch.delenv("NON_EXISTENT_VAR", raising=False)
    raw_yaml = "targets:\n  - 'https://${ENV:NON_EXISTENT_VAR:-default.lab.test}/'\n"
    resolved = resolve_env_vars(raw_yaml)
    assert "https://default.lab.test/" in resolved
    assert "${ENV:" not in resolved


def test_env_var_default_overridden_when_set(monkeypatch):
    monkeypatch.setenv("MY_VAR", "actual.lab.test")
    raw_yaml = "target: '${ENV:MY_VAR:-fallback.lab.test}'"
    resolved = resolve_env_vars(raw_yaml)
    assert "actual.lab.test" in resolved
    assert "fallback" not in resolved


def test_env_var_missing_without_default_raises(monkeypatch):
    monkeypatch.delenv("MISSING_SECRET_KEY", raising=False)
    raw_yaml = "api_key: '${ENV:MISSING_SECRET_KEY}'"
    with pytest.raises(ValueError, match="Environment variable 'MISSING_SECRET_KEY' referenced in configuration is not set"):
        resolve_env_vars(raw_yaml)


def test_load_config_with_env_vars(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SCAN_TARGET_HOST", "lab.test")
    cfg_data = """
authorization:
  acknowledged: true
scope:
  allowed_hosts:
    - "${ENV:SCAN_TARGET_HOST}"
targets:
  - "https://${ENV:SCAN_TARGET_HOST}/"
limits:
  timeout_seconds: 5.0
"""
    cfg_file = tmp_path / "env_config.yaml"
    cfg_file.write_text(cfg_data, encoding="utf-8")

    loaded = load_config(cfg_file)
    assert loaded.scope.allowed_hosts == ["lab.test"]
    assert loaded.targets == ["https://lab.test/"]
