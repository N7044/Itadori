from pathlib import Path
import pytest
from typer.testing import CliRunner
import yaml

from challenger.cli import app
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ScopeConfig,
    apply_profile,
    load_config,
)

runner = CliRunner()


def make_base_config() -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        targets=["https://lab.test/"],
    )


def test_apply_profile_quick():
    cfg = make_base_config()
    quick_cfg = apply_profile(cfg, "quick")
    assert quick_cfg.checks.headers.enabled is True
    assert quick_cfg.checks.cookies.enabled is True
    assert quick_cfg.checks.cors.enabled is False
    assert quick_cfg.checks.tls_certificate.enabled is False
    assert quick_cfg.checks.open_redirect.enabled is False
    assert quick_cfg.checks.ssrf.enabled is False
    assert quick_cfg.checks.xss.enabled is False
    assert quick_cfg.checks.sqli.enabled is False
    assert quick_cfg.profile == "quick"


def test_apply_profile_balanced():
    cfg = make_base_config()
    bal_cfg = apply_profile(cfg, "balanced")
    assert bal_cfg.checks.headers.enabled is True
    assert bal_cfg.checks.cookies.enabled is True
    assert bal_cfg.checks.cors.enabled is True
    assert bal_cfg.checks.tls_certificate.enabled is True
    assert bal_cfg.checks.open_redirect.enabled is True
    assert bal_cfg.checks.ssrf.enabled is False
    assert bal_cfg.checks.xss.enabled is False
    assert bal_cfg.checks.sqli.enabled is False
    assert bal_cfg.profile == "balanced"


def test_apply_profile_deep():
    cfg = make_base_config()
    deep_cfg = apply_profile(cfg, "deep")
    assert deep_cfg.checks.headers.enabled is True
    assert deep_cfg.checks.cookies.enabled is True
    assert deep_cfg.checks.cors.enabled is True
    assert deep_cfg.checks.tls_certificate.enabled is True
    assert deep_cfg.checks.open_redirect.enabled is True
    assert deep_cfg.checks.ssrf.enabled is True
    assert deep_cfg.checks.xss.enabled is True
    assert deep_cfg.checks.sqli.enabled is True
    assert deep_cfg.profile == "deep"


def test_apply_profile_invalid():
    cfg = make_base_config()
    with pytest.raises(ValueError, match="Unknown scan profile"):
        apply_profile(cfg, "nonexistent")


def test_config_yaml_profile_preset(tmp_path: Path):
    cfg_data = {
        "authorization": {"acknowledged": True},
        "scope": {"allowed_hosts": ["lab.test"]},
        "targets": ["https://lab.test/"],
        "profile": "quick",
    }
    p = tmp_path / "config_profile.yaml"
    p.write_text(yaml.dump(cfg_data), encoding="utf-8")
    loaded = load_config(p)

    assert loaded.profile == "quick"
    assert loaded.checks.headers.enabled is True
    assert loaded.checks.cookies.enabled is True
    assert loaded.checks.cors.enabled is False
    assert loaded.checks.tls_certificate.enabled is False


def test_cli_profile_flag_invalid(tmp_path: Path):
    cfg_data = {
        "authorization": {"acknowledged": True},
        "scope": {"allowed_hosts": ["lab.test"]},
        "targets": ["https://lab.test/"],
    }
    p = tmp_path / "test.yaml"
    p.write_text(yaml.dump(cfg_data), encoding="utf-8")
    res = runner.invoke(app, ["scan", str(p), "--profile", "bogus"])
    assert res.exit_code == 2
    assert "Profile error" in res.output or "Unknown scan profile" in res.output
