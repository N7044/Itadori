"""Fingerprint check + curated dataset layer integration tests."""

from pathlib import Path

from challenger.checks.base import CheckContext
from challenger.checks.fingerprint_tech import FingerprintTechCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, FingerprintTechConfig, ScopeConfig
from challenger.net.transport import NetworkResponse, Target


def _ctx(resp, **fp_kwargs) -> CheckContext:
    return CheckContext(
        run_id="run-fp-ds",
        target=Target("https", "lab.test", 443),
        response=resp,
        config=AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(allowed_hosts=["lab.test"]),
            checks=ChecksConfig(fingerprint_tech=FingerprintTechConfig(**fp_kwargs)),
        ),
    )


def _resp(headers=None, body=b"<html>OK</html>"):
    return NetworkResponse(
        status_code=200, headers=headers or [], body=body, final_url="https://lab.test/"
    )


def test_wordpress_detected_with_php_implied():
    body = (
        b'<html><head><meta name="generator" content="WordPress 6.5" /></head>'
        b'<body><link href="/wp-content/themes/x/style.css">'
        b'<script src="/wp-includes/js/jquery.js"></script></body></html>'
    )
    res = FingerprintTechCheck().run(_ctx(_resp(body=body)))
    assert res.findings == []
    obs = res.observations[0]
    techs = obs.evidence["detected_technologies"]
    assert any("WordPress" in t for t in techs)
    assert "PHP" in techs  # via implies-expansion from the WordPress match
    categories = obs.evidence["categories"]
    assert any("implied by" in label for label in categories.get("language", []))
    assert "wordpress" in obs.evidence["dataset_matches"]
    assert obs.evidence["dataset_entries_loaded"] >= 100
    assert obs.evidence["dataset_load_errors"] == 0


def test_cloudflare_header_signal():
    res = FingerprintTechCheck().run(_ctx(_resp(headers=[("cf-ray", "8abc-FRA")])))
    obs = res.observations[0]
    assert "cloudflare" in obs.evidence["dataset_matches"]
    assert any("Cloudflare" in t for t in obs.evidence["detected_technologies"])


def test_cookie_name_signal_detects_framework():
    res = FingerprintTechCheck().run(
        _ctx(_resp(headers=[("Set-Cookie", "laravel_session=abc; HttpOnly")]))
    )
    obs = res.observations[0]
    assert "laravel" in obs.evidence["dataset_matches"]


def test_script_src_signal_detects_library():
    body = b'<html><head><script src="/static/jquery-3.7.1.min.js"></script></head></html>'
    res = FingerprintTechCheck().run(_ctx(_resp(body=body)))
    obs = res.observations[0]
    assert "jquery" in obs.evidence["dataset_matches"]


def test_dataset_layer_disabled_falls_back_to_heuristics_only():
    body = b'<html><head><meta name="generator" content="WordPress 6.5" /></head></html>'
    res = FingerprintTechCheck().run(_ctx(_resp(body=body), use_builtin_dataset=False))
    obs = res.observations[0]
    assert obs.evidence["dataset_entries_loaded"] == 0
    assert obs.evidence["dataset_matches"] == {}
    # The hardcoded heuristic layer still works.
    assert any("WordPress" in t for t in obs.evidence["detected_technologies"])


def test_custom_dataset_path_merges(tmp_path: Path):
    (tmp_path / "custom.yaml").write_text(
        """
technologies:
  - name: Acme Commerce
    slug: acme-commerce
    category: ecommerce
    headers: {x-acme-shop: "^[0-9]+$"}
""",
        encoding="utf-8",
    )
    res = FingerprintTechCheck().run(
        _ctx(
            _resp(headers=[("X-Acme-Shop", "1234")]),
            use_builtin_dataset=False,
            dataset_paths=[str(tmp_path)],
        )
    )
    obs = res.observations[0]
    assert "acme-commerce" in obs.evidence["dataset_matches"]
    assert any("Acme Commerce" in t for t in obs.evidence["detected_technologies"])
