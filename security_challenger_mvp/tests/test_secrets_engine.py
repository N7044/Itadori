"""Secrets engine tests: verification pipeline, redaction, evidence honesty."""

from pathlib import Path
import hashlib
import ssl
import tempfile

import pytest

from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    ScopeConfig,
    SecretsConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target
from challenger.secrets.engine import SecretsScanCheck
from challenger.secrets.entropy import shannon_entropy
from challenger.secrets.model import SecretRuleLoadError, parse_secret_rules
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer

AWS_RULE = """
id: aws-access-key-id
description: AWS access key ID exposed
severity: high
regex: '\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b'
secret_group: 1
references: [CWE-798]
"""

FAKE_AWS_KEY = "AKIA" + "X7Q2M9RZ4BCD8WYP"


def _cfg(**kwargs) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(secrets=SecretsConfig(enabled=True, **kwargs)),
        targets=["https://lab.test/"],
    )


def _ctx(cfg: AppConfig, body: bytes, path: str = "/app.js") -> CheckContext:
    resp = NetworkResponse(status_code=200, headers=[], body=body, final_url="https://lab.test/")
    return CheckContext(
        run_id="test-secrets",
        target=Target("https", "lab.test", 443, path),
        response=resp,
        config=cfg,
        transport=None,
    )


def _run(rules_yaml, body: bytes, path: str = "/app.js", **cfg_kwargs):
    rules = [r for y in ([rules_yaml] if isinstance(rules_yaml, str) else rules_yaml)
             for r in parse_secret_rules(y)]
    return SecretsScanCheck(rules=rules).run(_ctx(_cfg(**cfg_kwargs), body, path))


def test_entropy_basics():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0
    assert shannon_entropy(FAKE_AWS_KEY) > 3.0


def test_confirmed_with_redacted_evidence_only():
    res = _run(AWS_RULE, f'key = "{FAKE_AWS_KEY}"\n'.encode())
    finding = next(f for f in res.findings if f.rule_id == "aws-access-key-id")
    assert finding.status == FindingStatus.confirmed
    assert finding.severity.value == "high"
    assert finding.kill_chain_phase.value == "reconnaissance"

    obs = next(o for o in res.observations if o.kind == "secret_match")
    match = obs.evidence["matches"][0]
    assert match["preview"].startswith("AKIA")
    assert match["sha256"] == hashlib.sha256(FAKE_AWS_KEY.encode()).hexdigest()
    assert match["length"] == len(FAKE_AWS_KEY)
    # Raw secret must appear NOWHERE in evidence
    import json
    assert FAKE_AWS_KEY not in json.dumps(obs.evidence)
    assert "_raw" not in match
    assert "[REDACTED]" in match["line_redacted"]


def test_cross_secret_line_masking():
    gh = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    gh_rule = """
id: github-token
description: GitHub token exposed
severity: critical
regex: '\\b(ghp_[A-Za-z0-9]{36,})\\b'
secret_group: 1
references: [CWE-798]
"""
    body = f'aws="{FAKE_AWS_KEY}" gh="{gh}"\n'.encode()
    res = _run([AWS_RULE, gh_rule], body)
    import json
    blob = json.dumps([o.evidence for o in res.observations])
    assert FAKE_AWS_KEY not in blob
    assert gh not in blob
    assert sum(1 for f in res.findings if f.status == FindingStatus.confirmed) == 2


def test_keyword_prefilter_skips_regex():
    rule_with_keywords = AWS_RULE + "keywords: [zzznomatch]\n"
    res = _run(rule_with_keywords, f'key = "{FAKE_AWS_KEY}"\n'.encode())
    summary = next(o for o in res.observations if o.kind == "secrets_scan_summary")
    assert summary.evidence["rules_evaluated"] == 0
    assert not any(f.rule_id == "aws-access-key-id" for f in res.findings)


def test_entropy_floor_rejects_low_entropy_candidate():
    rule = """
id: generic-key
description: generic key
severity: medium
regex: 'api_key = "([a-z0-9]{16})"'
secret_group: 1
entropy_floor: 3.5
keywords: [api_key]
references: [CWE-798]
"""
    res = _run(rule, b'api_key = "aaaabbbbccccdddd"\n')  # entropy ~2.0 < floor
    assert not any(f.status == FindingStatus.confirmed for f in res.findings)
    rejected = next(f for f in res.findings if f.status == FindingStatus.rejected)
    assert rejected.reason_code == "no_secret_found"


def test_placeholder_values_filtered():
    rule = """
id: generic-key
description: generic key
severity: medium
regex: 'api_key = "([^"]{8,})"'
secret_group: 1
keywords: [api_key]
references: [CWE-798]
"""
    res = _run(rule, b'api_key = "your_api_key_here"\napi_key = "${API_KEY}"\n')
    assert not any(f.status == FindingStatus.confirmed for f in res.findings)


def test_stopword_allowlist():
    rule = """
id: generic-key
description: generic key
severity: medium
regex: 'token = "([^"]{16})"'
secret_group: 1
keywords: [token]
references: [CWE-798]
allowlist:
  stopwords: ["example"]
"""
    res = _run(rule, b'token = "exampletoken42"\n')
    assert not any(f.status == FindingStatus.confirmed for f in res.findings)


def test_path_allowlist():
    rule = AWS_RULE + "allowlist:\n  paths: ['fixtures']\n"
    res = _run(rule, f'key = "{FAKE_AWS_KEY}"\n'.encode(), path="/fixtures/demo.js")
    assert not any(f.rule_id == "aws-access-key-id" for f in res.findings)


def test_duplicate_secret_deduped_by_fingerprint():
    body = f'"{FAKE_AWS_KEY}"\n"{FAKE_AWS_KEY}"\n'.encode()
    res = _run(AWS_RULE, body)
    obs = next(o for o in res.observations if o.kind == "secret_match")
    assert obs.evidence["match_count"] == 1


def test_rejected_finding_when_clean():
    res = _run(AWS_RULE, b"const x = 1;\n")
    rejected = next(f for f in res.findings if f.status == FindingStatus.rejected)
    assert rejected.rule_id == "secrets_scan_clean"
    assert rejected.severity is None


def test_no_response_means_no_work():
    cfg = _cfg()
    ctx = CheckContext(
        run_id="t",
        target=Target("https", "lab.test", 443),
        response=None,
        config=cfg,
        transport=None,
    )
    res = SecretsScanCheck(rules=parse_secret_rules(AWS_RULE)).run(ctx)
    assert res.findings == [] and res.observations == []


def test_disabled_config_returns_empty():
    cfg = _cfg()
    cfg = cfg.model_copy(
        update={"checks": cfg.checks.model_copy(update={"secrets": SecretsConfig(enabled=False)})}
    )
    ctx = _ctx(cfg, f'"{FAKE_AWS_KEY}"'.encode())
    res = SecretsScanCheck(rules=parse_secret_rules(AWS_RULE)).run(ctx)
    assert res.findings == [] and res.observations == []


def test_load_errors_become_error_findings():
    errors = [SecretRuleLoadError(path="bad.yaml", error="nope")]
    res = SecretsScanCheck(rules=[], load_errors=errors).run(_ctx(_cfg(), b"x"))
    assert res.findings[0].reason_code == "rule_load_error"
    assert res.findings[0].status == FindingStatus.error


def test_strict_mode_raises():
    errors = [SecretRuleLoadError(path="bad.yaml", error="nope")]
    with pytest.raises(ValueError, match="strict mode"):
        SecretsScanCheck(rules=[], load_errors=errors).run(_ctx(_cfg(strict=True), b"x"))


def test_summary_observation_counts():
    res = _run(AWS_RULE, f'"{FAKE_AWS_KEY}"\n'.encode())
    summary = next(o for o in res.observations if o.kind == "secrets_scan_summary")
    assert summary.evidence["rules_loaded"] == 1
    assert summary.evidence["rules_evaluated"] == 1
    assert summary.evidence["rules_matched"] == 1


def test_builtin_rules_fire_on_synthetic_leak():
    body = (
        f'aws = "{FAKE_AWS_KEY}"\n'
        'uri = "postgres://admin:s3cr3tpass@db.internal:5432/prod"\n'
        '-----BEGIN PRIVATE KEY-----\n'
    ).encode()
    res = SecretsScanCheck().run(_ctx(_cfg(), body))  # loads builtin ruleset
    confirmed = {f.rule_id for f in res.findings if f.status == FindingStatus.confirmed}
    assert "aws-access-key-id" in confirmed
    assert "postgres-connection-uri" in confirmed
    assert "private-key-block" in confirmed


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def test_secrets_end_to_end_over_tls(pki):
    """Full path: real PinnedTransport + TLS fixture serving a leaking JS bundle."""

    leak = f'var cfg = {{ key: "{FAKE_AWS_KEY}" }};\n'.encode()

    def router(method, path):
        if path == "/app.js":
            return 200, [("Content-Type", "application/javascript")], leak
        return 200, [("Content-Type", "text/html")], b"<html>clean</html>"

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
            checks=ChecksConfig(secrets=SecretsConfig(enabled=True)),
            targets=[f"https://lab.test:{srv.port}/app.js"],
        )
        transport = PinnedTransport(
            cfg,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
        )
        resp = transport.request("GET", Target("https", "lab.test", srv.port, "/app.js"))
        ctx = CheckContext(
            run_id="test-secrets-tls",
            target=Target("https", "lab.test", srv.port, "/app.js"),
            response=resp,
            config=cfg,
            transport=transport,
        )
        res = SecretsScanCheck().run(ctx)
        finding = next(f for f in res.findings if f.rule_id == "aws-access-key-id")
        assert finding.status == FindingStatus.confirmed
        import json
        assert FAKE_AWS_KEY not in json.dumps([o.evidence for o in res.observations])
    finally:
        srv.close()


def test_allowlist_regex_rejects_matching_candidate_only():
    rule = """
id: example-token
description: token with candidate allowlist
severity: medium
regex: 'token = "([^"]{16})"'
secret_group: 1
keywords: [token]
allowlist:
  regexes: ['.+EXAMPLE$']
"""
    body = b'token = "abcd1234EXAMPLEXX"\ntoken = "k7Qm2Xp9Rw4Tz8Lb"\n'
    res = _run(rule, body)
    obs = next((o for o in res.observations if o.kind == "secret_match"), None)
    assert obs is not None
    assert obs.evidence["match_count"] == 1  # EXAMPLE-suffixed candidate rejected


def test_include_paths_gate_rule_evaluation():
    rule = """
id: npmrc-auth-token
description: npmrc auth token
severity: high
regex: '_authToken=([A-Za-z0-9]{36})'
secret_group: 1
keywords: [_authtoken]
include_paths: ['\\.npmrc$']
"""
    token = "Ab3dEf6gH9jK2mN4pQ6rS8tU0vW2xY5z7B9d"
    assert len(token) == 36
    body = f"_authToken={token}\n".encode()

    # Gated path: rule evaluates and confirms.
    res_hit = _run(rule, body, path="/.npmrc")
    assert any(f.rule_id == "npmrc-auth-token" for f in res_hit.findings)

    # Other paths: rule never evaluates (not even counted).
    res_miss = _run(rule, body, path="/app.js")
    assert not any(f.rule_id == "npmrc-auth-token" for f in res_miss.findings)
    summary = next(o for o in res_miss.observations if o.kind == "secrets_scan_summary")
    assert summary.evidence["rules_evaluated"] == 0


def test_basic_auth_in_url_ignores_escaped_json_ld():
    """Regression (run-a7ec8e120a9c): the dicompute.ai homepage embeds escaped
    schema.org JSON-LD inside the Next.js RSC payload. Structural characters
    (\\ " , @type) matched the old scheme://user:pass@host regex, producing a
    HIGH false positive (sha256 2ab61228...). The tightened rule must not fire."""
    from challenger.secrets.model import builtin_secret_rules_directory, load_secret_rules

    rules, errors = load_secret_rules([builtin_secret_rules_directory()])
    assert errors == []
    jsonld = (
        '\\"@context\\":\\"https://schema.org\\",\\"@type\\":\\"WebSite\\",'
        '\\"name\\":\\"DiCompute\\",\\"url\\":\\"https://dicompute.ai\\",'
        '\\"potentialAction\\":{\\"@type\\":\\"SearchAction\\",\\"target\\":{'
        '\\"@type\\":\\"EntryPoint\\",'
        '\\"urlTemplate\\":\\"https://dicompute.ai/?q={search_term_string}\\"}}'
    )
    res = SecretsScanCheck(rules=rules).run(_ctx(_cfg(), jsonld.encode(), path="/"))
    assert not any(f.rule_id == "basic-auth-in-url" for f in res.findings)


def test_basic_auth_in_url_still_detects_real_credentials():
    from challenger.secrets.model import builtin_secret_rules_directory, load_secret_rules

    rules, errors = load_secret_rules([builtin_secret_rules_directory()])
    assert errors == []
    body = b'redirect = "https://deploy-bot:Xk9m2Qz7vLwR4tY8@ci.internal:8443/hooks"\n'
    res = SecretsScanCheck(rules=rules).run(_ctx(_cfg(), body, path="/config.js"))
    assert any(
        f.rule_id == "basic-auth-in-url" and f.status == FindingStatus.confirmed
        for f in res.findings
    )


def test_extended_ruleset_loads_clean_and_detects():
    from challenger.secrets.model import builtin_secret_rules_directory, load_secret_rules

    rules, errors = load_secret_rules([builtin_secret_rules_directory()])
    assert errors == []
    assert len(rules) >= 230  # 41 curated core + ~191 ported extended
    body = (
        # concatenated so secret scanners don't match a literal token in source
        ("shpca_" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" + "\n")
        + ("glcbt-" + "1_aB3dEf7gH9jK2mN4pQ6r" + "\n")
    ).encode()
    res = SecretsScanCheck(rules=rules).run(_ctx(_cfg(), body))
    confirmed = {f.rule_id for f in res.findings if f.status == FindingStatus.confirmed}
    assert "shopify-custom-access-token" in confirmed
    assert "gitlab-cicd-job-token" in confirmed
