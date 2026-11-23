from pathlib import Path
import pytest
import socket
import ssl

from challenger.checks.base import CheckContext
from challenger.checks.xss_reflected import XSSReflectedCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
    XSSCheckConfig,
)
from challenger.fingerprint import fingerprint
from challenger.models import Confidence, FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("pki_xss")
    return PKIFixture(tmp_path)


@pytest.fixture
def ssl_context_factory(pki: PKIFixture):
    def _create():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return _create


def make_config(port: int, enabled: bool = True, acknowledged: bool = True, params: list[str] | None = None) -> AppConfig:
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=acknowledged),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        limits=LimitsConfig(timeout_seconds=5.0),
        checks=ChecksConfig(
            xss=XSSCheckConfig(enabled=enabled, parameters=params or []),
        ),
    )


def test_xss_disabled_by_default():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["lab.test"]),
    )
    assert config.checks.xss.enabled is False
    check = XSSReflectedCheck()
    ctx = CheckContext(
        run_id="run-1",
        target=Target("https", "lab.test", 443, "/search", "q=test"),
        response=None,
        config=config,
    )
    res = check.run(ctx)
    assert len(res.findings) == 0
    assert len(res.observations) == 0


def test_xss_requires_authorization_acknowledgment():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=False),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["lab.test"]),
        checks=ChecksConfig(xss=XSSCheckConfig(enabled=True)),
    )
    check = XSSReflectedCheck()
    ctx = CheckContext(
        run_id="run-1",
        target=Target("https", "lab.test", 443, "/search", "q=test"),
        response=None,
        config=config,
    )
    res = check.run(ctx)
    assert len(res.findings) == 1
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "authorization_required"


def test_xss_html_context_confirmed(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, xss_mode="reflective", xss_param="q")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/search", "q=sample")
        check = XSSReflectedCheck()
        ctx = CheckContext(
            run_id="run-xss-html",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.medium
        assert f.confidence == Confidence.high
        assert f.rule_id == "xss_reflected"
        assert f.reason_code == "xss_marker_reflected"
        assert "HTML body context" in f.rationale
        assert "Script execution is not tested; this finding shows unescaped reflection only." in f.rationale

        # Evidence hygiene: max 200 chars snippet, no response bodies
        assert len(res.observations) == 1
        obs = res.observations[0]
        assert obs.evidence["parameter"] == "q"
        assert obs.evidence["context"] == "html"
        assert len(obs.evidence["surrounding_snippet"]) <= 200
        assert "Search results for:" in obs.evidence["surrounding_snippet"]
    finally:
        server.close()


def test_xss_script_context_high_severity(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, xss_mode="script_reflective", xss_param="q")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/search", "q=sample")
        check = XSSReflectedCheck()
        ctx = CheckContext(
            run_id="run-xss-script",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.high
        assert f.confidence == Confidence.high
        assert "script context" in f.rationale
        assert res.observations[0].evidence["context"] == "script"
    finally:
        server.close()


def test_xss_attribute_context_medium_severity(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, xss_mode="attribute_reflective", xss_param="q")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/search", "q=sample")
        check = XSSReflectedCheck()
        ctx = CheckContext(
            run_id="run-xss-attr",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.confirmed
        assert f.severity == Severity.medium
        assert "attribute/tag context" in f.rationale
        assert res.observations[0].evidence["context"] == "attribute"
    finally:
        server.close()


def test_xss_escaped_marker_rejected(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, xss_mode="safe", xss_param="q")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/search", "q=sample")
        check = XSSReflectedCheck()
        ctx = CheckContext(
            run_id="run-xss-safe",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.rejected
        assert f.severity is None
        assert f.reason_code == "xss_marker_escaped"
        assert res.observations[0].evidence["escaped"] is True
    finally:
        server.close()


def test_xss_unreflected_marker_rejected(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, xss_mode="unreflected", xss_param="q")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/search", "q=sample")
        check = XSSReflectedCheck()
        ctx = CheckContext(
            run_id="run-xss-unreflected",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.rejected
        assert f.severity is None
        assert f.reason_code == "xss_marker_not_reflected"
    finally:
        server.close()


def test_xss_fingerprint_stability(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, xss_mode="reflective", xss_param="q")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/search", "q=sample")
        check = XSSReflectedCheck()

        ctx1 = CheckContext(run_id="run-1", target=target, response=None, config=config, transport=transport)
        ctx2 = CheckContext(run_id="run-2", target=target, response=None, config=config, transport=transport)

        res1 = check.run(ctx1)
        res2 = check.run(ctx2)

        fp1 = fingerprint(res1.findings[0])
        fp2 = fingerprint(res2.findings[0])
        assert fp1 == fp2, "Fingerprint must be stable across separate runs for identical issue"

        # Different parameter -> different fingerprint
        config_other = make_config(server.port, enabled=True, params=["other"])
        ctx_other = CheckContext(
            run_id="run-3",
            target=Target("https", "lab.test", server.port, "/search", "other=sample"),
            response=None,
            config=config_other,
            transport=transport,
        )
        res_other = check.run(ctx_other)
        fp_other = fingerprint(res_other.findings[0])
        assert fp1 != fp_other, "Different parameter name must produce distinct fingerprint"
    finally:
        server.close()


def test_xss_json_content_type_rejected_non_html(pki, ssl_context_factory):
    """Honesty rule: Markers reflected in application/json must be rejected, never confirmed."""
    cert, key = pki.cert_files["valid"]
    # Server reflects parameter inside JSON response with Content-Type: application/json
    server = ThreadedTLSServer(
        cert,
        key,
        xss_mode="reflective",
        xss_param="q",
        response_headers=[("Content-Type", "application/json; charset=utf-8")],
    )
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/api/search", "q=sample")
        check = XSSReflectedCheck()
        ctx = CheckContext(
            run_id="run-xss-json",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.rejected
        assert f.severity is None
        assert f.reason_code == "non_html_content_type"
        assert "not an executable HTML context" in f.rationale
        assert "Script execution is not tested; this finding shows unescaped reflection only." in f.rationale
    finally:
        server.close()


def test_xss_wording_and_disclaimer():
    """Honesty rule: Taxonomy rule and SARIF driver display name use 'Reflected HTML injection'."""
    from challenger.taxonomy import get_rule_definition
    rule = get_rule_definition("xss_reflected")
    assert rule is not None
    assert rule.name == "Reflected HTML injection (marker reflection)"
    assert rule.display_name == "Reflected HTML injection (marker reflection)"
    assert "Script execution is not tested; this finding shows unescaped reflection only." in rule.short_description

