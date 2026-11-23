from challenger.checks.base import CheckContext
from challenger.checks.js_dependency_scan import JSDependencyScanCheck
from challenger.config import AppConfig, ChecksConfig, JSDependencyScanConfig, ScopeConfig
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target


def _make_context(html_body: bytes) -> CheckContext:
    cfg = AppConfig(
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(js_dependency_scan=JSDependencyScanConfig(enabled=True)),
        targets=["https://lab.test/"],
    )
    resp = NetworkResponse(
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=html_body,
        final_url="https://lab.test/",
    )
    return CheckContext(
        run_id="test-js-deps",
        target=Target("https", "lab.test", 443),
        response=resp,
        config=cfg,
    )


def test_js_dependency_vulnerable_jquery_confirmed():
    html = b'<html><head><script src="/assets/jquery-3.4.1.min.js"></script></head><body>App</body></html>'
    ctx = _make_context(html)
    res = JSDependencyScanCheck().run(ctx)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.confirmed
    assert f.severity.value == "medium"
    assert "CVE-2020-11022" in f.rationale or "CVE-2020-11022" in f.references
    assert f.rule_id == "vulnerable_js_library"


def test_js_dependency_safe_jquery_rejected():
    html = b'<html><head><script src="/assets/jquery-3.6.0.min.js"></script></head><body>App</body></html>'
    ctx = _make_context(html)
    res = JSDependencyScanCheck().run(ctx)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.severity is None
    assert f.reason_code == "library_version_safe"


def test_js_dependency_no_scripts_rejected():
    html = b'<html><body><h1>Hello World</h1></body></html>'
    ctx = _make_context(html)
    res = JSDependencyScanCheck().run(ctx)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.reason_code == "no_vulnerable_libraries_detected"
