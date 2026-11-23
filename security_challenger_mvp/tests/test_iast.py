"""Tests for the IAST middleware (gray-box agent) and correlation check."""
import io
import json
import urllib.parse

from challenger.checks.base import CheckContext
from challenger.checks.iast_correlation import IASTCorrelationCheck
from challenger.config import AppConfig
from challenger.iast.middleware import ChallengerIASTMiddleware
from challenger.models import FindingStatus
from challenger.net.transport import NetworkResponse, Target

API_KEY = "test-key-123"


# ---------------------------------------------------------------------------
# Test WSGI apps
# ---------------------------------------------------------------------------

def vulnerable_app(environ, start_response):
    """App that eval()s the q parameter — tainted flow into a watched sink."""
    params = urllib.parse.parse_qs(environ.get("QUERY_STRING", ""))
    value = params.get("q", [""])[0]
    try:
        eval(value)  # noqa: S307 - intentionally vulnerable lab app
    except Exception:
        pass
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]


def safe_app(environ, start_response):
    """App that reads q but never touches a watched sink."""
    params = urllib.parse.parse_qs(environ.get("QUERY_STRING", ""))
    _ = params.get("q", [""])[0]
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]


def _wsgi_call(app, path, query=""):
    environ = {
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "REQUEST_METHOD": "GET",
        "CONTENT_LENGTH": "0",
        "wsgi.input": io.BytesIO(b""),
    }
    captured = {}

    def start_response(status, headers):
        captured["status"] = status
        captured["headers"] = headers

    body = b"".join(app(environ, start_response))
    return captured["status"], dict(captured["headers"]), body


# ---------------------------------------------------------------------------
# Middleware unit tests
# ---------------------------------------------------------------------------

def test_middleware_records_canary_reaching_eval():
    app = ChallengerIASTMiddleware(vulnerable_app, api_key=API_KEY)
    status, _, _ = _wsgi_call(app, "/", "q=challenger-iast-abc12345")
    assert status.startswith("200")

    _, _, body = _wsgi_call(app, "/.challenger-iast",
                            f"key={API_KEY}&token=challenger-iast-abc12345")
    payload = json.loads(body)
    assert payload["token_seen"] is True
    assert len(payload["hits"]) >= 1
    hit = payload["hits"][0]
    assert hit["sink"] == "builtins.eval"
    assert hit["file"].endswith("test_iast.py")
    assert hit["line"] > 0


def test_middleware_agent_requires_key():
    app = ChallengerIASTMiddleware(vulnerable_app, api_key=API_KEY)
    status, _, _ = _wsgi_call(app, "/.challenger-iast", "key=wrong")
    assert status.startswith("403")


def test_middleware_no_canary_no_tracking():
    app = ChallengerIASTMiddleware(safe_app, api_key=API_KEY)
    _wsgi_call(app, "/", "q=hello")
    _, _, body = _wsgi_call(app, "/.challenger-iast", f"key={API_KEY}")
    payload = json.loads(body)
    assert payload["tokens_tracked"] == 0


def test_middleware_canary_without_sink_zero_hits():
    app = ChallengerIASTMiddleware(safe_app, api_key=API_KEY)
    _wsgi_call(app, "/", "q=challenger-iast-zzz999")
    _, _, body = _wsgi_call(app, "/.challenger-iast",
                            f"key={API_KEY}&token=challenger-iast-zzz999")
    payload = json.loads(body)
    assert payload["token_seen"] is True
    assert payload["hits"] == []


# ---------------------------------------------------------------------------
# Scanner check tests (in-process WSGI transport)
# ---------------------------------------------------------------------------

class WSGITransport:
    """Minimal TransportProtocol impl driving a WSGI app in-process."""

    def __init__(self, app):
        self.app = app
        self.resolver = None

    def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
        environ = {
            "PATH_INFO": target.path.split("?", 1)[0],
            "QUERY_STRING": target.path.split("?", 1)[1] if "?" in target.path else "",
            "REQUEST_METHOD": method,
            "CONTENT_LENGTH": str(len(body or b"")),
            "wsgi.input": io.BytesIO(body or b""),
        }
        captured = {}

        def start_response(status, hdrs):
            captured["status"] = status
            captured["headers"] = hdrs

        resp_body = b"".join(self.app(environ, start_response))
        return NetworkResponse(
            status_code=int(captured["status"].split()[0]),
            headers=list(captured["headers"]),
            body=resp_body,
            final_url=target.origin + target.path,
        )


def _ctx(app, monkeypatch, probe_paths=None):
    monkeypatch.setenv("CHALLENGER_IAST_KEY", API_KEY)
    cfg = {"enabled": True}
    if probe_paths:
        cfg["probe_paths"] = probe_paths
    config = AppConfig(
        authorization={"acknowledged": True},
        scope={
            "allowed_hosts": ["iast.test"],
            "allowed_schemes": ["https"],
            "allowed_ports_by_scheme": {"https": [443]},
        },
        lab={"enabled": True, "allow_loopback": True,
             "allowed_hosts": ["iast.test"],
             "allowed_ports_by_scheme": {"https": [443]}},
        targets=["https://iast.test:443/"],
        checks={"iast_correlation": cfg},
    )
    return CheckContext(
        run_id="run-iast-test",
        target=Target(scheme="https", hostname="iast.test", port=443, path="/"),
        response=None,
        config=config,
        transport=WSGITransport(app),
    )


def test_check_confirmed_when_canary_reaches_sink(monkeypatch):
    app = ChallengerIASTMiddleware(vulnerable_app, api_key=API_KEY)
    result = IASTCorrelationCheck().run(_ctx(app, monkeypatch))

    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert len(confirmed) == 1
    f = confirmed[0]
    assert f.rule_id == "iast_sink_reached"
    assert "builtins.eval" in f.rationale
    assert f.severity.value == "high"
    obs = result.observations[0]
    assert obs.evidence["sink_hit_count"] >= 1


def test_check_rejected_when_agent_live_but_no_sink(monkeypatch):
    app = ChallengerIASTMiddleware(safe_app, api_key=API_KEY)
    result = IASTCorrelationCheck().run(_ctx(app, monkeypatch))

    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.reason_code == "iast_canary_no_sink"


def test_check_no_agent_observation_only(monkeypatch):
    result = IASTCorrelationCheck().run(_ctx(safe_app, monkeypatch))
    assert result.findings == []
    assert len(result.observations) == 1
    assert result.observations[0].evidence["agent_present"] is False


def test_check_no_api_key_noop(monkeypatch):
    monkeypatch.delenv("CHALLENGER_IAST_KEY", raising=False)
    app = ChallengerIASTMiddleware(vulnerable_app, api_key=API_KEY)
    config = AppConfig(
        authorization={"acknowledged": True},
        scope={"allowed_hosts": ["iast.test"], "allowed_schemes": ["https"],
               "allowed_ports_by_scheme": {"https": [443]}},
        lab={"enabled": True, "allow_loopback": True,
             "allowed_hosts": ["iast.test"],
             "allowed_ports_by_scheme": {"https": [443]}},
        targets=["https://iast.test:443/"],
        checks={"iast_correlation": {"enabled": True}},
    )
    ctx = CheckContext(
        run_id="run-iast-test",
        target=Target(scheme="https", hostname="iast.test", port=443, path="/"),
        response=None,
        config=config,
        transport=WSGITransport(app),
    )
    result = IASTCorrelationCheck().run(ctx)
    assert result.findings == []
    assert result.observations == []


def test_check_disabled_noop(monkeypatch):
    app = ChallengerIASTMiddleware(vulnerable_app, api_key=API_KEY)
    config = AppConfig(
        authorization={"acknowledged": True},
        scope={"allowed_hosts": ["iast.test"], "allowed_schemes": ["https"],
               "allowed_ports_by_scheme": {"https": [443]}},
        lab={"enabled": True, "allow_loopback": True,
             "allowed_hosts": ["iast.test"],
             "allowed_ports_by_scheme": {"https": [443]}},
        targets=["https://iast.test:443/"],
        checks={"iast_correlation": {"enabled": False}},
    )
    ctx = CheckContext(
        run_id="run-iast-test",
        target=Target(scheme="https", hostname="iast.test", port=443, path="/"),
        response=None,
        config=config,
        transport=WSGITransport(app),
    )
    result = IASTCorrelationCheck().run(ctx)
    assert result.findings == []
