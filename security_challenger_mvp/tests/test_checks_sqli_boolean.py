from pathlib import Path
import tempfile
import pytest

from challenger.checks.base import CheckContext
from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
from challenger.config import AppConfig, AuthorizationConfig, ChecksConfig, LabConfig, ScopeConfig, SQLiCheckConfig
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


def _make_context(server_port: int, ca_path: Path) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["lab.test"],
            allowed_ports_by_scheme={"https": [server_port]},
        ),
        checks=ChecksConfig(
            sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"]),
        ),
        targets=[f"https://lab.test:{server_port}/user?id=10"],
    )
    import ssl
    transport = PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(ca_path)),
    )
    return CheckContext(
        run_id="test-bool-sqli",
        target=Target("https", "lab.test", server_port, "/user", "id=10"),
        response=None,
        config=cfg,
        transport=transport,
    )


def test_sqli_boolean_differential_confirmed(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_boolean_mode="differential")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = SQLiErrorBasedCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "sqli_boolean_differential"]
        assert len(confirmed) == 1
        assert confirmed[0].severity == Severity.medium
        assert confirmed[0].reason_code == "boolean_differential_response"
        assert len(res.observations) >= 1
    finally:
        server.close()


def test_sqli_boolean_safe_rejected(pki):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_boolean_mode="safe")
    try:
        ctx = _make_context(server.port, pki.ca_cert_path)
        res = SQLiErrorBasedCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected and f.rule_id == "sqli_boolean_differential"]
        assert len(rejected) == 1
        assert rejected[0].reason_code == "no_boolean_differential"
    finally:
        server.close()


def test_sqli_boolean_string_quoted_confirmed():
    import urllib.parse
    from challenger.net.transport import NetworkResponse

    class StringQuotedSQLiTransport:
        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            q = urllib.parse.parse_qs(target.query or "").get("name", [""])[0]
            if q in ("alice", "alice' AND '1'='1"):
                payload = b"<html><body>Profile: Alice Smith (alice@example.com) role=member active=true bio=software engineer</body></html>"
            else:
                # Both unquoted `alice AND 1=1`/`1=2` and `' AND '1'='2` fail inside single-quoted SQL
                payload = b"<html><body>No match</body></html>"
            return NetworkResponse(200, [("Content-Type", "text/html")], payload, "")

        def inspect_tls(self, target):
            return None

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["name"])),
        targets=["https://lab.test/search?name=alice"],
    )
    ctx = CheckContext(
        run_id="test-bool-sqli-quoted",
        target=Target("https", "lab.test", 443, "/search", "name=alice"),
        response=None,
        config=cfg,
        transport=StringQuotedSQLiTransport(),
    )
    res = SQLiErrorBasedCheck().run(ctx)
    confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "sqli_boolean_differential"]
    assert len(confirmed) == 1
    assert confirmed[0].severity == Severity.medium
    obs = next(o for o in res.observations if o.kind == "sqli_boolean_differential")
    assert obs.evidence["quote_style"] == "single_quote"


def test_sqli_boolean_refuted_by_neutral_error():
    import urllib.parse
    from challenger.config import VerificationConfig
    from challenger.net.transport import NetworkResponse

    class FlakyErrorTransport:
        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            q = urllib.parse.parse_qs(target.query or "").get("id", [""])[0]
            if q in ("10", "10 AND 1=1"):
                return NetworkResponse(200, [("Content-Type", "text/html")], b"<html><body>User record: Alice Admin Role Standard Account Info</body></html>", "")
            # Both boolean-false and neutral input fail validation with 400
            return NetworkResponse(400, [("Content-Type", "text/html")], b"Bad Request: invalid identifier value submitted", "")

        def inspect_tls(self, target):
            return None

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"])),
        verification=VerificationConfig(refute_votes_enabled=True),
        targets=["https://lab.test/user?id=10"],
    )
    ctx = CheckContext(
        run_id="test-bool-sqli-refute",
        target=Target("https", "lab.test", 443, "/user", "id=10"),
        response=None,
        config=cfg,
        transport=FlakyErrorTransport(),
    )
    res = SQLiErrorBasedCheck().run(ctx)
    bf = next(f for f in res.findings if f.rule_id == "sqli_boolean_differential")
    assert bf.status == FindingStatus.rejected
    assert bf.severity is None
    assert "refuted" in bf.reason_code
    obs = next(o for o in res.observations if o.kind == "sqli_boolean_differential")
    assert "refute_votes" in obs.evidence


def test_sqli_boolean_confirmed_when_refute_passes():
    import urllib.parse
    from challenger.config import VerificationConfig
    from challenger.net.transport import NetworkResponse

    class TrueBoolTransport:
        def request(self, method, target, *, headers=None, body=None, follow_redirects=False):
            q = urllib.parse.parse_qs(target.query or "").get("id", [""])[0]
            if q in ("10", "10 AND 1=1"):
                return NetworkResponse(200, [("Content-Type", "text/html")], b"<html><body>User record: Alice Admin Role Standard Account Info</body></html>", "")
            return NetworkResponse(200, [("Content-Type", "text/html")], b"<html><body>User not found</body></html>", "")

        def inspect_tls(self, target):
            return None

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=ChecksConfig(sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"])),
        verification=VerificationConfig(refute_votes_enabled=True),
        targets=["https://lab.test/user?id=10"],
    )
    ctx = CheckContext(
        run_id="test-bool-sqli-refute-pass",
        target=Target("https", "lab.test", 443, "/user", "id=10"),
        response=None,
        config=cfg,
        transport=TrueBoolTransport(),
    )
    res = SQLiErrorBasedCheck().run(ctx)
    bf = next(f for f in res.findings if f.rule_id == "sqli_boolean_differential")
    assert bf.status == FindingStatus.confirmed
    obs = next(o for o in res.observations if o.kind == "sqli_boolean_differential")
    assert "refute_votes" in obs.evidence
