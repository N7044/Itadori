from pathlib import Path
import pytest
import ssl

from challenger.checks.base import CheckContext
from challenger.checks.sqli_error_based import SQLI_SIGNATURES, SQLiErrorBasedCheck, detect_signatures
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
    SQLiCheckConfig,
)
from challenger.fingerprint import fingerprint
from challenger.models import Confidence, FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("pki_sqli")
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
            sqli=SQLiCheckConfig(enabled=enabled, parameters=params or []),
        ),
    )


def test_sqli_disabled_by_default():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["lab.test"]),
    )
    assert config.checks.sqli.enabled is False
    check = SQLiErrorBasedCheck()
    ctx = CheckContext(
        run_id="run-1",
        target=Target("https", "lab.test", 443, "/user", "id=1"),
        response=None,
        config=config,
    )
    res = check.run(ctx)
    assert len(res.findings) == 0
    assert len(res.observations) == 0


def test_sqli_requires_authorization_acknowledgment():
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=False),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        lab=LabConfig(enabled=True, allow_loopback=True, allowed_hosts=["lab.test"]),
        checks=ChecksConfig(sqli=SQLiCheckConfig(enabled=True)),
    )
    check = SQLiErrorBasedCheck()
    ctx = CheckContext(
        run_id="run-1",
        target=Target("https", "lab.test", 443, "/user", "id=1"),
        response=None,
        config=config,
    )
    res = check.run(ctx)
    assert len(res.findings) == 1
    assert res.findings[0].status == FindingStatus.error
    assert res.findings[0].reason_code == "authorization_required"


def test_sqli_detect_signatures_all_dialects():
    # SQLite
    sqlite_txt = "Database error: unrecognized token in sqlite3.operationalerror: near \"'\": syntax error"
    sqlite_res = detect_signatures(sqlite_txt)
    assert any("sqlite:" in s for s in sqlite_res)

    # MySQL
    mysql_txt = "Error 1064: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
    mysql_res = detect_signatures(mysql_txt)
    assert any("mysql:" in s for s in mysql_res)

    # Postgres
    pg_txt = "ERROR: syntax error at or near \"'\" at character 42. PostgreSQL query failed: pg_query()"
    pg_res = detect_signatures(pg_txt)
    assert any("postgresql:" in s for s in pg_res)

    # MSSQL
    mssql_txt = "Microsoft OLE DB Provider for SQL Server: Unclosed quotation mark after the character string ''"
    mssql_res = detect_signatures(mssql_txt)
    assert any("mssql:" in s for s in mssql_res)

    # Oracle
    oracle_txt = "Warning: ociexecute(): ORA-00933: SQL command not properly ended; ORA-01756: quoted string not properly terminated"
    oracle_res = detect_signatures(oracle_txt)
    assert any("oracle:" in s for s in oracle_res)
    oracle_generic = detect_signatures("java.sql.SQLException: ORA-00904: \"FOO\": invalid identifier")
    assert any("oracle:" in s for s in oracle_generic)


def test_sqli_sqlite_syntax_error_confirmed(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_mode="error_leak", sqli_param="id")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/user", "id=10")
        check = SQLiErrorBasedCheck()
        ctx = CheckContext(
            run_id="run-sqli-leak",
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
        assert f.rule_id == "sqli_error_based"
        assert f.reason_code == "sqli_error_signature_detected"

        # Evidence hygiene: only signature name stored, never raw error dump or db response
        assert len(res.observations) == 1
        obs = res.observations[0]
        assert obs.evidence["parameter"] == "id"
        assert "matched_signatures" in obs.evidence
        assert any("sqlite:" in s for s in obs.evidence["matched_signatures"])
        assert "Database query error" not in str(obs.evidence)
    finally:
        server.close()


def test_sqli_safe_parameterized_rejected(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_mode="safe", sqli_param="id")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/user", "id=10")
        check = SQLiErrorBasedCheck()
        ctx = CheckContext(
            run_id="run-sqli-safe",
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
        assert f.reason_code == "no_sqli_signature_detected"
        assert f.rationale == "No database error signature observed in the tested response; this does not show the parameter is safe."
    finally:
        server.close()


def test_sqli_baseline_error_inconclusive(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_mode="baseline_error", sqli_param="id")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/user", "id=10")
        check = SQLiErrorBasedCheck()
        ctx = CheckContext(
            run_id="run-sqli-inconclusive",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        res = check.run(ctx)

        assert len(res.findings) == 1
        f = res.findings[0]
        assert f.status == FindingStatus.inconclusive
        assert f.severity is None
        assert f.reason_code == "sqli_error_in_baseline"
        assert res.observations[0].evidence["parameter"] == "id"
    finally:
        server.close()


def test_sqli_fingerprint_stability(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_mode="error_leak", sqli_param="id")
    try:
        config = make_config(server.port, enabled=True)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/user", "id=10")
        check = SQLiErrorBasedCheck()

        ctx1 = CheckContext(run_id="run-1", target=target, response=None, config=config, transport=transport)
        ctx2 = CheckContext(run_id="run-2", target=target, response=None, config=config, transport=transport)

        res1 = check.run(ctx1)
        res2 = check.run(ctx2)

        fp1 = fingerprint(res1.findings[0])
        fp2 = fingerprint(res2.findings[0])
        assert fp1 == fp2, "Fingerprint must be stable across separate runs for identical issue"

        # Different parameter -> different fingerprint
        config_other = make_config(server.port, enabled=True, params=["other_id"])
        ctx_other = CheckContext(
            run_id="run-3",
            target=Target("https", "lab.test", server.port, "/user", "other_id=10"),
            response=None,
            config=config_other,
            transport=transport,
        )
        res_other = check.run(ctx_other)
        fp_other = fingerprint(res_other.findings[0])
        assert fp1 != fp_other, "Different parameter name must produce distinct fingerprint"
    finally:
        server.close()


def test_sqli_no_timing_payload_by_default(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, sqli_mode="safe", sqli_param="id")
    try:
        config = make_config(server.port, enabled=True)
        assert config.checks.sqli.timing_probe_enabled is False

        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target("https", "lab.test", server.port, "/user", "id=10")
        check = SQLiErrorBasedCheck()
        ctx = CheckContext(
            run_id="run-sqli-no-timing",
            target=target,
            response=None,
            config=config,
            transport=transport,
        )
        check.run(ctx)

        # Inspect all raw requests received by server: NONE must contain sleep, waitfor, or pg_sleep
        for raw in server.raw_requests_received:
            req_str = raw.decode("latin-1").lower()
            assert "sleep" not in req_str
            assert "waitfor" not in req_str
            assert "benchmark" not in req_str
            assert "pg_sleep" not in req_str
    finally:
        server.close()


def test_sqli_limitation_text_in_all_reports(tmp_path):
    """Honesty rule: SQLi limitation text must appear in SARIF, HTML, MD, TXT, and PDF reports."""
    from challenger.report import (
        MANDATORY_LIMITATIONS,
        ScanReport,
        render_html,
        render_markdown,
        render_sarif,
        render_txt,
        write_pdf,
    )
    from challenger.taxonomy import get_rule_definition
    import pypdf

    limitation_text = "Error-based detection by default. Boolean-pair and time-based blind injection run only when explicitly enabled (checks.sqli.boolean_pair_enabled / timing_probe_enabled). A rejected result is not evidence of safety."

    # 1. Mandatory limitations list
    assert limitation_text in MANDATORY_LIMITATIONS

    # 2. SARIF rule definition
    rule = get_rule_definition("sqli_error_based")
    assert rule is not None
    assert limitation_text in rule.short_description

    # Build dummy report
    report = ScanReport(
        run_id="run-sqli-limitations-test",
        started_at="2026-10-24T12:00:00Z",
        finished_at="2026-10-24T12:00:02Z",
        tool_version="0.1.0",
        trust_source="system",
        targets_scanned=["https://lab.test:443/"],
        limitations=list(MANDATORY_LIMITATIONS),
        unsupported_checks=[],
        policy_blocks=[],
        audit_events=[],
        config_summary={"storage_directory": str(tmp_path)},
        findings=[],
        observations=[],
    )

    # 3. HTML
    html = render_html(report)
    assert limitation_text in html

    # 4. Markdown
    md = render_markdown(report)
    assert limitation_text in md

    # 5. TXT
    txt = render_txt(report)
    assert limitation_text in txt

    # 6. SARIF driver rules
    sarif = render_sarif(report)
    sarif_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    sqli_sarif = next(r for r in sarif_rules if r["id"] == "sqli_error_based")
    assert limitation_text in sqli_sarif["fullDescription"]["text"]

    # 7. PDF
    pdf_path = tmp_path / "test_sqli_limitations.pdf"
    write_pdf(report, pdf_path, storage_directory=tmp_path)
    reader = pypdf.PdfReader(str(pdf_path))
    pdf_text = " ".join("".join(page.extract_text() for page in reader.pages).split())
    assert "Error-based detection by default" in pdf_text
    assert "not evidence of safety" in pdf_text
