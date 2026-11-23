"""Demo script verifying all 6 Task J2 detection capabilities against local TLS fixtures:
1. JWT Structural Analysis (read-only, alg:none, missing/excessive exp, redaction)
2. GraphQL Introspection (standard single query, schema types extraction)
3. Cache-Poisoning Header Analysis (unkeyed header reflection + cache-eligibility)
4. Clickjacking PoC Artifact Generation (offline local HTML demonstration)
5. Boolean-Pair SQL Injection (AND 1=1 vs AND 1=2 differential response)
6. Stored-Context XSS (inert marker form submission and read-back verification)
"""

import os
import shutil
import ssl
import sys
import tempfile
from pathlib import Path

# Add src to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from challenger.checks.base import CheckContext
from challenger.checks.cache_poisoning_headers import CachePoisoningHeadersCheck
from challenger.checks.clickjacking_poc import generate_clickjacking_poc
from challenger.checks.graphql_introspection import GraphQLIntrospectionCheck
from challenger.checks.jwt_analysis import JWTAnalysisCheck
from challenger.checks.sqli_error_based import SQLiErrorBasedCheck
from challenger.checks.xss_reflected import XSSReflectedCheck
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    CachePoisoningConfig,
    ChecksConfig,
    GraphQLIntrospectionConfig,
    JWTAnalysisConfig,
    LabConfig,
    ScopeConfig,
    SQLiCheckConfig,
    XSSCheckConfig,
)
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.models import FindingStatus, Severity
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target


def make_context(
    server_port: int,
    ca_path: Path,
    checks_config: ChecksConfig,
    target_path: str = "/",
    response=None,
    run_id: str = "demo-task-j2",
) -> CheckContext:
    target_url = f"https://lab.test:{server_port}{target_path}"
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
        checks=checks_config,
        targets=[target_url],
    )
    transport = PinnedTransport(
        cfg,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=lambda: ssl.create_default_context(cafile=str(ca_path)),
    )
    return CheckContext(
        run_id=run_id,
        target=Target("https", "lab.test", server_port),
        response=response,
        config=cfg,
        transport=transport,
    )


def demo_jwt(pki: PKIFixture) -> None:
    print("\n" + "=" * 70)
    print("1. JWT Structural Analysis (checks/jwt_analysis.py)")
    print("=" * 70)
    cert, key = pki.cert_files["valid"]

    # 1A: Vulnerable alg:none
    server = ThreadedTLSServer(cert, key, jwt_mode="none_alg")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(jwt_analysis=JWTAnalysisConfig(enabled=True)),
        )
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(run_id="demo-jwt", target=ctx.target, response=resp, config=ctx.config, transport=ctx.transport)
        res = JWTAnalysisCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "jwt_none_algorithm"]
        assert len(confirmed) == 1, "Expected 1 confirmed alg:none finding"
        print(f"  [+] alg:none detected: status={confirmed[0].status.value}, severity={confirmed[0].severity.value}")
        print(f"      Rationale: {confirmed[0].rationale}")
        if res.observations:
            print(f"      Observation evidence: {res.observations[0].evidence}")
    finally:
        server.close()

    # 1B: Missing exp
    server = ThreadedTLSServer(cert, key, jwt_mode="missing_exp")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(jwt_analysis=JWTAnalysisConfig(enabled=True)),
        )
        resp = ctx.transport.request("GET", ctx.target)
        ctx = CheckContext(run_id="demo-jwt-exp", target=ctx.target, response=resp, config=ctx.config, transport=ctx.transport)
        res = JWTAnalysisCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "jwt_missing_expiration"]
        assert len(confirmed) == 1, "Expected 1 confirmed missing exp finding"
        print(f"  [+] missing exp detected: status={confirmed[0].status.value}, severity={confirmed[0].severity.value}")
        print(f"      Rationale: {confirmed[0].rationale}")
        if res.observations:
            print(f"      Observation evidence: {res.observations[0].evidence}")
    finally:
        server.close()


def demo_graphql(pki: PKIFixture) -> None:
    print("\n" + "=" * 70)
    print("2. GraphQL Introspection Check (checks/graphql_introspection.py)")
    print("=" * 70)
    cert, key = pki.cert_files["valid"]

    # 2A: Enabled
    server = ThreadedTLSServer(cert, key, graphql_mode="enabled")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(graphql_introspection=GraphQLIntrospectionConfig(enabled=True)),
        )
        res = GraphQLIntrospectionCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
        assert len(confirmed) == 1, "Expected 1 confirmed GraphQL finding"
        print(f"  [+] Introspection enabled: status={confirmed[0].status.value}, severity={confirmed[0].severity.value}")
        print(f"      Rationale: {confirmed[0].rationale}")
        if res.observations:
            print(f"      Observation evidence: {res.observations[0].evidence}")
    finally:
        server.close()

    # 2B: Disabled
    server = ThreadedTLSServer(cert, key, graphql_mode="disabled")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(graphql_introspection=GraphQLIntrospectionConfig(enabled=True)),
        )
        res = GraphQLIntrospectionCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected]
        assert len(rejected) == 1, "Expected 1 rejected GraphQL finding"
        print(f"  [+] Introspection disabled handled: status={rejected[0].status.value}, reason={rejected[0].reason_code}")
    finally:
        server.close()


def demo_cache_poisoning(pki: PKIFixture) -> None:
    print("\n" + "=" * 70)
    print("3. Cache-Poisoning Header Analysis (checks/cache_poisoning_headers.py)")
    print("=" * 70)
    cert, key = pki.cert_files["valid"]

    # 3A: Vulnerable (reflected unkeyed header + cache-control public)
    server = ThreadedTLSServer(cert, key, cache_poison_mode="vulnerable")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(cache_poisoning_headers=CachePoisoningConfig(enabled=True)),
        )
        res = CachePoisoningHeadersCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed]
        assert len(confirmed) == 1, "Expected 1 confirmed cache poisoning finding"
        print(f"  [+] Cache poisoning risk confirmed: status={confirmed[0].status.value}, severity={confirmed[0].severity.value}")
        print(f"      Rationale: {confirmed[0].rationale}")
        if res.observations:
            print(f"      Observation evidence: {res.observations[0].evidence}")
    finally:
        server.close()

    # 3B: Safe (reflected but private/no-store)
    server = ThreadedTLSServer(cert, key, cache_poison_mode="safe_no_cache")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(cache_poisoning_headers=CachePoisoningConfig(enabled=True)),
        )
        res = CachePoisoningHeadersCheck().run(ctx)
        rejected = [f for f in res.findings if f.status == FindingStatus.rejected]
        assert len(rejected) == 1, "Expected rejected finding for uncacheable response"
        print(f"  [+] Uncacheable response safely rejected: status={rejected[0].status.value}, reason={rejected[0].reason_code}")
    finally:
        server.close()


def demo_clickjacking_poc(tmp_path: Path) -> None:
    print("\n" + "=" * 70)
    print("4. Clickjacking PoC Artifact Generator (checks/clickjacking_poc.py)")
    print("=" * 70)
    poc_path = generate_clickjacking_poc(
        target_url="https://lab.test:8443",
        storage_dir=tmp_path,
        run_id="demo-clickjack-001",
    )
    assert poc_path.exists(), "PoC HTML file was not generated"
    content = poc_path.read_text(encoding="utf-8")
    assert "https://lab.test:8443" in content
    assert "LOCAL DEMONSTRATION ARTIFACT ONLY" in content
    print(f"  [+] PoC artifact successfully written to: {poc_path}")
    print(f"      File size: {len(content)} bytes")
    print("      Verification: Contains clear offline security warning and non-destructive styling.")


def demo_sqli_boolean(pki: PKIFixture) -> None:
    print("\n" + "=" * 70)
    print("5. Boolean-Pair SQLi Comparison (checks/sqli_error_based.py)")
    print("=" * 70)
    cert, key = pki.cert_files["valid"]

    # 5A: Vulnerable differential
    server = ThreadedTLSServer(cert, key, sqli_boolean_mode="differential")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"])),
            target_path="/user?id=1",
        )
        res = SQLiErrorBasedCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "sqli_boolean_differential"]
        assert len(confirmed) == 1, "Expected 1 confirmed boolean SQLi finding"
        print(f"  [+] Boolean-pair differential detected: status={confirmed[0].status.value}, severity={confirmed[0].severity.value}")
        print(f"      Rationale: {confirmed[0].rationale}")
        if res.observations:
            print(f"      Observation evidence: {res.observations[-1].evidence}")
    finally:
        server.close()

    # 5B: Safe identical response
    server = ThreadedTLSServer(cert, key, sqli_boolean_mode="safe")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(sqli=SQLiCheckConfig(enabled=True, boolean_pair_enabled=True, parameters=["id"])),
            target_path="/user?id=1",
        )
        res = SQLiErrorBasedCheck().run(ctx)
        boolean_findings = [f for f in res.findings if f.rule_id == "sqli_boolean_differential"]
        assert len(boolean_findings) == 1 and boolean_findings[0].status == FindingStatus.rejected
        print(f"  [+] Non-differential response safely rejected: status={boolean_findings[0].status.value}, reason={boolean_findings[0].reason_code}")
    finally:
        server.close()


def demo_stored_xss(pki: PKIFixture) -> None:
    print("\n" + "=" * 70)
    print("6. Stored-Context XSS Check (checks/xss_reflected.py)")
    print("=" * 70)
    cert, key = pki.cert_files["valid"]

    # 6A: Vulnerable unescaped read-back
    server = ThreadedTLSServer(cert, key, stored_xss_mode="vulnerable")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(
                xss=XSSCheckConfig(
                    enabled=True,
                    stored_check_enabled=True,
                    stored_form_endpoint=f"https://lab.test:{server.port}/comments",
                    stored_readback_url=f"https://lab.test:{server.port}/readback",
                    stored_param="content",
                )
            ),
        )
        res = XSSReflectedCheck().run(ctx)
        confirmed = [f for f in res.findings if f.status == FindingStatus.confirmed and f.rule_id == "xss_stored_marker_reflected"]
        assert len(confirmed) == 1, "Expected 1 confirmed stored XSS finding"
        print(f"  [+] Stored marker reflection detected: status={confirmed[0].status.value}, severity={confirmed[0].severity.value}")
        print(f"      Rationale: {confirmed[0].rationale}")
        if res.observations:
            print(f"      Observation evidence: {res.observations[-1].evidence}")
    finally:
        server.close()

    # 6B: Safe HTML-escaped read-back
    server = ThreadedTLSServer(cert, key, stored_xss_mode="safe")
    try:
        ctx = make_context(
            server.port,
            pki.ca_cert_path,
            ChecksConfig(
                xss=XSSCheckConfig(
                    enabled=True,
                    stored_check_enabled=True,
                    stored_form_endpoint=f"https://lab.test:{server.port}/comments",
                    stored_readback_url=f"https://lab.test:{server.port}/readback",
                    stored_param="content",
                )
            ),
        )
        res = XSSReflectedCheck().run(ctx)
        stored_findings = [f for f in res.findings if f.rule_id == "xss_stored_marker_reflected"]
        assert len(stored_findings) == 1 and stored_findings[0].status == FindingStatus.rejected
        print(f"  [+] HTML-escaped marker safely rejected: status={stored_findings[0].status.value}, reason={stored_findings[0].reason_code}")
    finally:
        server.close()


def main():
    print("======================================================================")
    print("   SECURITY CHALLENGER - TASK J2 CAPABILITY DEMONSTRATION")
    print("======================================================================")
    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)
        pki_dir = tmp_dir / "pki"
        pki_dir.mkdir(parents=True, exist_ok=True)
        pki = PKIFixture(pki_dir)

        demo_jwt(pki)
        demo_graphql(pki)
        demo_cache_poisoning(pki)
        demo_clickjacking_poc(tmp_dir / "output")
        demo_sqli_boolean(pki)
        demo_stored_xss(pki)

    print("\n" + "=" * 70)
    print("   ALL 6 TASK J2 CAPABILITIES DEMONSTRATED SUCCESSFULLY!")
    print("======================================================================")


if __name__ == "__main__":
    main()
