"""Demo script for TASK J1 showing each new check firing on its vulnerable fixture
and rejecting on its safe fixture against local TLS servers.
"""

from pathlib import Path
import tempfile
import ssl

from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from challenger.net.transport import PinnedTransport, Target
from challenger.net.resolver import FakeResolver
from challenger.checks.base import CheckContext
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ScopeConfig,
    LabConfig,
    ChecksConfig,
    SensitivePathsConfig,
    HTTPMethodsConfig,
    WAFFingerprintConfig,
    JSDependencyScanConfig,
    DNSEmailSecurityConfig,
    SubdomainTakeoverConfig,
)
from challenger.checks.sensitive_paths import SensitivePathsCheck
from challenger.checks.http_methods import HTTPMethodsCheck
from challenger.checks.waf_fingerprint import WAFFingerprintCheck
from challenger.checks.js_dependency_scan import JSDependencyScanCheck
from challenger.checks.dns_email_security import DNSEmailSecurityCheck
from challenger.checks.subdomain_takeover import SubdomainTakeoverCheck


def main():
    print("=" * 80)
    print(" TASK J1 - DEMO SCAN AGAINST LOCAL FIXTURES")
    print("=" * 80)

    with tempfile.TemporaryDirectory() as td:
        pki = PKIFixture(Path(td))

        def make_ctx(server_port, resolver, response=None, subdomains=None):
            cfg = AppConfig(
                authorization=AuthorizationConfig(acknowledged=True),
                scope=ScopeConfig(
                    allowed_hosts=["lab.test"],
                    allowed_schemes=["https"],
                    allowed_ports_by_scheme={"https": [server_port, 443]},
                ),
                lab=LabConfig(
                    enabled=True,
                    allow_loopback=True,
                    allowed_hosts=["lab.test"],
                    allowed_ports_by_scheme={"https": [server_port, 443]},
                ),
                checks=ChecksConfig(
                    sensitive_paths=SensitivePathsConfig(enabled=True, paths=[".git/config", ".env"]),
                    http_methods=HTTPMethodsConfig(enabled=True),
                    waf_fingerprint=WAFFingerprintConfig(enabled=True),
                    js_dependency_scan=JSDependencyScanConfig(enabled=True),
                    dns_email_security=DNSEmailSecurityConfig(enabled=True),
                    subdomain_takeover=SubdomainTakeoverConfig(enabled=True, subdomains=subdomains or ["lab.test"]),
                ),
                targets=[f"https://lab.test:{server_port}/"],
            )
            t = PinnedTransport(
                cfg,
                resolver=resolver,
                ssl_context_factory=lambda: ssl.create_default_context(cafile=str(pki.ca_cert_path)),
            )
            return CheckContext(
                run_id="demo-j1",
                target=Target("https", "lab.test", server_port),
                response=response,
                config=cfg,
                transport=t,
                resolver=resolver,
            )

        # 1. Sensitive Paths
        print("\n--- 1. Sensitive Paths Check ---")
        srv_sp_vuln = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="exposed")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_sp_vuln.port, res_dns)
            res = SensitivePathsCheck().run(ctx)
            print(" [Vulnerable Fixture (exposed .git/.env)]")
            for f in res.findings:
                if f.status.value == "confirmed":
                    print(f"   -> [{f.status.value.upper()}] {f.rule_id} (key: {f.stable_key}): {f.rationale}")
        finally:
            srv_sp_vuln.close()

        srv_sp_safe = ThreadedTLSServer(*pki.cert_files["valid"], sensitive_paths_mode="safe")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_sp_safe.port, res_dns)
            res = SensitivePathsCheck().run(ctx)
            print(" [Safe Fixture (404 Not Found)]")
            for f in res.findings:
                print(f"   -> [{f.status.value.upper()}] {f.rule_id} (key: {f.stable_key}): {f.rationale}")
        finally:
            srv_sp_safe.close()

        # 2. HTTP Methods
        print("\n--- 2. HTTP Methods Check ---")
        srv_hm_vuln = ThreadedTLSServer(*pki.cert_files["valid"], http_methods_mode="trace_allowed")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_hm_vuln.port, res_dns)
            res = HTTPMethodsCheck().run(ctx)
            print(" [Vulnerable Fixture (Allow: TRACE)]")
            for f in res.findings:
                if f.status.value == "confirmed":
                    print(f"   -> [{f.status.value.upper()}] {f.rule_id}: {f.rationale}")
        finally:
            srv_hm_vuln.close()

        srv_hm_safe = ThreadedTLSServer(*pki.cert_files["valid"], http_methods_mode="safe")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_hm_safe.port, res_dns)
            res = HTTPMethodsCheck().run(ctx)
            print(" [Safe Fixture (Allow: GET, POST, OPTIONS)]")
            for f in res.findings:
                print(f"   -> [{f.status.value.upper()}] {f.rule_id}: {f.rationale}")
        finally:
            srv_hm_safe.close()

        # 3. WAF Fingerprint
        print("\n--- 3. WAF Fingerprinting (Informational Observation) ---")
        srv_waf = ThreadedTLSServer(*pki.cert_files["valid"], waf_mode="cloudflare")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_waf.port, res_dns)
            resp = ctx.transport.request("GET", ctx.target)
            ctx = make_ctx(srv_waf.port, res_dns, response=resp)
            res = WAFFingerprintCheck().run(ctx)
            for o in res.observations:
                print(f"   -> [OBSERVATION] {o.kind}: Detected {o.evidence.get('detected_waf_cdn')} (Server: {o.evidence.get('server_header')})")
        finally:
            srv_waf.close()

        # 4. JS Dependency CVE Match
        print("\n--- 4. JS Dependency Scan ---")
        srv_js_vuln = ThreadedTLSServer(*pki.cert_files["valid"], js_dep_mode="vulnerable_jquery")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_js_vuln.port, res_dns)
            resp = ctx.transport.request("GET", ctx.target)
            ctx = make_ctx(srv_js_vuln.port, res_dns, response=resp)
            res = JSDependencyScanCheck().run(ctx)
            print(" [Vulnerable Fixture (jQuery 3.4.1)]")
            for f in res.findings:
                if f.status.value == "confirmed":
                    print(f"   -> [{f.status.value.upper()}] {f.rule_id} (key: {f.stable_key}): {f.rationale}")
        finally:
            srv_js_vuln.close()

        srv_js_safe = ThreadedTLSServer(*pki.cert_files["valid"], js_dep_mode="safe_jquery")
        try:
            res_dns = FakeResolver({"lab.test": ["127.0.0.1"]})
            ctx = make_ctx(srv_js_safe.port, res_dns)
            resp = ctx.transport.request("GET", ctx.target)
            ctx = make_ctx(srv_js_safe.port, res_dns, response=resp)
            res = JSDependencyScanCheck().run(ctx)
            print(" [Safe Fixture (jQuery 3.6.0)]")
            for f in res.findings:
                print(f"   -> [{f.status.value.upper()}] {f.rule_id} (key: {f.stable_key}): {f.rationale}")
        finally:
            srv_js_safe.close()

        # 5. DNS Email Security
        print("\n--- 5. DNS Email Security (SPF & DMARC) ---")
        resolver_miss = FakeResolver({"lab.test": ["127.0.0.1"]}, txt_answers={})
        ctx_dns_miss = make_ctx(443, resolver_miss)
        res_dns_miss = DNSEmailSecurityCheck().run(ctx_dns_miss)
        print(" [Vulnerable Fixture (Missing SPF & DMARC)]")
        for f in res_dns_miss.findings:
            if f.status.value == "confirmed":
                print(f"   -> [{f.status.value.upper()}] {f.rule_id}: {f.rationale}")

        resolver_pres = FakeResolver(
            {"lab.test": ["127.0.0.1"]},
            txt_answers={
                "lab.test": ["v=spf1 include:_spf.google.com ~all"],
                "_dmarc.lab.test": ["v=DMARC1; p=reject;"],
            },
        )
        ctx_dns_pres = make_ctx(443, resolver_pres)
        res_dns_pres = DNSEmailSecurityCheck().run(ctx_dns_pres)
        print(" [Safe Fixture (Valid SPF & DMARC)]")
        for f in res_dns_pres.findings:
            print(f"   -> [{f.status.value.upper()}] {f.rule_id}: {f.rationale}")

        # 6. Subdomain Takeover
        print("\n--- 6. Subdomain Takeover Check ---")
        srv_to_vuln = ThreadedTLSServer(*pki.cert_files["valid"], subdomain_takeover_mode="unclaimed_github")
        try:
            res_to_vuln = FakeResolver(
                {"lab.test": ["127.0.0.1"]},
                cname_answers={"lab.test": "user.github.io"},
            )
            ctx = make_ctx(srv_to_vuln.port, res_to_vuln, subdomains=["lab.test"])
            res = SubdomainTakeoverCheck().run(ctx)
            print(" [Vulnerable Fixture (Dangling CNAME + Unclaimed GitHub response)]")
            for f in res.findings:
                if f.status.value == "confirmed":
                    print(f"   -> [{f.status.value.upper()}] {f.rule_id}: {f.rationale}")
        finally:
            srv_to_vuln.close()

        srv_to_safe = ThreadedTLSServer(*pki.cert_files["valid"], subdomain_takeover_mode="active")
        try:
            res_to_safe = FakeResolver(
                {"lab.test": ["127.0.0.1"]},
                cname_answers={"lab.test": "user.github.io"},
            )
            ctx = make_ctx(srv_to_safe.port, res_to_safe, subdomains=["lab.test"])
            res = SubdomainTakeoverCheck().run(ctx)
            print(" [Safe Fixture (CNAME points to active application)]")
            for f in res.findings:
                print(f"   -> [{f.status.value.upper()}] {f.rule_id}: {f.rationale}")
        finally:
            srv_to_safe.close()

    print("\n" + "=" * 80)
    print(" DEMO SCAN COMPLETE - ALL CHECKS DEMONSTRATED")
    print("=" * 80)


if __name__ == "__main__":
    main()
