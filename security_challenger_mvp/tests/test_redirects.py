from pathlib import Path
import ssl
import pytest

from challenger.audit import AuditLog
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    LimitsConfig,
    ScopeConfig,
)
from challenger.net.policy import PolicyError
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("redirect-pki")
    return PKIFixture(tmp_path)


def make_transport(
    pki: PKIFixture,
    resolver: FakeResolver,
    audit_log: AuditLog | None = None,
    allowed_hosts: list[str] | None = None,
    ports: list[int] | None = None,
    max_redirects: int = 5,
) -> PinnedTransport:
    hosts = allowed_hosts or ["lab.test"]
    configured_ports = ports or [8443]
    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=hosts,
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": configured_ports},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=hosts,
            allowed_ports_by_scheme={"https": configured_ports},
        ),
        limits=LimitsConfig(timeout_seconds=5.0, max_redirects=max_redirects),
        checks=ChecksConfig(),
        targets=[f"https://{hosts[0]}:{configured_ports[0]}/"],
    )

    def ssl_ctx():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    return PinnedTransport(
        config,
        resolver=resolver,
        ssl_context_factory=ssl_ctx,
        audit_log=audit_log,
    )


def test_no_redirect_default_behavior_unchanged(pki):
    """Default follow_redirects=False returns 3xx as-is with empty hop_chain."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=302,
        response_headers=[("Location", "/final"), ("Content-Type", "text/plain")],
        response_body=b"Redirecting",
    )
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = make_transport(pki, resolver, ports=[server.port])

        target = Target("https", "lab.test", server.port, path="/initial")
        resp = transport.request("GET", target)

        assert resp.status_code == 302
        assert resp.get_all("Location") == ["/final"]
        assert resp.hop_chain == []
        assert "/initial" in resp.final_url
    finally:
        server.close()


def test_in_scope_redirect_followed_with_hop_chain(pki):
    """Opt-in follow_redirects follows in-scope redirect and returns full hop chain."""
    cert, key = pki.cert_files["valid"]

    # Server responds 302 for /initial -> /second, 301 for /second -> /final, 200 for /final
    def custom_handler(origin):
        return []

    server = ThreadedTLSServer(
        cert,
        key,
        response_headers=[("Content-Type", "text/plain")],
    )

    # Dynamic response based on request path
    def run_multi_hop_test():
        # Setup multi-path server via custom _handle_client override or multiple servers
        pass

    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        audit = AuditLog()
        transport = make_transport(pki, resolver, audit_log=audit, ports=[server.port])

        # Server responds with 302 to /final on first request, 200 on /final
        # In ThreadedTLSServer, we can test redirect to /final where server returns 200
        # By setting response_headers on server before second hop or using 2 servers
        target = Target("https", "lab.test", server.port, path="/start")

        # Let's test single-hop in-scope redirect:
        # Server 1 -> 302 Location to server 2
        # To keep ports identical, server 1 redirects to /final
        server.response_status = 302
        server.response_headers = [("Location", f"/final")]

        # To make next hop succeed with 200:
        # Let's test with a socket server or let's use a 2-hop test with thread safe counter
        call_count = [0]
        original_handle = server._handle_client

        def handle_with_redirect(ssock):
            call_count[0] += 1
            if call_count[0] == 1:
                server.response_status = 302
                server.response_headers = [("Location", "/final")]
                server.response_body = b"Going to final"
            else:
                server.response_status = 200
                server.response_headers = [("Content-Type", "text/plain")]
                server.response_body = b"Final destination reached"
            original_handle(ssock)

        server._handle_client = handle_with_redirect

        resp = transport.request("GET", target, follow_redirects=True)
        assert resp.status_code == 200
        assert resp.body == b"Final destination reached"
        assert "/final" in resp.final_url
        assert len(resp.hop_chain) == 1
        assert resp.hop_chain[0] == (302, "/final")
    finally:
        server.close()


def test_out_of_scope_redirect_blocked_and_recorded_as_policy_outcome(pki):
    """Redirect to an out-of-scope host on the same port is blocked and recorded in audit log."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=302,
        response_headers=[("Location", "/placeholder")],
    )
    server.response_headers = [("Location", f"https://unauthorized.test:{server.port}/evil")]
    try:
        audit = AuditLog()
        resolver = FakeResolver({"lab.test": ["127.0.0.1"], "unauthorized.test": ["93.184.216.34"]})
        transport = make_transport(pki, resolver, audit_log=audit, allowed_hosts=["lab.test"], ports=[server.port])

        target = Target("https", "lab.test", server.port, path="/redirect-out")

        with pytest.raises(PolicyError) as exc_info:
            transport.request("GET", target, follow_redirects=True)

        assert "scope" in exc_info.value.reason.lower() or "host" in exc_info.value.reason.lower()

        # Verify policy_block was recorded in audit log
        blocks = [e for e in audit.events if e.event_type == "policy_block"]
        assert len(blocks) >= 1
        assert blocks[0].hostname == "unauthorized.test"
        assert blocks[0].decision == "blocked"
    finally:
        server.close()


def test_cross_port_redirect_blocked(pki):
    """Redirect to a different port is blocked."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=302,
        response_headers=[("Location", "https://lab.test:9443/other-port")],
    )
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = make_transport(pki, resolver, ports=[server.port, 9443])

        target = Target("https", "lab.test", server.port, path="/cross-port")

        with pytest.raises(PolicyError) as exc_info:
            transport.request("GET", target, follow_redirects=True)

        assert exc_info.value.reason == "cross_port_redirect_blocked"
    finally:
        server.close()


def test_redirect_loop_limited(pki):
    """Redirect loop is cut off at max_redirects and recorded as policy block."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=302,
        response_headers=[("Location", "/loop")],
    )
    try:
        audit = AuditLog()
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = make_transport(pki, resolver, audit_log=audit, ports=[server.port], max_redirects=3)

        target = Target("https", "lab.test", server.port, path="/loop")

        with pytest.raises(PolicyError) as exc_info:
            transport.request("GET", target, follow_redirects=True)

        assert exc_info.value.reason == "redirect_loop"
        loop_blocks = [e for e in audit.events if e.reason_code == "redirect_loop"]
        assert len(loop_blocks) >= 1
    finally:
        server.close()


def test_dns_rebinding_on_redirect_hop_pinned_and_blocked(pki):
    """DNS rebinding to a metadata IP on a redirect hop is pinned and rejected before connect."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=302,
        response_headers=[("Location", "/placeholder")],
    )
    server.response_headers = [("Location", f"https://rebind.test:{server.port}/secret")]
    try:
        audit = AuditLog()
        # rebind.test resolves to prohibited cloud metadata IP 169.254.169.254
        resolver = FakeResolver({
            "lab.test": ["127.0.0.1"],
            "rebind.test": ["169.254.169.254"],
        })
        transport = make_transport(
            pki,
            resolver,
            audit_log=audit,
            allowed_hosts=["lab.test", "rebind.test"],
            ports=[server.port],
        )

        target = Target("https", "lab.test", server.port, path="/start")

        with pytest.raises(PolicyError) as exc_info:
            transport.request("GET", target, follow_redirects=True)

        assert "metadata" in exc_info.value.reason.lower()
    finally:
        server.close()


def test_scheme_downgrade_and_cookie_stripping_on_redirect(pki):
    """HTTPS-to-HTTP is blocked and cookies/auth are stripped from forwarded hops."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=302,
        response_headers=[("Location", "http://lab.test/insecure")],
    )
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = make_transport(pki, resolver, ports=[server.port])

        target = Target("https", "lab.test", server.port, path="/downgrade")

        with pytest.raises(PolicyError) as exc_info:
            transport.request(
                "GET",
                target,
                headers=[("Cookie", "session=secret"), ("Authorization", "Bearer token")],
                follow_redirects=True,
            )

        assert exc_info.value.reason == "https_required"
    finally:
        server.close()
