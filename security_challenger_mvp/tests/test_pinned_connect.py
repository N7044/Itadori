from dataclasses import fields
from pathlib import Path
import socket
import ssl
import pytest

from challenger.audit import AuditEvent, AuditLog
from challenger.config import AppConfig, LabConfig, LimitsConfig, ScopeConfig
from challenger.net.policy import PolicyError
from challenger.net.ratelimit import TokenBucketRateLimiter
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target, TLSInspection
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


class ObservedSocket(socket.socket):
    """Subclasses socket.socket to record real addresses passed to connect()."""

    def __init__(self, *args, attempts: list[tuple[str, int]], **kwargs):
        super().__init__(*args, **kwargs)
        self.attempts = attempts

    def connect(self, address):
        self.attempts.append((str(address[0]), int(address[1])))
        return super().connect(address)


def assert_pinned(attempt: tuple[str, int], expected_ip: str, expected_port: int) -> None:
    assert attempt == (expected_ip, expected_port), (
        f"Pinning violation: expected {expected_ip}:{expected_port}, got {attempt[0]}:{attempt[1]}"
    )


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("pki")
    return PKIFixture(tmp_path)


@pytest.fixture
def ssl_context_factory(pki: PKIFixture):
    def _create():
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    return _create


def make_lab_config(port: int, max_response_bytes: int = 1_048_576, max_header_bytes: int = 65_536) -> AppConfig:
    return AppConfig(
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
        limits=LimitsConfig(
            max_response_bytes=max_response_bytes,
            max_header_bytes=max_header_bytes,
            timeout_seconds=5.0,
        ),
    )


# 1. test_request_connects_to_pinned_ip
def test_request_connects_to_pinned_ip(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key, response_body=b"Hello Secure World")
    try:
        attempts: list[tuple[str, int]] = []
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        config = make_lab_config(server.port)

        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )

        target = Target(scheme="https", hostname="lab.test", port=server.port, path="/test")
        response = transport.request("GET", target)

        assert response.status_code == 200
        assert response.body == b"Hello Secure World"
        assert resolver.calls_for("lab.test") == 1
        assert len(attempts) == 1
        assert_pinned(attempts[0], "127.0.0.1", server.port)
    finally:
        server.close()


# 2. test_system_resolver_never_called_by_transport
def test_system_resolver_never_called_by_transport(monkeypatch, pki, ssl_context_factory):
    def tripwire(*args, **kwargs):
        raise AssertionError("System resolver socket.getaddrinfo must NEVER be called by transport!")

    monkeypatch.setattr(socket, "getaddrinfo", tripwire)

    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        attempts: list[tuple[str, int]] = []
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        config = make_lab_config(server.port)

        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )

        target = Target(scheme="https", hostname="lab.test", port=server.port)
        response = transport.request("GET", target)
        assert response.status_code == 200
        assert len(attempts) == 1
        assert attempts[0] == ("127.0.0.1", server.port)
    finally:
        server.close()


# 3. test_rebinding_control_fails
def test_rebinding_control_fails(pki, ssl_context_factory):
    class BrokenRebindingTransport(PinnedTransport):
        """Test-only broken transport that re-resolves and ignores pinned address."""

        def request(self, method, target, *, headers=None, body=None):
            # Deliberately re-resolve after policy validation and connect to second IP
            answers = self.resolver.resolve(target.hostname, target.port)
            _ = answers
            re_resolved = ("127.0.0.2", target.port)

            sock = self.socket_factory()
            sock.settimeout(self.config.limits.timeout_seconds)
            try:
                sock.connect(re_resolved)
            except OSError:
                pass
            finally:
                sock.close()
            return None

    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        attempts: list[tuple[str, int]] = []
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        config = make_lab_config(server.port)

        broken_transport = BrokenRebindingTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )

        target = Target(scheme="https", hostname="lab.test", port=server.port)
        broken_transport.request("GET", target)

        assert len(attempts) == 1
        # The attempted address was 127.0.0.2, which fails our assert_pinned check against 127.0.0.1
        with pytest.raises(AssertionError, match="Pinning violation"):
            assert_pinned(attempts[0], "127.0.0.1", server.port)
    finally:
        server.close()


# 4. test_default_policy_rejects_loopback
def test_default_policy_rejects_loopback(ssl_context_factory):
    default_config = AppConfig(
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        lab=LabConfig(enabled=False, allow_loopback=False, allowed_hosts=[]),
    )
    attempts: list[tuple[str, int]] = []
    resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    transport = PinnedTransport(
        default_config,
        resolver=resolver,
        socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
        ssl_context_factory=ssl_context_factory,
    )

    target = Target(scheme="https", hostname="lab.test", port=443)
    with pytest.raises(PolicyError) as exc_info:
        transport.request("GET", target)

    assert exc_info.value.reason == "loopback_forbidden"
    # Zero connect attempts made!
    assert len(attempts) == 0


# 5. test_repeated_set_cookie_preserved
def test_repeated_set_cookie_preserved(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    cookie_headers = [
        ("Set-Cookie", "session=abc; Secure; HttpOnly"),
        ("Set-Cookie", "user=alice; Secure"),
        ("Set-Cookie", "theme=dark; Path=/"),
    ]
    server = ThreadedTLSServer(cert, key, response_headers=cookie_headers)
    try:
        attempts: list[tuple[str, int]] = []
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        config = make_lab_config(server.port)

        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )

        target = Target(scheme="https", hostname="lab.test", port=server.port)
        response = transport.request("GET", target)

        cookies = response.get_all("Set-Cookie")
        assert len(cookies) == 3
        assert cookies[0] == "session=abc; Secure; HttpOnly"
        assert cookies[1] == "user=alice; Secure"
        assert cookies[2] == "theme=dark; Path=/"
    finally:
        server.close()


# 6. test_body_truncation
def test_body_truncation(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    large_payload = b"Z" * 5000
    server = ThreadedTLSServer(cert, key, response_body=large_payload)
    try:
        limit = 100
        config = make_lab_config(server.port, max_response_bytes=limit)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        attempts: list[tuple[str, int]] = []

        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )

        target = Target(scheme="https", hostname="lab.test", port=server.port)
        response = transport.request("GET", target)

        assert response.body_truncated is True
        assert len(response.body) == limit
        assert response.body == b"Z" * limit
    finally:
        server.close()


# 7. test_header_injection_rejected and test_oversized_headers_rejected
def test_header_injection_rejected(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        config = make_lab_config(server.port)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target(scheme="https", hostname="lab.test", port=server.port)

        with pytest.raises(ValueError, match="CR/LF or NUL injection"):
            transport.request("GET", target, headers=[("X-Attack", "val\r\nInjected: evil")])

        with pytest.raises(ValueError, match="CR/LF or NUL injection"):
            transport.request("GET", target, headers=[("X-Null", "val\0evil")])
    finally:
        server.close()


def test_oversized_headers_rejected(pki, ssl_context_factory):
    cert, key = pki.cert_files["valid"]
    oversized_headers = [("X-Oversized", "A" * 70_000)]
    server = ThreadedTLSServer(cert, key, response_headers=oversized_headers)
    try:
        config = make_lab_config(server.port, max_header_bytes=65_536)
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        transport = PinnedTransport(config, resolver=resolver, ssl_context_factory=ssl_context_factory)

        target = Target(scheme="https", hostname="lab.test", port=server.port)
        with pytest.raises(ValueError, match="max_header_bytes"):
            transport.request("GET", target)
    finally:
        server.close()


# 8. TLS inspection test suite
def test_tls_inspection_variants(pki, ssl_context_factory):
    resolver = FakeResolver({"lab.test": ["127.0.0.1"]})

    # Case A: Valid cert -> cause ok
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(cert, key)
    try:
        attempts: list[tuple[str, int]] = []
        config = make_lab_config(server.port)
        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )
        target = Target(scheme="https", hostname="lab.test", port=server.port)
        insp = transport.inspect_tls(target)

        assert insp.cause == "ok"
        assert insp.chain_trusted is True
        assert insp.hostname_matches is True
        assert insp.not_before is not None
        assert insp.not_after is not None
        assert insp.certificate_fingerprint is not None
        assert len(attempts) == 1
    finally:
        server.close()

    # Case B: Expired cert -> cause expired, Stage 2 extracts not_after and sends 0 app bytes
    cert_exp, key_exp = pki.cert_files["expired"]
    server_exp = ThreadedTLSServer(cert_exp, key_exp)
    try:
        attempts = []
        config = make_lab_config(server_exp.port)
        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )
        target = Target(scheme="https", hostname="lab.test", port=server_exp.port)
        insp = transport.inspect_tls(target)

        assert insp.cause == "expired"
        assert insp.chain_trusted is False
        assert insp.not_after is not None
        assert insp.certificate_fingerprint is not None
        assert len(attempts) == 2
        # Stage 2 sent 0 application data bytes
        server_exp.wait_for_connections(1)
        assert server_exp.app_bytes_received[-1] == 0
    finally:
        server_exp.close()

    # Case C: Wrong hostname -> cause hostname_mismatch
    cert_wrong, key_wrong = pki.cert_files["wrong_hostname"]
    server_wrong = ThreadedTLSServer(cert_wrong, key_wrong)
    try:
        attempts = []
        config = make_lab_config(server_wrong.port)
        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )
        target = Target(scheme="https", hostname="lab.test", port=server_wrong.port)
        insp = transport.inspect_tls(target)

        assert insp.cause == "hostname_mismatch"
        assert insp.hostname_matches is False
        assert len(attempts) == 2
        server_wrong.wait_for_connections(1)
        assert server_wrong.app_bytes_received[-1] == 0
    finally:
        server_wrong.close()

    # Case D: Self-signed cert -> cause self_signed
    cert_self, key_self = pki.cert_files["self_signed"]
    server_self = ThreadedTLSServer(cert_self, key_self)
    try:
        attempts = []
        config = make_lab_config(server_self.port)
        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )
        target = Target(scheme="https", hostname="lab.test", port=server_self.port)
        insp = transport.inspect_tls(target)

        assert insp.cause == "self_signed"
        assert insp.chain_trusted is False
        assert len(attempts) == 2
        server_self.wait_for_connections(1)
        assert server_self.app_bytes_received[-1] == 0
    finally:
        server_self.close()

    # Case E: Unknown CA -> cause unknown_issuer or untrusted_chain_cause_unknown
    cert_unk, key_unk = pki.cert_files["unknown_ca"]
    server_unk = ThreadedTLSServer(cert_unk, key_unk)
    try:
        attempts = []
        config = make_lab_config(server_unk.port)
        transport = PinnedTransport(
            config,
            resolver=resolver,
            socket_factory=lambda: ObservedSocket(socket.AF_INET, socket.SOCK_STREAM, attempts=attempts),
            ssl_context_factory=ssl_context_factory,
        )
        target = Target(scheme="https", hostname="lab.test", port=server_unk.port)
        insp = transport.inspect_tls(target)

        assert insp.cause in ("unknown_issuer", "untrusted_chain_cause_unknown")
        assert insp.chain_trusted is False
        assert len(attempts) == 2
        server_unk.wait_for_connections(1)
        assert server_unk.app_bytes_received[-1] == 0
    finally:
        server_unk.close()


# 9. Rate limiter unit tests with fake clock
def test_rate_limiter_burst_and_refill():
    current_time = 1000.0

    def fake_clock() -> float:
        return current_time

    limiter = TokenBucketRateLimiter(
        requests_per_second=2.0,
        burst=3,
        clock=fake_clock,
    )
    key = ("https", "lab.test", 443)

    # Burst of 3 allowed immediately
    assert limiter.try_acquire(key) is True
    assert limiter.try_acquire(key) is True
    assert limiter.try_acquire(key) is True

    # 4th blocked/delayed
    assert limiter.try_acquire(key) is False

    # Refill works after advancing clock by 1.0s (adds 2.0 tokens)
    current_time += 1.0
    assert limiter.try_acquire(key) is True
    assert limiter.try_acquire(key) is True
    assert limiter.try_acquire(key) is False


def test_tls_inspection_consumes_two_tokens_on_failure(pki, ssl_context_factory):
    cert_exp, key_exp = pki.cert_files["expired"]
    server_exp = ThreadedTLSServer(cert_exp, key_exp)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        config = make_lab_config(server_exp.port)

        fixed_time = 1000.0
        limiter = TokenBucketRateLimiter(
            requests_per_second=10.0,
            burst=5,
            clock=lambda: fixed_time,
        )
        key = ("https", "lab.test", server_exp.port)
        initial_tokens = limiter.tokens_available(key)
        assert initial_tokens == 5.0

        transport = PinnedTransport(
            config,
            resolver=resolver,
            rate_limiter=limiter,
            ssl_context_factory=ssl_context_factory,
            clock=lambda: fixed_time,
        )
        target = Target(scheme="https", hostname="lab.test", port=server_exp.port)
        _ = transport.inspect_tls(target)

        # Stage 1 consumed 1 token, Stage 2 consumed 1 token -> 2 tokens total
        assert limiter.tokens_available(key) == 3.0
    finally:
        server_exp.close()


# 10. Audit allowlist test
def test_audit_event_allowlist():
    allowed_fields = {
        "timestamp",
        "event_type",
        "hostname",
        "port",
        "pinned_ip",
        "decision",
        "reason_code",
        "status_code",
    }
    actual_fields = {f.name for f in fields(AuditEvent)}
    assert actual_fields == allowed_fields, (
        f"AuditEvent fields violate allowlist: unexpected {actual_fields - allowed_fields}"
    )

    # Ensure no field can store headers, cookies, or body
    forbidden_terms = {"header", "headers", "cookie", "cookies", "body", "payload", "raw"}
    for field_name in actual_fields:
        assert field_name.lower() not in forbidden_terms
