import socket
import ssl
import threading
import time
from pathlib import Path
import pytest

from challenger.audit import AuditLog
from challenger.config import AppConfig, AuthorizationConfig, LabConfig, LimitsConfig, ScopeConfig
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from tests.fixtures.tls_server import PKIFixture, ThreadedTLSServer


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> PKIFixture:
    tmp_path = tmp_path_factory.mktemp("pki_timeouts")
    return PKIFixture(tmp_path)


def test_timeout_a_server_accepts_but_never_responds(pki):
    """Scenario (a): Server accepts connection and TLS handshake but never sends HTTP response.

    Must fail cleanly with total_deadline_exceeded or read_timeout, never hang.
    """
    cert, key = pki.cert_files["valid"]
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(5)
    port = srv_sock.getsockname()[1]

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

    stop_event = threading.Event()

    def handle():
        try:
            raw_client, _ = srv_sock.accept()
            tls_client = ssl_ctx.wrap_socket(raw_client, server_side=True)
            # Read request, but NEVER send response
            try:
                tls_client.recv(4096)
            except Exception:
                pass
            stop_event.wait(2.0)
            tls_client.close()
        except Exception:
            pass
        finally:
            srv_sock.close()

    t = threading.Thread(target=handle, daemon=True)
    t.start()

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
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
            timeout_seconds=0.6,
            connect_timeout_seconds=2.0,
        ),
        targets=[f"https://lab.test:{port}/"],
    )

    def test_ssl_ctx():
        c = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        c.check_hostname = True
        return c

    audit_log = AuditLog()
    transport = PinnedTransport(
        config,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=test_ssl_ctx,
        audit_log=audit_log,
    )

    t0 = time.time()
    with pytest.raises(TimeoutError) as exc_info:
        transport.request("GET", Target("https", "lab.test", port))
    elapsed = time.time() - t0

    stop_event.set()
    assert elapsed < 2.0, f"Request took too long: {elapsed}s"
    assert str(exc_info.value) in ("total_deadline_exceeded", "read_timeout")
    assert any(e.reason_code in ("total_deadline_exceeded", "read_timeout") for e in audit_log.events)


def test_timeout_b_slow_body_streams_past_total_deadline(pki):
    """Scenario (b): Server streams body chunks slowly past the total deadline.

    Must raise total_deadline_exceeded, close socket, and avoid resource leaks.
    """
    cert, key = pki.cert_files["valid"]
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(5)
    port = srv_sock.getsockname()[1]

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

    stop_event = threading.Event()

    def handle():
        try:
            raw_client, _ = srv_sock.accept()
            tls_client = ssl_ctx.wrap_socket(raw_client, server_side=True)
            tls_client.recv(4096)
            # Send chunked header
            tls_client.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            # Send chunks slowly
            for _ in range(10):
                if stop_event.is_set():
                    break
                tls_client.sendall(b"5\r\nHELLO\r\n")
                time.sleep(0.3)
            tls_client.close()
        except Exception:
            pass
        finally:
            srv_sock.close()

    t = threading.Thread(target=handle, daemon=True)
    t.start()

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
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
            timeout_seconds=0.5,
            connect_timeout_seconds=2.0,
        ),
        targets=[f"https://lab.test:{port}/"],
    )

    def test_ssl_ctx():
        c = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        c.check_hostname = True
        return c

    audit_log = AuditLog()
    transport = PinnedTransport(
        config,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=test_ssl_ctx,
        audit_log=audit_log,
    )

    t0 = time.time()
    with pytest.raises(TimeoutError) as exc_info:
        transport.request("GET", Target("https", "lab.test", port))
    elapsed = time.time() - t0

    stop_event.set()
    assert elapsed < 2.0, f"Request took too long: {elapsed}s"
    assert str(exc_info.value) == "total_deadline_exceeded"
    err_events = [e for e in audit_log.events if e.event_type == "request_error"]
    assert len(err_events) == 1
    assert err_events[0].reason_code == "total_deadline_exceeded"


def test_timeout_c_server_delays_tls_handshake_beyond_connect_timeout(pki):
    """Scenario (c): Server accepts TCP connect but delays TLS handshake beyond connect_timeout.

    Must raise TimeoutError('connect_timeout') and record connect_timeout in audit log.
    """
    raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_srv.bind(("127.0.0.1", 0))
    raw_srv.listen(5)
    port = raw_srv.getsockname()[1]

    stop_event = threading.Event()

    def handle():
        try:
            client, _ = raw_srv.accept()
            # Do NOT complete TLS handshake; sleep past connect_timeout
            stop_event.wait(1.5)
            client.close()
        except Exception:
            pass
        finally:
            raw_srv.close()

    t = threading.Thread(target=handle, daemon=True)
    t.start()

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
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
            timeout_seconds=5.0,  # Total deadline is large
            connect_timeout_seconds=0.4,  # Connect timeout is short
        ),
        targets=[f"https://lab.test:{port}/"],
    )

    def test_ssl_ctx():
        c = ssl.create_default_context(cafile=str(pki.ca_cert_path))
        c.check_hostname = True
        return c

    audit_log = AuditLog()
    transport = PinnedTransport(
        config,
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
        ssl_context_factory=test_ssl_ctx,
        audit_log=audit_log,
    )

    t0 = time.time()
    with pytest.raises(TimeoutError) as exc_info:
        transport.request("GET", Target("https", "lab.test", port))
    elapsed = time.time() - t0

    stop_event.set()
    assert elapsed < 2.0, f"Connect timeout should trigger quickly: {elapsed}s"
    assert str(exc_info.value) == "connect_timeout"
    err_events = [e for e in audit_log.events if e.event_type == "request_error"]
    assert len(err_events) == 1
    assert err_events[0].reason_code == "connect_timeout"


def test_timeout_d_normal_fast_server_unaffected(pki):
    """Scenario (d): Fast normal server responds immediately and is unaffected by timeouts."""
    cert, key = pki.cert_files["valid"]
    server = ThreadedTLSServer(
        cert,
        key,
        response_status=200,
        response_headers=[("Content-Type", "text/plain")],
        response_body=b"FAST OK",
    )
    try:
        config = AppConfig(
            authorization=AuthorizationConfig(acknowledged=True),
            scope=ScopeConfig(
                allowed_hosts=["lab.test"],
                allowed_schemes=["https"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            lab=LabConfig(
                enabled=True,
                allow_loopback=True,
                allowed_hosts=["lab.test"],
                allowed_ports_by_scheme={"https": [server.port]},
            ),
            limits=LimitsConfig(
                timeout_seconds=5.0,
                connect_timeout_seconds=2.0,
            ),
            targets=[f"https://lab.test:{server.port}/"],
        )

        def test_ssl_ctx():
            c = ssl.create_default_context(cafile=str(pki.ca_cert_path))
            c.check_hostname = True
            return c

        audit_log = AuditLog()
        transport = PinnedTransport(
            config,
            resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
            ssl_context_factory=test_ssl_ctx,
            audit_log=audit_log,
        )

        resp = transport.request("GET", Target("https", "lab.test", server.port))
        assert resp.status_code == 200
        assert resp.body == b"FAST OK"
        success_events = [e for e in audit_log.events if e.decision == "success"]
        assert len(success_events) == 1
    finally:
        server.close()
