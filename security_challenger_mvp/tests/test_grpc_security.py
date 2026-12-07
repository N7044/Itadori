"""Tests for the native gRPC security check (HTTP/2 + server reflection).

Runs a real in-process h2c HTTP/2 server (hyper-h2, server side) so the
probe is exercised against a live socket — no mocks of the wire protocol.
"""
import socket
import threading

import pytest

h2 = pytest.importorskip("h2")
import h2.config
import h2.connection

from challenger.checks.base import CheckContext
from challenger.checks.grpc_security import (
    GRPCSecurityCheck,
    _encode_len_field,
    encode_reflection_list_services_request,
    grpc_frame,
    parse_service_names,
    unframe_grpc,
)
from challenger.config import AppConfig
from challenger.models import FindingStatus
from challenger.net.transport import Target


def encode_service_list_response(names: list[str]) -> bytes:
    """ServerReflectionResponse { list_services_response: { service: [{name}] } }"""
    entries = b"".join(
        _encode_len_field(1, _encode_len_field(1, n.encode("utf-8"))) for n in names
    )
    return _encode_len_field(4, entries)


class H2Server(threading.Thread):
    """Minimal h2c HTTP/2 server answering (or refusing) reflection calls."""

    def __init__(self, response_body: bytes | None, grpc_status: str):
        super().__init__(daemon=True)
        self._response_msg = response_body
        self._grpc_status = grpc_status
        self._ready = threading.Event()
        self.port: int | None = None

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(15)
        self.port = srv.getsockname()[1]
        self._ready.set()
        try:
            conn_sock, _ = srv.accept()
        except socket.timeout:
            srv.close()
            return
        conn_sock.settimeout(15)
        config = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        conn_sock.sendall(conn.data_to_send())
        try:
            while True:
                data = conn_sock.recv(65535)
                if not data:
                    break
                events = conn.receive_data(data)
                for event in events:
                    if type(event).__name__ == "StreamEnded":
                        sid = event.stream_id
                        conn.send_headers(
                            sid,
                            [(":status", "200"), ("content-type", "application/grpc")],
                        )
                        if self._response_msg is not None:
                            conn.send_data(sid, grpc_frame(self._response_msg))
                        conn.send_headers(
                            sid,
                            [("grpc-status", self._grpc_status)],
                            end_stream=True,
                        )
                out = conn.data_to_send()
                if out:
                    conn_sock.sendall(out)
                if any(type(e).__name__ == "StreamEnded" for e in events):
                    break
        except Exception:
            pass
        finally:
            # Graceful close: half-close our write side and drain any client
            # bytes still in flight. Closing with unread receive data makes
            # Windows RST the connection and randomly kills the client probe.
            try:
                conn_sock.shutdown(socket.SHUT_WR)
                while conn_sock.recv(65535):
                    pass
            except Exception:
                pass
            conn_sock.close()
            srv.close()


class HTTP1Server(threading.Thread):
    """Plain HTTP/1.1 server — proves non-gRPC targets produce no finding."""

    def __init__(self):
        super().__init__(daemon=True)
        self._ready = threading.Event()
        self.port: int | None = None

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(15)
        self.port = srv.getsockname()[1]
        self._ready.set()
        try:
            conn, _ = srv.accept()
            conn.settimeout(5)
            conn.recv(65535)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            # Graceful close (same reason as H2Server above): half-close and
            # drain so Windows doesn't RST with the response still in flight.
            try:
                conn.shutdown(socket.SHUT_WR)
                while conn.recv(65535):
                    pass
            except Exception:
                pass
            conn.close()
        except Exception:
            pass
        finally:
            srv.close()


class _StubResolver:
    def resolve(self, host, port):
        return ["127.0.0.1"]


def _ctx(port: int, enabled: bool = True, scheme: str = "http") -> CheckContext:
    # AppConfig validates targets must be https; the CheckContext Target is
    # what the check actually reads, so the config carries an https target
    # while the ctx target exercises the plaintext h2c path.
    config = AppConfig(
        authorization={"acknowledged": True},
        scope={
            "allowed_hosts": ["grpc.test"],
            "allowed_schemes": ["https"],
            "allowed_ports_by_scheme": {"https": [port]},
        },
        lab={"enabled": True, "allow_loopback": True,
             "allowed_hosts": ["grpc.test"],
             "allowed_ports_by_scheme": {"https": [port]}},
        targets=[f"https://grpc.test:{port}/"],
        checks={"grpc_security": {"enabled": enabled}},
    )
    return CheckContext(
        run_id="run-grpc-test",
        target=Target(scheme=scheme, hostname="grpc.test", port=port, path="/"),
        response=None,
        config=config,
        transport=None,
        resolver=_StubResolver(),
    )


def test_protobuf_roundtrip_service_names():
    msg = encode_service_list_response(["my.v1.Users", "my.v1.Orders"])
    assert parse_service_names(msg) == ["my.v1.Users", "my.v1.Orders"]


def test_reflection_request_encoding():
    # field 7 (list_services), wire type 2, empty string
    assert encode_reflection_list_services_request() == b"\x3a\x00"


def test_grpc_framing_roundtrip():
    payload = b"\x0a\x05hello"
    framed = grpc_frame(payload)
    assert framed[:5] == b"\x00\x00\x00\x00\x07"
    assert unframe_grpc(framed) == [payload]


def test_reflection_enabled_confirmed_with_plaintext():
    server = H2Server(encode_service_list_response(["my.v1.Users", "grpc.reflection.v1alpha.ServerReflection"]), "0")
    server.start()
    server._ready.wait(5)
    try:
        result = GRPCSecurityCheck().run(_ctx(server.port))
    finally:
        server.join(5)

    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    rules = {f.rule_id for f in confirmed}
    assert "grpc_reflection_enabled" in rules
    assert "grpc_plaintext" in rules  # scheme http => cleartext h2c
    reflection = next(f for f in confirmed if f.rule_id == "grpc_reflection_enabled")
    assert "2 service(s)" in reflection.rationale
    obs = result.observations[0]
    assert obs.evidence["grpc_status"] == "0"
    assert "my.v1.Users" in obs.evidence["services"]


def test_reflection_disabled_rejected():
    server = H2Server(None, "12")  # UNIMPLEMENTED
    server.start()
    server._ready.wait(5)
    try:
        result = GRPCSecurityCheck().run(_ctx(server.port))
    finally:
        server.join(5)

    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.status == FindingStatus.rejected
    assert f.reason_code == "grpc_reflection_disabled"


def test_non_grpc_server_no_finding():
    server = HTTP1Server()
    server.start()
    server._ready.wait(5)
    try:
        result = GRPCSecurityCheck().run(_ctx(server.port))
    finally:
        server.join(5)

    assert result.findings == []
    assert len(result.observations) == 1
    assert "error" in result.observations[0].evidence


def test_check_disabled_noop():
    result = GRPCSecurityCheck().run(_ctx(1, enabled=False))
    assert result.findings == []
    assert result.observations == []


def test_grpc_security_runs_once_per_origin_in_runner(monkeypatch):
    from unittest.mock import MagicMock
    from challenger.audit import AuditLog
    from challenger.checks.base import CheckResult
    from challenger.config import AuthorizationConfig, ChecksConfig, GRPCSecurityConfig, ScopeConfig, ToggleCheckConfig
    from challenger.net.resolver import FakeResolver
    from challenger.net.transport import NetworkResponse, PinnedTransport
    from challenger.runner import run_scan

    calls = 0

    def _spy_run(self, ctx):
        nonlocal calls
        calls += 1
        return CheckResult()

    monkeypatch.setattr(GRPCSecurityCheck, "run", _spy_run)

    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"], allowed_schemes=["https"], allowed_ports_by_scheme={"https": [443]}),
        checks=ChecksConfig(
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            grpc_security=GRPCSecurityConfig(enabled=True),
        ),
        targets=["https://lab.test/a", "https://lab.test/b", "https://lab.test/c"],
    )
    transport = MagicMock(spec=PinnedTransport)
    transport.audit_log = AuditLog()
    transport.ssl_context_factory = None
    transport.resolver = FakeResolver({"lab.test": ["93.184.216.34"]})
    transport.request.return_value = NetworkResponse(status_code=200, headers=[("Content-Type", "text/html")], body=b"<html></html>", final_url="https://lab.test/")

    run_scan(cfg, transport=transport, run_id="run-d8-grpc")
    assert calls == 1
