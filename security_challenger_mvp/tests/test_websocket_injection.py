"""Tests for the WebSocket injection check against a real local WS server."""

import base64
import hashlib
import socket
import struct
import threading
from unittest.mock import MagicMock

from challenger.checks.websocket_injection import (
    WebSocketInjectionCheck,
    discover_endpoints,
)
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    ScopeConfig,
    ToggleCheckConfig,
    WebSocketConfig,
)
from challenger.models import FindingStatus, Severity
from challenger.taxonomy import get_rule_definition
from challenger.net.resolver import FakeResolver
from challenger.net.transport import NetworkResponse, PinnedTransport, Target

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _server_frame(payload: bytes) -> bytes:
    header = bytearray([0x81])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack(">H", n))
    else:
        header.append(127)
        header.extend(struct.pack(">Q", n))
    return bytes(header) + payload


class _WSServer:
    """Minimal RFC 6455 server: handshake + optionally echo one text frame."""

    def __init__(self, *, accept: bool = True, echo: bool = True):
        self.accept = accept
        self.echo = echo
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            while True:
                conn, _ = self.sock.accept()
                with conn:
                    conn.settimeout(5)
                    head = b""
                    while b"\r\n\r\n" not in head:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        head += chunk
                    if not self.accept:
                        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        continue
                    key = ""
                    for line in head.decode("latin-1").split("\r\n"):
                        if line.lower().startswith("sec-websocket-key:"):
                            key = line.split(":", 1)[1].strip()
                    accept_val = base64.b64encode(
                        hashlib.sha1((key + _WS_GUID).encode()).digest()
                    ).decode()
                    conn.sendall(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
                        ).encode()
                    )
                    if not self.echo:
                        continue
                    # read one masked client frame, echo payload back
                    first = conn.recv(2)
                    if len(first) < 2:
                        continue
                    length = first[1] & 0x7F
                    if length == 126:
                        (length,) = struct.unpack(">H", conn.recv(2))
                    mask = conn.recv(4)
                    payload = b""
                    while len(payload) < length:
                        payload += conn.recv(length - len(payload))
                    unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                    conn.sendall(_server_frame(unmasked))
        except OSError:
            pass

    def close(self):
        self.sock.close()


def _ctx(endpoints=None, body: bytes = b"", resolver=None, enabled=True) -> "object":
    from challenger.checks.base import CheckContext

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            websocket_injection=WebSocketConfig(enabled=enabled, endpoints=endpoints or []),
        ),
        targets=["https://lab.test/"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)
    return CheckContext(
        run_id="run-ws",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/", query=""),
        response=NetworkResponse(status_code=200, headers=[], body=body, final_url=""),
        config=config,
        transport=transport_mock,
        resolver=resolver,
    )


def test_discover_endpoints():
    body = 'var ws = new WebSocket("wss://lab.test/socket"); let a = "ws://lab.test/chat",'
    found = discover_endpoints(body)
    assert "wss://lab.test/socket" in found
    assert "ws://lab.test/chat" in found


def test_handshake_accepted_and_marker_reflected_is_low_and_honestly_named():
    server = _WSServer(accept=True, echo=True)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        ctx = _ctx(endpoints=[f"ws://lab.test:{server.port}/ws"], resolver=resolver)
        result = WebSocketInjectionCheck().run(ctx)
        finding = result.findings[0]
        assert finding.status == FindingStatus.confirmed
        assert finding.severity == Severity.low
        assert finding.reason_code == "ws_unauthenticated_handshake_echo"
        rationale_lower = finding.rationale.lower()
        assert "handshake" in rationale_lower
        assert "echo" in rationale_lower
        assert "no injection payload" in rationale_lower
        assert "injection surface" not in rationale_lower
        rule = get_rule_definition(finding.rule_id)
        assert rule is not None
        assert "handshake" in rule.name.lower() or "echo" in rule.name.lower()
        assert rule.default_level != "error"
        assert result.observations[0].evidence["marker_reflected"] is True
    finally:
        server.close()


def test_handshake_accepted_without_reflection_is_informational():
    server = _WSServer(accept=True, echo=False)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        ctx = _ctx(endpoints=[f"ws://lab.test:{server.port}/ws"], resolver=resolver)
        result = WebSocketInjectionCheck().run(ctx)
        finding = result.findings[0]
        assert finding.status == FindingStatus.confirmed
        assert finding.severity == Severity.informational
        assert finding.reason_code == "ws_handshake_accepted_no_auth"
        assert "feed" in finding.rationale.lower()
    finally:
        server.close()


def test_handshake_rejected_is_rejected_finding():
    server = _WSServer(accept=False)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        ctx = _ctx(endpoints=[f"ws://lab.test:{server.port}/ws"], resolver=resolver)
        result = WebSocketInjectionCheck().run(ctx)
        assert result.findings[0].status == FindingStatus.rejected
        assert result.findings[0].reason_code == "ws_handshake_refused"
    finally:
        server.close()


def test_out_of_scope_endpoint_never_dialed():
    resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
    ctx = _ctx(endpoints=["ws://evil.example:9999/ws"], resolver=resolver)
    result = WebSocketInjectionCheck().run(ctx)
    assert result.findings == []
    assert result.observations == []


def test_discovery_from_response_body():
    server = _WSServer(accept=True, echo=True)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        body = f'new WebSocket("ws://lab.test:{server.port}/rt")'.encode()
        ctx = _ctx(body=body, resolver=resolver)
        result = WebSocketInjectionCheck().run(ctx)
        assert result.findings[0].status == FindingStatus.confirmed
    finally:
        server.close()


def test_disabled_by_default():
    ctx = _ctx(enabled=False)
    assert WebSocketInjectionCheck().run(ctx).findings == []


# ------------------------------------------------------------- refute adoption


def _sqli_ctx(refute: bool):
    from challenger.checks.base import CheckContext
    from challenger.config import SQLiCheckConfig, VerificationConfig

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sqli=SQLiCheckConfig(enabled=True, parameters=["q"]),
        ),
        verification=VerificationConfig(refute_votes_enabled=refute),
        targets=["https://lab.test/p?q=1"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)

    def behavior(method, target):
        import urllib.parse

        q = urllib.parse.parse_qs(target.query).get("q", [""])[0]
        if q == "1":
            body = b"<html>clean</html>"  # baseline
        elif q == "'" or "OR" in q.upper():
            body = b"<html>sqlite error near syntax</html>"  # attack probe
        else:
            body = b"<html>sqlite error near syntax</html>"  # errors on ANY input
        return NetworkResponse(status_code=200, headers=[], body=body, final_url="")

    transport_mock.request.side_effect = behavior
    return CheckContext(
        run_id="run-a",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/p", query="q=1"),
        response=None,
        config=config,
        transport=transport_mock,
    )


def test_sqli_refuted_when_neutral_input_also_errors():
    from challenger.checks.sqli_error_based import SQLiErrorBasedCheck

    result = SQLiErrorBasedCheck().run(_sqli_ctx(refute=True))
    sig_findings = [
        f for f in result.findings if f.rule_id == "sqli_error_based"
    ]
    assert sig_findings[0].status == FindingStatus.rejected
    assert sig_findings[0].reason_code == "sqli_error_signature_detected_refuted"
    votes = result.observations[0].evidence["refute_votes"]
    assert any(v["reproduced_signal"] for v in votes)


def test_sqli_confirmed_when_refute_disabled():
    from challenger.checks.sqli_error_based import SQLiErrorBasedCheck

    result = SQLiErrorBasedCheck().run(_sqli_ctx(refute=False))
    sig_findings = [
        f for f in result.findings if f.rule_id == "sqli_error_based"
    ]
    assert sig_findings[0].status == FindingStatus.confirmed
    assert sig_findings[0].reason_code == "sqli_error_signature_detected"


def _ssti_ctx(refute: bool, evaluate_all: bool):
    from challenger.checks.base import CheckContext
    from challenger.config import ParamProbeCheckConfig, VerificationConfig

    config = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=["lab.test"],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [443]},
        ),
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            ssti=ParamProbeCheckConfig(enabled=True, parameters=["q"]),
        ),
        verification=VerificationConfig(refute_votes_enabled=refute),
        targets=["https://lab.test/p?q=1"],
    )
    transport_mock = MagicMock(spec=PinnedTransport)

    def behavior(method, target):
        import urllib.parse

        q = urllib.parse.parse_qs(target.query).get("q", [""])[0]
        if q == "1":
            body = "<html>clean</html>"
        elif "{{97*89}}" in q:
            body = "<html>result: 8633</html>"  # first pair evaluated
        elif "{{71*83}}" in q:
            body = "<html>result: 5893</html>"  # second pair evaluated
        elif evaluate_all:
            body = "<html>result: 8633 and 5893</html>"  # page noise contains both
        else:
            body = "<html>clean</html>"
        return NetworkResponse(status_code=200, headers=[], body=body.encode(), final_url="")

    transport_mock.request.side_effect = behavior
    return CheckContext(
        run_id="run-s",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/p", query="q=1"),
        response=None,
        config=config,
        transport=transport_mock,
    )


def test_ssti_confirmed_when_refute_passes():
    from challenger.checks.ssti import SSTICheck

    result = SSTICheck().run(_ssti_ctx(refute=True, evaluate_all=False))
    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed
    assert confirmed[0].reason_code == "ssti_arithmetic_evaluated"


def test_ssti_refuted_when_expected_results_appear_without_payload():
    from challenger.checks.ssti import SSTICheck

    result = SSTICheck().run(_ssti_ctx(refute=True, evaluate_all=True))
    ssti_findings = [f for f in result.findings if f.rule_id == "ssti_arithmetic_evaluation"]
    assert ssti_findings[0].status == FindingStatus.rejected
    assert ssti_findings[0].reason_code == "ssti_arithmetic_evaluated_refuted"
