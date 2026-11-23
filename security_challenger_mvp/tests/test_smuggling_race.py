"""Tests for request smuggling (#3) and race condition (#4) checks."""

import socket
import threading

from challenger.checks.base import CheckContext
from challenger.checks.race_condition import RaceConditionCheck
from challenger.checks.request_smuggling import RequestSmugglingCheck, _hangs
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    RaceConditionConfig,
    RequestSmugglingConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import Target


class _TCPServer:
    """Minimal raw HTTP server for framing/timing tests."""

    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self.handler, args=(conn,), daemon=True
            ).start()

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def _read_request(conn: socket.socket) -> bytes:
    conn.settimeout(2.0)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, OSError):
        pass
    return data


def _ctx(port: int, checks: ChecksConfig) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["127.0.0.1"]),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["127.0.0.1"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        checks=checks,
        targets=[f"https://127.0.0.1:{port}/"],
    )
    resolver = FakeResolver({"127.0.0.1": ["127.0.0.1"]})
    return CheckContext(
        run_id="run1",
        # The raw probes run plain HTTP against the test server; the config
        # target only satisfies AppConfig validation.
        target=Target(scheme="http", hostname="127.0.0.1", port=port, path="/"),
        response=None,
        config=cfg,
        transport=object(),  # non-None marker; raw sockets do the real work
        resolver=resolver,
    )


# ---------- request smuggling ----------

def test_smuggling_confirmed_when_both_probes_hang():
    """Server simulates a desynced pair: normal request answers instantly,
    but any request carrying BOTH Content-Length and Transfer-Encoding hangs."""

    def handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                # backend hangs waiting for bytes that never complete
                conn.settimeout(8.0)
                try:
                    conn.recv(1)  # blocks; client-side idle timeout fires first
                except OSError:
                    pass
                return
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(handler)
    try:
        checks = ChecksConfig(
            request_smuggling=RequestSmugglingConfig(
                enabled=True, timeout_seconds=2.0, delay_threshold_seconds=1.0
            )
        )
        result = RequestSmugglingCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, [f.reason_code for f in result.findings]
    assert confirmed[0].reason_code == "desync_timing_differential"


def test_smuggling_rejected_when_server_consistent():
    def handler(conn):
        try:
            _read_request(conn)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        finally:
            conn.close()

    server = _TCPServer(handler)
    try:
        checks = ChecksConfig(
            request_smuggling=RequestSmugglingConfig(
                enabled=True, timeout_seconds=2.0, delay_threshold_seconds=1.0
            )
        )
        result = RequestSmugglingCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    assert result.findings[0].status == FindingStatus.rejected


def test_hangs_logic():
    base = {"elapsed_seconds": 0.1, "timed_out": False, "error": None}
    assert _hangs({"elapsed_seconds": 5.0, "timed_out": True, "error": None}, base, 3.0)
    assert _hangs({"elapsed_seconds": 3.5, "timed_out": False, "error": None}, base, 3.0)
    assert not _hangs({"elapsed_seconds": 0.2, "timed_out": False, "error": None}, base, 3.0)
    assert not _hangs({"elapsed_seconds": 0.0, "timed_out": False, "error": "reset"}, base, 3.0)


def test_smuggling_edge_rejection_pattern_is_rejected():
    """The Cloudflare pattern from all three production targets: baseline 308
    redirect, both probes answered 400 by the edge, CL.TE direction slow.
    Edge 4xx on BOTH probes means no back-end framing split — reject, never
    report as inconclusive desync noise."""
    import time

    def handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                if b"content-length: 6" in head:  # CL.TE probe: edge filters slowly
                    time.sleep(1.5)
                conn.sendall(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                return
            conn.sendall(
                b"HTTP/1.1 308 Permanent Redirect\r\nContent-Length: 0\r\nLocation: /x\r\nConnection: close\r\n\r\n"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(handler)
    try:
        checks = ChecksConfig(
            request_smuggling=RequestSmugglingConfig(
                enabled=True, timeout_seconds=3.0, delay_threshold_seconds=1.0
            )
        )
        result = RequestSmugglingCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    assert result.findings[0].status == FindingStatus.rejected
    assert result.findings[0].reason_code == "edge_rejected_both_probes"


def test_smuggling_error_when_unresolvable():
    checks = ChecksConfig(
        request_smuggling=RequestSmugglingConfig(enabled=True)
    )
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=checks,
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=object(),
        resolver=FakeResolver({}),  # no answers -> resolve fails
    )
    result = RequestSmugglingCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.error


# ---------- race condition ----------

def test_race_confirmed_single_use_success_multiple_times():
    successes = {"count": 0}

    def handler(conn):
        try:
            _read_request(conn)
            # drain body byte(s) that arrive after the barrier release
            conn.settimeout(1.0)
            try:
                conn.recv(64)
            except OSError:
                pass
            successes["count"] += 1
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nredeemed"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(handler)
    try:
        checks = ChecksConfig(
            race_condition=RaceConditionConfig(
                enabled=True,
                path="/redeem",
                requests=5,
                expect_single_success=True,
                timeout_seconds=3.0,
            )
        )
        result = RaceConditionCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    confirmed = [f for f in result.findings if f.status == FindingStatus.confirmed]
    assert confirmed, [f.reason_code for f in result.findings]
    assert confirmed[0].reason_code == "single_use_action_succeeded_multiple_times"
    obs = result.observations[0]
    assert obs.evidence["success_count"] >= 2


def test_race_rejected_when_only_one_succeeds():
    lock = threading.Lock()
    state = {"served": False}

    def handler(conn):
        try:
            _read_request(conn)
            conn.settimeout(1.0)
            try:
                conn.recv(64)
            except OSError:
                pass
            with lock:
                first = not state["served"]
                state["served"] = True
            if first:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nredeemed"
                )
            else:
                conn.sendall(
                    b"HTTP/1.1 409 Conflict\r\nContent-Length: 5\r\nConnection: close\r\n\r\nused!"
                )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(handler)
    try:
        checks = ChecksConfig(
            race_condition=RaceConditionConfig(
                enabled=True,
                path="/redeem",
                requests=5,
                expect_single_success=True,
                timeout_seconds=3.0,
            )
        )
        result = RaceConditionCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    assert result.findings[0].status == FindingStatus.rejected


def test_race_inconclusive_without_endpoint():
    checks = ChecksConfig(race_condition=RaceConditionConfig(enabled=True))
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["lab.test"]),
        checks=checks,
        targets=["https://lab.test"],
    )
    ctx = CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="lab.test", port=443, path="/"),
        response=None,
        config=cfg,
        transport=object(),
        resolver=FakeResolver({"lab.test": ["127.0.0.1"]}),
    )
    result = RaceConditionCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.inconclusive
    assert result.findings[0].reason_code == "no_endpoint_configured"
