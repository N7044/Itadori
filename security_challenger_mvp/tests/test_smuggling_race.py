"""Tests for request smuggling (#3) and race condition (#4) checks."""

from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time

import pytest

from challenger.checks.base import CheckContext
from challenger.checks.race_condition import RaceConditionCheck
from challenger.checks.request_smuggling import RequestSmugglingCheck, _hangs
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    HeaderCheckConfig,
    LabConfig,
    RaceConditionConfig,
    RequestSmugglingConfig,
    ScopeConfig,
    VerificationConfig,
)
from challenger.fixtures.tls_server import PKIFixture
from challenger.models import FindingStatus
from challenger.net.rawhttp import build_http_request, open_raw_socket, roundtrip
from challenger.net.resolver import FakeResolver
from challenger.net.transport import PinnedTransport, Target
from challenger.runner import run_scan


@pytest.fixture(scope="module")
def pki():
    with tempfile.TemporaryDirectory() as td:
        yield PKIFixture(Path(td))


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

def test_smuggling_candidate_when_both_probes_consistently_hang():
    """Server simulates a desynced pair: normal request answers instantly,
    but any request carrying BOTH Content-Length and Transfer-Encoding hangs
    across repetitions. Timing alone must stop at candidate (not confirmed)."""

    def handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                # backend hangs waiting for bytes that never complete
                threading.Event().wait(2.5)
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
                enabled=True, timeout_seconds=1.0, delay_threshold_seconds=0.5, repetitions=2
            )
        )
        result = RequestSmugglingCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    candidates = [f for f in result.findings if f.status == FindingStatus.candidate]
    assert candidates, [f.reason_code for f in result.findings]
    assert candidates[0].reason_code == "desync_timing_differential"
    assert candidates[0].severity is None
    assert not [f for f in result.findings if f.status == FindingStatus.confirmed]
    ev = result.observations[0].evidence
    assert ev["repetitions"] == 2
    assert len(ev["rounds"]) == 2
    assert ev["clte"]["timed_out"] is True
    assert ev["tecl"]["timed_out"] is True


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


def test_rawhttp_roundtrip_sets_timed_out_true_on_silent_read_timeout():
    """roundtrip() must report timed_out=True when read_until_idle hits socket.timeout with 0 bytes."""

    def silent_handler(conn):
        try:
            _read_request(conn)
            conn.settimeout(3.0)
            try:
                conn.recv(1)
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(silent_handler)
    try:
        sock = open_raw_socket(
            host="127.0.0.1", ip="127.0.0.1", port=server.port,
            use_tls=False, timeout=0.3,
        )
        try:
            req = build_http_request("GET", "/", "127.0.0.1", headers=[("Connection", "close")])
            resp = roundtrip(sock, req, idle_timeout=0.3)
        finally:
            sock.close()
    finally:
        server.close()

    assert resp.timed_out is True
    assert resp.status_code is None
    assert resp.error is None


def test_smuggling_slow_500_response_is_not_confirmed():
    """Fix 5 case (b): a server answering HTTP 500 after >= threshold must NOT be confirmed."""

    def slow_500_handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                time.sleep(0.9)
                conn.sendall(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr"
                )
                return
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(slow_500_handler)
    try:
        checks = ChecksConfig(
            request_smuggling=RequestSmugglingConfig(
                enabled=True, timeout_seconds=1.5, delay_threshold_seconds=0.5
            )
        )
        result = RequestSmugglingCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    assert result.findings[0].status == FindingStatus.rejected
    assert not [f for f in result.findings if f.status == FindingStatus.confirmed]


def test_smuggling_single_hang_not_consistent_is_inconclusive():
    """Fix 5 case (c): hanging only once per probe and answering next time must NOT confirm."""
    lock = threading.Lock()
    probe_counts = {"clte": 0, "tecl": 0}

    def transient_handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                is_tecl = b"content-length: 15" in head
                key = "tecl" if is_tecl else "clte"
                with lock:
                    probe_counts[key] += 1
                    attempt = probe_counts[key]
                if attempt == 1:
                    threading.Event().wait(2.0)
                    return
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TCPServer(transient_handler)
    try:
        checks = ChecksConfig(
            request_smuggling=RequestSmugglingConfig(
                enabled=True, timeout_seconds=1.0, delay_threshold_seconds=0.5
            )
        )
        result = RequestSmugglingCheck().run(_ctx(server.port, checks))
    finally:
        server.close()

    assert result.findings[0].status == FindingStatus.inconclusive
    assert result.findings[0].reason_code == "inconsistent_timing_across_repetitions"


class _TLSTCPServer:
    """Minimal raw TLS-capable HTTP server on 127.0.0.1 for runner re-verification tests."""

    def __init__(self, cert_file: str, key_file: str, handler):
        self.handler = handler
        self.raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.raw_sock.bind(("127.0.0.1", 0))
        self.raw_sock.listen(32)
        self.port = self.raw_sock.getsockname()[1]
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                self.raw_sock.settimeout(0.2)
                conn, _ = self.raw_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, raw_conn):
        try:
            tls_conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
        except OSError:
            try:
                raw_conn.close()
            except OSError:
                pass
            return
        self.handler(tls_conn)

    def close(self):
        self._stop.set()
        try:
            self.raw_sock.close()
        except OSError:
            pass


def _runner_smuggling_cfg(port: int, *, timing_reverify: bool) -> AppConfig:
    from challenger.config import SensitivePathsConfig, ToggleCheckConfig

    return AppConfig(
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
        checks=ChecksConfig(
            headers=HeaderCheckConfig(enabled=False),
            cookies=ToggleCheckConfig(enabled=False),
            cors=ToggleCheckConfig(enabled=False),
            tls_certificate=ToggleCheckConfig(enabled=False),
            sensitive_paths=SensitivePathsConfig(enabled=False),
            request_smuggling=RequestSmugglingConfig(
                enabled=True, timeout_seconds=1.0, delay_threshold_seconds=0.5
            ),
        ),
        verification=VerificationConfig(timing_reverify_enabled=timing_reverify),
        targets=[f"https://lab.test:{port}/"],
    )


def test_smuggling_reverify_promotes_consistent_candidate_only_when_enabled(pki):
    """Fix 5 case (d): timing alone yields candidate; serial re-verify promotes to confirmed."""

    def desync_handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                threading.Event().wait(2.0)
                return
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TLSTCPServer(*pki.cert_files["valid"], desync_handler)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        cfg_no = _runner_smuggling_cfg(server.port, timing_reverify=False)
        tp_no = PinnedTransport(
            cfg_no,
            resolver=resolver,
            ssl_context_factory=lambda: ssl.create_default_context(cafile=pki.ca_cert_path),
        )
        rep_no = run_scan(cfg_no, transport=tp_no)
        f_no = [f for f in rep_no.findings if f.rule_id == "request_smuggling_desync"]
        assert len(f_no) == 1
        assert f_no[0].status == FindingStatus.candidate
        assert f_no[0].severity is None

        cfg_yes = _runner_smuggling_cfg(server.port, timing_reverify=True)
        tp_yes = PinnedTransport(
            cfg_yes,
            resolver=resolver,
            ssl_context_factory=lambda: ssl.create_default_context(cafile=pki.ca_cert_path),
        )
        rep_yes = run_scan(cfg_yes, transport=tp_yes)
        f_yes = [f for f in rep_yes.findings if f.rule_id == "request_smuggling_desync"]
        assert len(f_yes) == 1
        assert f_yes[0].status == FindingStatus.confirmed
        assert f_yes[0].severity.value == "high"
    finally:
        server.close()


def test_smuggling_reverify_downgrades_non_reproducing_candidate(pki):
    """If consistent candidate in initial pass fails to reproduce during serial re-verify, reject it."""
    lock = threading.Lock()
    state = {"probes": 0}

    def transient_two_round_handler(conn):
        try:
            data = _read_request(conn)
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding" in head and b"content-length" in head:
                with lock:
                    state["probes"] += 1
                    n = state["probes"]
                # First 4 probes (2 rounds * 2 probes) hang; subsequent serial re-verify answers cleanly.
                if n <= 4:
                    threading.Event().wait(2.0)
                    return
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        finally:
            try:
                conn.close()
            except OSError:
                pass

    server = _TLSTCPServer(*pki.cert_files["valid"], transient_two_round_handler)
    try:
        resolver = FakeResolver({"lab.test": ["127.0.0.1"]})
        cfg = _runner_smuggling_cfg(server.port, timing_reverify=True)
        tp = PinnedTransport(
            cfg,
            resolver=resolver,
            ssl_context_factory=lambda: ssl.create_default_context(cafile=pki.ca_cert_path),
        )
        rep = run_scan(cfg, transport=tp)
        f = [f for f in rep.findings if f.rule_id == "request_smuggling_desync"]
        assert len(f) == 1
        assert f[0].status == FindingStatus.rejected
        assert f[0].reason_code == "desync_timing_differential_reverify_failed"
    finally:
        server.close()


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
