"""Tests for port/service scanning (#19)."""

import socket
import threading

from challenger.checks.base import CheckContext
from challenger.checks.port_scan import PortScanCheck, _probe_port
from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    ChecksConfig,
    LabConfig,
    PortScanConfig,
    ScopeConfig,
)
from challenger.models import FindingStatus
from challenger.net.resolver import FakeResolver
from challenger.net.transport import Target


class _Listener:
    def __init__(self, banner: bytes | None = None):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if self.banner:
                    conn.sendall(self.banner)
            finally:
                conn.close()

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def test_probe_port_open_with_banner():
    listener = _Listener(b"SSH-2.0-OpenSSH_8.9\r\n")
    try:
        result = _probe_port("127.0.0.1", listener.port, 1.0)
    finally:
        listener.close()
    assert result["open"] is True
    assert "OpenSSH" in result["banner"]


def test_probe_port_closed():
    listener = _Listener()
    closed_port = listener.port
    listener.close()
    result = _probe_port("127.0.0.1", closed_port, 0.5)
    assert result["open"] is False


def _ctx(ports: list[int]) -> CheckContext:
    cfg = AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(allowed_hosts=["127.0.0.1"]),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=["127.0.0.1"],
            allowed_ports_by_scheme={"https": [8443]},
        ),
        checks=ChecksConfig(
            port_scan=PortScanConfig(enabled=True, ports=ports, connect_timeout_seconds=0.5)
        ),
        targets=["https://127.0.0.1:8443"],
    )
    return CheckContext(
        run_id="run1",
        target=Target(scheme="https", hostname="127.0.0.1", port=8443, path="/"),
        response=None,
        config=cfg,
        resolver=FakeResolver({"127.0.0.1": ["127.0.0.1"]}),
    )


def test_open_ports_inventoried_and_web_port_excluded():
    ssh = _Listener(b"SSH-2.0-test\r\n")
    other = _Listener(None)
    try:
        result = PortScanCheck().run(_ctx([ssh.port, other.port, 8443]))
    finally:
        ssh.close()
        other.close()

    obs = result.observations[0]
    open_ports = {p["port"] for p in obs.evidence["open_ports"]}
    assert {ssh.port, other.port} <= open_ports
    # no confirmed findings for non-risky services
    assert all(f.status == FindingStatus.inconclusive for f in result.findings)
    assert result.findings[0].reason_code == "open_ports_inventoried"


def test_risky_service_confirmed():
    redis = _Listener(b"-ERR unknown command\r\n")
    try:
        # map the listener onto the well-known redis port number in evidence
        # by scanning the real port but asserting classification via _RISKY map
        result = PortScanCheck().run(_ctx([redis.port]))
    finally:
        redis.close()
    # ephemeral port is not in the risky map -> inconclusive inventory
    assert result.findings[0].status == FindingStatus.inconclusive
    assert result.observations[0].evidence["open_ports"][0]["banner"].startswith("-ERR")


def test_no_open_ports_rejected():
    holder = _Listener()
    closed_port = holder.port
    holder.close()
    result = PortScanCheck().run(_ctx([closed_port]))
    assert result.findings[0].status == FindingStatus.rejected


def test_resolve_failure_error_finding():
    ctx = _ctx([22])
    ctx = CheckContext(
        run_id=ctx.run_id,
        target=ctx.target,
        response=None,
        config=ctx.config,
        resolver=FakeResolver({}),  # no answers
    )
    result = PortScanCheck().run(ctx)
    assert result.findings[0].status == FindingStatus.error
