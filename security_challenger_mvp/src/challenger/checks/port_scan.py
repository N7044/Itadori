"""Port/service scanning: TCP connect + banner grab on the target's own IP.

Most of this scanner speaks HTTP. Real attack surface includes the OTHER
services on the same host: an exposed Redis, a forgotten MongoDB, a Telnet
daemon. This check resolves the target through the caller's policy-checked
resolver (bare-IP connect, same hygiene pattern as the TLS probe) and
TCP-connects a bounded list of common ports, grabbing any banner the service
offers.

Honesty: an open port is NOT a vulnerability. Verdicts:
- confirmed (medium): a known risky service is reachable (unencrypted or
  historically-exploited protocols: telnet, redis, mongodb, memcached,
  elasticsearch, vnc, rsync, docker api).
- inconclusive: other open ports — inventory evidence for the operator.
- rejected: no non-HTTP ports open.

Ports that are the web target itself (the scanned HTTP(S) port) are recorded
but never flagged.
"""

from __future__ import annotations

import socket
import uuid

from challenger.checks.base import CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation
from challenger.net.policy import select_pinned_ip

DEFAULT_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 110, 143, 445, 1433, 1521, 2375, 3000, 3306, 3389,
    5432, 5900, 6379, 8000, 8081, 8443, 9200, 11211, 27017,
)

_RISKY_SERVICES: dict[int, tuple[str, str]] = {
    23: ("telnet", "cleartext remote shell protocol"),
    6379: ("redis", "data store frequently exposed without authentication"),
    27017: ("mongodb", "document store frequently exposed without authentication"),
    11211: ("memcached", "cache service with no authentication model"),
    9200: ("elasticsearch", "search engine frequently exposed without authentication"),
    5900: ("vnc", "remote desktop protocol, often weakly authenticated"),
    2375: ("docker-api", "unauthenticated Docker API grants container control"),
    873: ("rsync", "file sync service, sometimes anonymously listable"),
    21: ("ftp", "cleartext file transfer protocol"),
}

_SERVICE_NAMES: dict[int, str] = {
    22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 445: "smb", 1433: "mssql", 1521: "oracle",
    3000: "http-dev", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    8000: "http-alt", 8081: "http-alt", 8443: "https-alt",
}


def _probe_port(ip: str, port: int, timeout: float) -> dict:
    """TCP connect + passive banner read. Never raises."""
    result: dict = {"port": port, "open": False, "banner": None}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            result["open"] = True
            try:
                sock.settimeout(min(timeout, 1.5))
                banner = sock.recv(256)
                if banner:
                    result["banner"] = banner.decode("utf-8", errors="replace").strip()[:120]
            except (socket.timeout, TimeoutError, OSError):
                pass
    except (ConnectionRefusedError, socket.timeout, TimeoutError, OSError):
        pass
    return result


class PortScanCheck:
    """Enumerate open TCP services on the scanned host."""

    name = "port_scan"
    required = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "port_scan", None)
        if not cfg or not cfg.enabled:
            return CheckResult()
        if ctx.dns_resolver is None or not ctx.target:
            return CheckResult()

        ports = list(getattr(cfg, "ports", None) or DEFAULT_PORTS)
        timeout = float(getattr(cfg, "connect_timeout_seconds", 1.5))
        target_port = ctx.target.port or (443 if ctx.target.scheme == "https" else 80)

        try:
            answers = ctx.dns_resolver.resolve(ctx.target.hostname, target_port)
            pinned_ip = select_pinned_ip(
                ctx.target.hostname, answers, lab=ctx.config.lab
            )
        except Exception as exc:
            return CheckResult(
                findings=[
                    Finding(
                        id=f"{ctx.run_id}-find-ports-resolve",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="port_exposure",
                        status=FindingStatus.error,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=f"Cannot resolve/pin target for port scan: {exc}",
                        reason_code="resolve_failed",
                        verification_predicate="resolve_succeeded == True",
                        references=["CWE-200"],
                        target_origin=ctx.target.origin,
                        stable_key="port_scan_resolve",
                        timestamp=ctx.current_iso_timestamp,
                    )
                ]
            )

        open_ports: list[dict] = []
        for port in ports[: int(getattr(cfg, "max_ports", 64))]:
            result = _probe_port(pinned_ip, port, timeout)
            if result["open"]:
                result["service"] = _SERVICE_NAMES.get(port, "unknown")
                open_ports.append(result)

        obs_id = f"{ctx.run_id}-obs-ports-{uuid.uuid4().hex[:8]}"
        obs = Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            timestamp=ctx.current_iso_timestamp,
            kind="port_scan",
            evidence={
                "ip": pinned_ip,
                "ports_scanned": len(ports),
                "open_ports": open_ports,
            },
            body_truncated=False,
        )

        findings: list[Finding] = []
        for entry in open_ports:
            port = entry["port"]
            if port == target_port:
                continue  # the web target itself is never flagged
            if port in _RISKY_SERVICES:
                service, why = _RISKY_SERVICES[port]
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-port-{port}",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="risky_service_exposed",
                        status=FindingStatus.confirmed,
                        severity="medium",
                        confidence=Confidence.high,
                        rationale=(
                            f"Port {port} ({service}) is reachable on the target host: "
                            f"{why}. Banner: {entry['banner'] or 'none offered'}."
                        ),
                        reason_code="risky_service_reachable",
                        verification_predicate="tcp_connect_succeeded == True",
                        references=["CWE-200", "OWASP-A05:2021"],
                        target_origin=ctx.target.origin,
                        stable_key=f"port_{port}",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

        if not findings:
            non_web = [p for p in open_ports if p["port"] != target_port]
            if non_web:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-ports-inventory",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="port_exposure",
                        status=FindingStatus.inconclusive,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"Open non-web ports on the target host: "
                            f"{[p['port'] for p in non_web]}. None are in the known-risky "
                            "set; review for unintended exposure."
                        ),
                        reason_code="open_ports_inventoried",
                        verification_predicate="open_ports > 0",
                        references=["CWE-200"],
                        target_origin=ctx.target.origin,
                        stable_key="port_inventory",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"{ctx.run_id}-find-ports-none",
                        run_id=ctx.run_id,
                        check=self.name,
                        rule_id="port_exposure",
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale="No non-web ports open on the target host.",
                        reason_code="no_open_ports",
                        verification_predicate="open_ports == 0",
                        references=["CWE-200"],
                        target_origin=ctx.target.origin,
                        stable_key="port_inventory",
                        observation_ids=[obs_id],
                        timestamp=ctx.current_iso_timestamp,
                    )
                )

        return CheckResult(observations=[obs], findings=findings)
