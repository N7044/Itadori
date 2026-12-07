"""WebSocket handshake & echo probe (registered as 'websocket_injection' for
config compatibility): endpoint discovery, native RFC 6455 upgrade handshake,
and inert-marker frame echo check.

Scope: tests unauthenticated handshake acceptance and inert-marker echo only.
It does NOT send injection payloads and cannot distinguish an intentional
public feed or echo endpoint from an unintended unauthenticated WebSocket, so
severity is capped at low/informational and never high.

Transport hygiene: raw TCP goes through the caller's policy-checked resolver
(same pattern as the TLS probe) — the hostname is resolved to an IP first and
the socket connects to the bare IP. No getaddrinfo/create_connection here.

Safety: the only frame ever sent is a single inert text marker
("challenger-ws-<token>"). No protocol fuzzing, no payloads.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
import ssl
import struct
import urllib.parse
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_WS_URL_RE = re.compile(r"wss?://[^\s\"'<>\\)]+", re.IGNORECASE)


def discover_endpoints(text: str) -> list[str]:
    """Unique ws:// / wss:// URLs found in a response body."""
    seen: dict[str, None] = {}
    for match in _WS_URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;")
        seen.setdefault(url, None)
    return list(seen)


def _accept_for(key: str) -> str:
    digest = hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _encode_text_frame(payload: bytes) -> bytes:
    """Client->server frame: FIN + text opcode, masked (RFC 6455 §5.3)."""
    mask = os.urandom(4)
    header = bytearray([0x81])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed mid-frame")
        buf += chunk
    return buf


def _read_frame(sock: socket.socket) -> tuple[int, bytes]:
    """Read one server->client frame. Returns (opcode, payload)."""
    first, second = _read_exact(sock, 2)
    opcode = first & 0x0F
    masked = second & 0x80
    length = second & 0x7F
    if length == 126:
        (length,) = struct.unpack(">H", _read_exact(sock, 2))
    elif length == 127:
        (length,) = struct.unpack(">Q", _read_exact(sock, 8))
    mask = _read_exact(sock, 4) if masked else b""
    payload = _read_exact(sock, length) if length else b""
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


class WebSocketInjectionCheck(Check):
    name: str = "websocket_injection"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "websocket_injection", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()
        if not ctx.config.authorization.acknowledged:
            return CheckResult()
        if ctx.transport is None:
            return CheckResult()

        # 1. Discover candidate endpoints: config list + URLs mined from the page.
        candidates: dict[str, None] = {}
        for url in getattr(cfg, "endpoints", None) or []:
            candidates.setdefault(url, None)
        if ctx.response is not None:
            body = ctx.response.body.decode("utf-8", errors="replace")
            for url in discover_endpoints(body):
                candidates.setdefault(url, None)

        observations: list[Observation] = []
        findings: list[Finding] = []
        read_timeout = float(getattr(cfg, "read_timeout_seconds", 2.0))

        for url in candidates:
            parsed = urllib.parse.urlsplit(url)
            host = (parsed.hostname or "").lower()
            if host not in {h.lower() for h in ctx.config.scope.allowed_hosts}:
                continue  # scope gate: never dial out-of-scope hosts
            is_tls = parsed.scheme == "wss"
            port = parsed.port or (443 if is_tls else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            obs_id = f"{ctx.run_id}-obs-ws-{uuid.uuid4().hex[:6]}"
            finding_id = f"{ctx.run_id}-find-ws-{uuid.uuid4().hex[:6]}"
            stable_key = f"ws_{host}:{port}{parsed.path or '/'}"

            result = self._probe(ctx, host, port, path, is_tls, read_timeout)
            observations.append(
                Observation(
                    id=obs_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    kind="websocket_probe",
                    evidence={
                        "endpoint": url,
                        "handshake": result["handshake"],
                        "marker_reflected": result["reflected"],
                        **({"detail": result["detail"]} if result.get("detail") else {}),
                    },
                    timestamp=ctx.current_iso_timestamp,
                )
            )

            if result["handshake"] == "accepted":
                if result["reflected"]:
                    findings.append(
                        Finding(
                            id=finding_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.confirmed,
                            severity=Severity.low,
                            confidence=Confidence.medium,
                            rationale=(
                                f"WebSocket endpoint {url} accepted an unauthenticated upgrade handshake "
                                "and echoed an inert marker frame (handshake-and-echo probe only; no "
                                "injection payloads were sent). Could be an intentional public/echo "
                                "feed or an unauthenticated WebSocket surface."
                            ),
                            verification_predicate="handshake_101_accepted AND inert_marker_echoed",
                            observation_ids=[obs_id],
                            reason_code="ws_unauthenticated_handshake_echo",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="websocket_unauthenticated",
                            target_origin=ctx.target.origin,
                            stable_key=stable_key,
                            references=["CWE-306", "OWASP-A07:2021"],
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            id=finding_id,
                            run_id=ctx.run_id,
                            check=self.name,
                            status=FindingStatus.confirmed,
                            severity=Severity.informational,
                            confidence=Confidence.high,
                            rationale=(
                                f"WebSocket endpoint {url} accepted an unauthenticated upgrade "
                                "handshake (101 + valid Sec-WebSocket-Accept) without echoing the inert "
                                "marker frame (handshake-only check; consistent with a public "
                                "read-only feed)."
                            ),
                            verification_predicate="handshake_101_accepted",
                            observation_ids=[obs_id],
                            reason_code="ws_handshake_accepted_no_auth",
                            timestamp=ctx.current_iso_timestamp,
                            rule_id="websocket_unauthenticated",
                            target_origin=ctx.target.origin,
                            stable_key=stable_key,
                            references=["CWE-306", "OWASP-A07:2021"],
                        )
                    )
            elif result["handshake"] == "rejected":
                findings.append(
                    Finding(
                        id=finding_id,
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.rejected,
                        severity=None,
                        confidence=Confidence.high,
                        rationale=(
                            f"WebSocket endpoint {url} refused the unauthenticated upgrade "
                            f"({result.get('detail', 'non-101 response')})."
                        ),
                        verification_predicate="handshake_101_accepted AND marker_frame_reflected",
                        observation_ids=[obs_id],
                        reason_code="ws_handshake_refused",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="websocket_unauthenticated",
                        target_origin=ctx.target.origin,
                        stable_key=stable_key,
                        references=["CWE-306"],
                    )
                )
            # "error" results (DNS/connect/TLS failures) produce no finding:
            # an unreachable endpoint is neither vulnerable nor proven safe.

        return CheckResult(observations=observations, findings=findings)

    def _probe(self, ctx: CheckContext, host: str, port: int, path: str, is_tls: bool, read_timeout: float) -> dict:
        resolver = ctx.dns_resolver
        if resolver is None:
            return {"handshake": "error", "reflected": False, "detail": "no resolver"}
        try:
            answers = resolver.resolve(host, port)
        except Exception as exc:
            return {"handshake": "error", "reflected": False, "detail": f"resolve failed: {exc}"}
        if not answers:
            return {"handshake": "error", "reflected": False, "detail": "no address"}
        connect_ip = answers[0]

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        marker = f"challenger-ws-{uuid.uuid4().hex[:8]}"

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(read_timeout + 3.0)
                raw.connect((connect_ip, port))
                sock: socket.socket = raw
                if is_tls:
                    ssl_factory = getattr(ctx.transport, "ssl_context_factory", None) if ctx.transport else None
                    tls_ctx = ssl_factory() if ssl_factory else ssl.create_default_context()
                    sock = tls_ctx.wrap_socket(raw, server_hostname=host)
                    sock.settimeout(read_timeout + 3.0)
                with sock:
                    sock.sendall(request.encode("ascii"))
                    response_head = self._read_http_head(sock)
                    status_line = response_head.split("\r\n", 1)[0]
                    if " 101" not in status_line:
                        return {
                            "handshake": "rejected",
                            "reflected": False,
                            "detail": status_line.strip(),
                        }
                    accept = self._header_value(response_head, "sec-websocket-accept")
                    if accept != _accept_for(key):
                        return {
                            "handshake": "error",
                            "reflected": False,
                            "detail": "invalid Sec-WebSocket-Accept",
                        }
                    # Handshake accepted. Send the inert marker, watch for echo.
                    # A reset/close after a valid 101 still proves the
                    # unauthenticated handshake — marker phase is best-effort.
                    reflected = False
                    try:
                        sock.settimeout(read_timeout)
                        sock.sendall(_encode_text_frame(marker.encode("utf-8")))
                        while True:
                            opcode, payload = _read_frame(sock)
                            if opcode == 0x8:  # close
                                break
                            if marker.encode("utf-8") in payload:
                                reflected = True
                                break
                    except (socket.timeout, TimeoutError, ConnectionError, OSError):
                        pass
                    return {"handshake": "accepted", "reflected": reflected}
        except Exception as exc:
            return {"handshake": "error", "reflected": False, "detail": f"{type(exc).__name__}: {exc}"}

    @staticmethod
    def _read_http_head(sock: socket.socket, limit: int = 8192) -> str:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < limit:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
        return buf.decode("latin-1", errors="replace")

    @staticmethod
    def _header_value(head: str, name: str) -> str | None:
        for line in head.split("\r\n")[1:]:
            if line.lower().startswith(name + ":"):
                return line.split(":", 1)[1].strip()
        return None
