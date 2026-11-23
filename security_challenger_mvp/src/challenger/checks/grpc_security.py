"""gRPC security probing: native HTTP/2 server-reflection enumeration.

Detects gRPC services on the target origin and checks whether the gRPC
server reflection API is exposed to unauthenticated clients. Reflection
hands an attacker the full service/method catalogue — the map for every
follow-on RPC attack. Also flags gRPC answering over cleartext (h2c) when
the origin scheme is plain HTTP.

Transport hygiene: raw TCP/TLS goes through the caller's policy-checked
resolver (same pattern as the WebSocket and TLS probes) — the hostname is
resolved to an IP first and the socket connects to the bare IP.

Safety: the only RPC ever attempted is a single ServerReflectionInfo
list-services request (the protocol's built-in, read-only discovery call).
No service methods are invoked, no payloads are sent.
"""

from __future__ import annotations

import socket
import ssl
import uuid

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.models import Confidence, Finding, FindingStatus, Observation, Severity

REFLECTION_PATH = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"

# gRPC status codes we interpret semantically.
_GRPC_STATUS_UNIMPLEMENTED = "12"  # reflection service not registered


# ---------------------------------------------------------------------------
# Minimal protobuf wire-format helpers (only what reflection needs)
# ---------------------------------------------------------------------------

def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        bits = value & 0x7F
        value >>= 7
        if value:
            out.append(bits | 0x80)
        else:
            out.append(bits)
            return bytes(out)


def _encode_len_field(field_no: int, payload: bytes) -> bytes:
    tag = _encode_varint((field_no << 3) | 2)
    return tag + _encode_varint(len(payload)) + payload


def encode_reflection_list_services_request() -> bytes:
    """ServerReflectionRequest { list_services: \"\" } — field 7, LEN, empty."""
    return _encode_len_field(7, b"")


def _read_fields(message: bytes):
    """Yield (field_no, wire_type, value) from a protobuf message.

    wire_type 0 -> varint int; wire_type 2 -> length-delimited bytes.
    Other wire types are skipped conservatively.
    """
    i = 0
    n = len(message)
    while i < n:
        tag, i = _read_varint(message, i)
        field_no = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            value, i = _read_varint(message, i)
            yield field_no, wire_type, value
        elif wire_type == 2:
            length, i = _read_varint(message, i)
            value = message[i:i + length]
            i += length
            yield field_no, wire_type, value
        elif wire_type == 5:
            i += 4
        elif wire_type == 1:
            i += 8
        else:
            return  # unknown wire type — stop parsing defensively


def _read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    i = offset
    while i < len(buf):
        b = buf[i]
        result |= (b & 0x7F) << shift
        i += 1
        if not (b & 0x80):
            return result, i
        shift += 7
        if shift > 63:
            break
    raise ValueError("truncated varint")


def parse_service_names(reflection_response: bytes) -> list[str]:
    """Extract service names from a ServerReflectionResponse.

    Field 4 (list_services_response) wraps a ListServiceResponse whose
    field 1 repeats ServiceResponse { name: string } entries; each
    ServiceResponse carries the service name in its own field 1.
    """
    names: list[str] = []
    for field_no, wire_type, value in _read_fields(reflection_response):
        if field_no != 4 or wire_type != 2:
            continue
        # value is the ListServiceResponse message
        for lsr_no, lsr_wire, lsr_val in _read_fields(value):
            if lsr_no != 1 or lsr_wire != 2:
                continue
            # lsr_val is one ServiceResponse message
            for sr_no, sr_wire, sr_val in _read_fields(lsr_val):
                if sr_no == 1 and sr_wire == 2:
                    names.append(sr_val.decode("utf-8", errors="replace"))
    return names


def grpc_frame(message: bytes) -> bytes:
    """Length-prefixed gRPC message frame: compressed=0 | 4-byte BE length."""
    return b"\x00" + len(message).to_bytes(4, "big") + message


def unframe_grpc(data: bytes) -> list[bytes]:
    """Split a received DATA stream into gRPC messages."""
    messages: list[bytes] = []
    i = 0
    while i + 5 <= len(data):
        length = int.from_bytes(data[i + 1:i + 5], "big")
        messages.append(data[i + 5:i + 5 + length])
        i += 5 + length
    return messages


# ---------------------------------------------------------------------------
# HTTP/2 client (h2, pure Python) — one reflection call per probe
# ---------------------------------------------------------------------------

def _h2_probe(
    connect_ip: str,
    host: str,
    port: int,
    use_tls: bool,
    timeout: float,
) -> dict:
    """Run one ServerReflectionInfo call. Returns a result dict:

    alpn: negotiated ALPN protocol (None for h2c)
    grpc_status: trailers grpc-status string, if any
    services: list of enumerated service names (may be empty)
    error: set when the probe could not complete
    """
    import h2.config
    import h2.connection

    result: dict = {"alpn": None, "grpc_status": None, "services": [], "error": None}
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.connect((connect_ip, port))
    except Exception as exc:
        result["error"] = f"connect: {type(exc).__name__}: {exc}"
        return result

    try:
        sock = raw
        if use_tls:
            tls_ctx = ssl.create_default_context()
            tls_ctx.set_alpn_protocols(["h2"])
            sock = tls_ctx.wrap_socket(raw, server_hostname=host)
            sock.settimeout(timeout)
            result["alpn"] = sock.selected_alpn_protocol()
            if result["alpn"] != "h2":
                result["error"] = f"ALPN negotiated '{result['alpn']}' (not h2)"
                sock.close()
                return result

        config = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())

        stream_id = conn.get_next_available_stream_id()
        conn.send_headers(
            stream_id,
            [
                (":method", "POST"),
                (":scheme", "https" if use_tls else "http"),
                (":authority", f"{host}:{port}"),
                (":path", REFLECTION_PATH),
                ("content-type", "application/grpc"),
                ("te", "trailers"),
            ],
        )
        conn.send_data(
            stream_id,
            grpc_frame(encode_reflection_list_services_request()),
            end_stream=True,
        )
        sock.sendall(conn.data_to_send())

        received = b""
        ended = False
        while not ended:
            chunk = sock.recv(65535)
            if not chunk:
                break
            events = conn.receive_data(chunk)
            for event in events:
                if hasattr(event, "stream_id") and event.stream_id != stream_id:
                    continue
                name = type(event).__name__
                if name == "DataReceived":
                    received += event.data
                    conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                elif name == "TrailersReceived":
                    for hname, hvalue in event.headers:
                        if hname.lower() == "grpc-status":
                            result["grpc_status"] = hvalue
                elif name == "ResponseReceived":
                    for hname, hvalue in event.headers:
                        if hname.lower() == "grpc-status":
                            result["grpc_status"] = hvalue
                elif name == "StreamEnded":
                    ended = True
                elif name in ("StreamReset", "ConnectionTerminated"):
                    ended = True
                    if result["grpc_status"] is None:
                        result["error"] = name
            out = conn.data_to_send()
            if out:
                sock.sendall(out)

        if (
            result["error"] is None
            and result["grpc_status"] is None
            and not received
            and not ended
        ):
            # Peer closed the connection without sending a single HTTP/2
            # frame (e.g. a plain HTTP/1.1 server): record the diagnostic so
            # "not gRPC" is distinguishable from a silent probe success.
            result["error"] = "peer closed connection without an HTTP/2 response"

        for message in unframe_grpc(received):
            result["services"].extend(parse_service_names(message))
        sock.close()
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            raw.close()
        except Exception:
            pass
    return result


class GRPCSecurityCheck(Check):
    """Detect gRPC on the origin and test for unauthenticated reflection."""

    name: str = "grpc_security"
    required: bool = False

    def run(self, ctx: CheckContext) -> CheckResult:
        cfg = getattr(ctx.config.checks, "grpc_security", None)
        if cfg is None or not cfg.enabled:
            return CheckResult()
        if not ctx.config.authorization.acknowledged:
            return CheckResult()

        resolver = ctx.dns_resolver
        if resolver is None:
            return CheckResult()

        target = ctx.target
        host = target.hostname
        port = target.port or (443 if target.scheme == "https" else 80)
        use_tls = target.scheme == "https"
        timeout = float(getattr(cfg, "timeout_seconds", 5.0))

        obs_id = f"{ctx.run_id}-obs-grpc-{uuid.uuid4().hex[:6]}"
        finding_id = f"{ctx.run_id}-find-grpc-{uuid.uuid4().hex[:6]}"
        stable_key = f"grpc_{host}:{port}"

        try:
            answers = resolver.resolve(host, port)
        except Exception as exc:
            return CheckResult(
                observations=[self._obs(ctx, obs_id, {"error": f"resolve: {exc}"})]
            )
        if not answers:
            return CheckResult()

        probe = _h2_probe(answers[0], host, port, use_tls, timeout)

        evidence = {
            "host": host,
            "port": port,
            "tls": use_tls,
            "alpn": probe["alpn"],
            "grpc_status": probe["grpc_status"],
            "services": probe["services"][:50],
            "service_count": len(probe["services"]),
        }
        if probe["error"]:
            evidence["error"] = probe["error"]
        observations = [self._obs(ctx, obs_id, evidence)]

        findings: list[Finding] = []

        if probe["error"] is not None and probe["grpc_status"] is None:
            # Not gRPC / not reachable over HTTP/2 — neither vulnerable nor
            # proven safe: observation only, no finding.
            return CheckResult(observations=observations, findings=[])

        if probe["grpc_status"] == "0":
            # Reflection answered with OK: unauthenticated service enumeration.
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.confirmed,
                    severity=Severity.medium,
                    confidence=Confidence.high,
                    rationale=(
                        f"gRPC server reflection is enabled and answers unauthenticated "
                        f"clients on {host}:{port} — {len(probe['services'])} service(s) "
                        f"enumerated, exposing the full RPC surface map."
                    ),
                    verification_predicate="reflection_list_services_returns_grpc_status_0",
                    observation_ids=[obs_id],
                    reason_code="grpc_reflection_enabled",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="grpc_reflection_enabled",
                    target_origin=target.origin,
                    stable_key=stable_key,
                    references=["CWE-200", "OWASP-A05:2021"],
                )
            )
            if not use_tls:
                findings.append(
                    Finding(
                        id=f"{finding_id}-pt",
                        run_id=ctx.run_id,
                        check=self.name,
                        status=FindingStatus.confirmed,
                        severity=Severity.high,
                        confidence=Confidence.high,
                        rationale=(
                            f"gRPC answers over cleartext HTTP/2 (h2c) on {host}:{port} — "
                            "RPC traffic, including credentials and tokens, crosses the "
                            "network unencrypted."
                        ),
                        verification_predicate="grpc_reflection_ok_over_plaintext_h2c",
                        observation_ids=[obs_id],
                        reason_code="grpc_plaintext",
                        timestamp=ctx.current_iso_timestamp,
                        rule_id="grpc_plaintext",
                        target_origin=target.origin,
                        stable_key=f"{stable_key}_plaintext",
                        references=["CWE-319", "OWASP-A02:2021"],
                    )
                )
        elif probe["grpc_status"] == _GRPC_STATUS_UNIMPLEMENTED:
            findings.append(
                Finding(
                    id=finding_id,
                    run_id=ctx.run_id,
                    check=self.name,
                    status=FindingStatus.rejected,
                    severity=None,
                    confidence=Confidence.high,
                    rationale=(
                        f"gRPC reflection is NOT enabled on {host}:{port} "
                        "(server returned UNIMPLEMENTED for ServerReflectionInfo)."
                    ),
                    verification_predicate="reflection_list_services_returns_grpc_status_0",
                    observation_ids=[obs_id],
                    reason_code="grpc_reflection_disabled",
                    timestamp=ctx.current_iso_timestamp,
                    rule_id="grpc_reflection_enabled",
                    target_origin=target.origin,
                    stable_key=stable_key,
                    references=["CWE-200"],
                )
            )

        return CheckResult(observations=observations, findings=findings)

    def _obs(self, ctx: CheckContext, obs_id: str, evidence: dict) -> Observation:
        return Observation(
            id=obs_id,
            run_id=ctx.run_id,
            check=self.name,
            kind="grpc_reflection_probe",
            evidence=evidence,
            timestamp=ctx.current_iso_timestamp,
        )
