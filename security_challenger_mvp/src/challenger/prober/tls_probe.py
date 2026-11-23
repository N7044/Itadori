"""TLS server probe fingerprinting: 10 hand-crafted ClientHello probes.

The technique: a TLS server's identity is revealed by HOW it answers slightly
different handshakes. We send 10 raw ClientHello messages over a plain socket
(no ssl library handshake) that vary the offered TLS version, cipher-suite
list order, extension set, ALPN preference, and GREASE placement. From each
ServerHello we record which version, cipher, and extensions the server chose;
the pattern across all 10 answers is stable per server build/configuration
and clusters identical deployments.

Fingerprint layout (native, documented here — 62 hex chars):
- chars  1-30: sha256 of the concatenated per-probe "version+cipher" choices,
               truncated to 30 hex chars (the fuzzy half — groups similar stacks)
- chars 31-62: sha256 of the concatenated per-probe extension+ALPN choices,
               truncated to 32 hex chars (the detail half)

A probe answered with an alert/reset/timeout encodes as "|||" (refusal); when
ALL 10 probes are refused there is no fingerprint (None), not a fake one.
"""

import hashlib
import ipaddress
import socket
import struct

# Canonical cipher list (forward preference order). Includes the three
# TLS 1.3 suites first, then TLS 1.2 suites — offered in every probe; the
# server's pick is what the fingerprint records.
FORWARD_CIPHERS: list[int] = [
    0x1301, 0x1302, 0x1303,
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
    0xC009, 0xC013, 0xC00A, 0xC014,
    0x009C, 0x009D, 0x002F, 0x0035,
    0xC008, 0xC012, 0x000A,
    0xC027, 0xC028, 0xC011, 0xC007,
    0x0013, 0x0014, 0x009E, 0x009F, 0x0033, 0x0039,
]

SUPPORTED_GROUPS = [0x001D, 0x0017, 0x0018]  # x25519, secp256r1, secp384r1
SIGNATURE_ALGORITHMS = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
    0x0401, 0x0501, 0x0601, 0x0201,
]
GREASE = 0x0A0A
# Deterministic client random: fingerprinting does not need entropy (we never
# complete the handshake), and determinism keeps tests reproducible.
CLIENT_RANDOM = bytes(range(32))
_DUMMY_KEY_SHARE = b"\x42" * 32  # placeholder x25519 public key

REFUSAL = "|||"


def _u16(v: int) -> bytes:
    return struct.pack(">H", v)


def _ext(ext_type: int, data: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(data)) + data


def _sni_extension(hostname: str) -> bytes:
    name = hostname.encode("idna")
    entry = b"\x00" + _u16(len(name)) + name
    return _ext(0x0000, _u16(len(entry)) + entry)


def _alpn_extension(protocol: bytes) -> bytes:
    entry = bytes([len(protocol)]) + protocol
    return _ext(0x0010, _u16(len(entry)) + entry)


def _supported_versions_extension(versions: list[int]) -> bytes:
    body = b"".join(_u16(v) for v in versions)
    return _ext(0x002B, bytes([len(body)]) + body)


def _key_share_extension() -> bytes:
    share = _u16(0x001D) + _u16(len(_DUMMY_KEY_SHARE)) + _DUMMY_KEY_SHARE
    return _ext(0x0033, _u16(len(share)) + share)


def build_client_hello(
    hostname: str,
    *,
    ciphers: list[int],
    alpn: bytes,
    tls13: bool,
    grease: bool,
) -> bytes:
    """Assemble one raw ClientHello record for the given probe parameters."""
    if grease:
        ciphers = [GREASE, *ciphers]

    extensions = [
        _sni_extension(hostname),
        _alpn_extension(alpn),
        _ext(0x0017, b""),  # extended_master_secret
        _ext(0xFF01, b"\x00"),  # renegotiation_info
        _ext(0x000A, _u16(2 * len(SUPPORTED_GROUPS)) + b"".join(_u16(g) for g in SUPPORTED_GROUPS)),
        _ext(0x000B, b"\x01\x00"),  # ec_point_formats: uncompressed
        _ext(0x0023, b""),  # session_ticket
        _ext(0x000D, _u16(2 * len(SIGNATURE_ALGORITHMS)) + b"".join(_u16(s) for s in SIGNATURE_ALGORITHMS)),
    ]
    if tls13:
        extensions.extend([
            _supported_versions_extension([0x0304, 0x0303]),
            _key_share_extension(),
            _ext(0x002D, b"\x01\x01"),  # psk_key_exchange_modes: psk_dhe
        ])
    if grease:
        extensions.insert(0, _ext(GREASE, b""))

    cipher_bytes = b"".join(_u16(c) for c in ciphers)
    ext_bytes = b"".join(extensions)

    body = (
        _u16(0x0303)  # legacy client version
        + CLIENT_RANDOM
        + b"\x00"  # session id length
        + _u16(len(cipher_bytes)) + cipher_bytes
        + b"\x01\x00"  # compression methods: null only
        + _u16(len(ext_bytes)) + ext_bytes
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _u16(len(handshake)) + handshake


def probe_plan() -> list[dict]:
    """The canonical 10-probe matrix.

    Varies cipher order (forward / reverse / top-half / bottom-half), protocol
    generation (TLS 1.2 vs 1.3 semantics), ALPN preference, and GREASE.
    """
    forward = FORWARD_CIPHERS
    reverse = list(reversed(FORWARD_CIPHERS))
    half = len(FORWARD_CIPHERS) // 2
    top_half = FORWARD_CIPHERS[:half]
    bottom_half = FORWARD_CIPHERS[half:]
    return [
        {"ciphers": forward, "alpn": b"h2", "tls13": False, "grease": False},
        {"ciphers": reverse, "alpn": b"h2", "tls13": False, "grease": False},
        {"ciphers": top_half, "alpn": b"h2", "tls13": False, "grease": False},
        {"ciphers": bottom_half, "alpn": b"h2", "tls13": False, "grease": False},
        {"ciphers": forward, "alpn": b"h2", "tls13": False, "grease": True},
        {"ciphers": reverse, "alpn": b"h2", "tls13": False, "grease": True},
        {"ciphers": forward, "alpn": b"http/1.1", "tls13": False, "grease": False},
        {"ciphers": forward, "alpn": b"h2", "tls13": True, "grease": False},
        {"ciphers": reverse, "alpn": b"h2", "tls13": True, "grease": False},
        {"ciphers": forward, "alpn": b"h2", "tls13": True, "grease": True},
    ]


def parse_server_hello(data: bytes) -> dict | None:
    """Parse a ServerHello from raw record bytes. None = refusal/alert/garbage."""
    if len(data) < 5 or data[0] != 0x16:  # not a handshake record
        return None
    pos = 5
    while pos + 4 <= len(data):
        hs_type = data[pos]
        hs_len = int.from_bytes(data[pos + 1:pos + 4], "big")
        body = data[pos + 4:pos + 4 + hs_len]
        if hs_type == 2 and len(body) >= 38:
            server_version = body[0:2].hex()
            sid_len = body[34]
            cursor = 35 + sid_len
            if cursor + 3 > len(body):
                return {"version": server_version, "cipher": "", "alpn": "", "extensions": []}
            cipher = body[cursor:cursor + 2].hex()
            cursor += 3  # cipher + compression
            extensions: list[str] = []
            alpn = ""
            if cursor + 2 <= len(body):
                ext_total = int.from_bytes(body[cursor:cursor + 2], "big")
                cursor += 2
                end = min(cursor + ext_total, len(body))
                while cursor + 4 <= end:
                    ext_type = int.from_bytes(body[cursor:cursor + 2], "big")
                    ext_len = int.from_bytes(body[cursor + 2:cursor + 4], "big")
                    ext_data = body[cursor + 4:cursor + 4 + ext_len]
                    extensions.append(f"{ext_type:04x}")
                    if ext_type == 0x0010 and len(ext_data) >= 3:
                        proto_len = ext_data[2]
                        alpn = ext_data[3:3 + proto_len].decode("ascii", errors="replace")
                    cursor += 4 + ext_len
            return {
                "version": server_version,
                "cipher": cipher,
                "alpn": alpn,
                "extensions": extensions,
            }
        if hs_len == 0:
            break
        pos += 4 + hs_len
    return None


def raw_result(parsed: dict | None) -> str:
    """Canonical per-probe result string: version|cipher|alpn+extensions."""
    if parsed is None:
        return REFUSAL
    ext = ",".join(parsed["extensions"])
    return f"{parsed['version']}|{parsed['cipher']}|{parsed['alpn']}+{ext}"


def send_probes(
    hostname: str,
    port: int,
    *,
    timeout: float = 5.0,
    connect_host: str | None = None,
) -> list[str]:
    """Fire all 10 probes; return raw result strings (refusals included).

    connect_host: IP override for the TCP connect (the SNI stays `hostname`).
    DNS resolution is deliberately NOT done here: the caller must resolve the
    hostname through the policy-checked resolver and pass the resulting IP.
    Every failure mode (refused, reset, timeout, alert) is a refusal result,
    never an exception. Raises ValueError only when no usable IP exists.
    """
    destination = connect_host or hostname
    try:
        ipaddress.ip_address(destination)
    except ValueError as exc:
        raise ValueError(
            "TLS probe needs a resolved destination IP (connect_host); "
            "name resolution must go through the policy-checked resolver"
        ) from exc

    results: list[str] = []
    for params in probe_plan():
        hello = build_client_hello(hostname, **params)
        parsed = None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((destination, port))
                sock.settimeout(min(timeout, 2.5))
                sock.sendall(hello)
                data = bytearray()
                while len(data) < 16384:
                    try:
                        chunk = sock.recv(4096)
                    except (socket.timeout, OSError):
                        break
                    if not chunk:
                        break
                    data.extend(chunk)
                    if parse_server_hello(bytes(data)) is not None:
                        break
                parsed = parse_server_hello(bytes(data))
        except Exception:
            parsed = None
        results.append(raw_result(parsed))
    return results


def fingerprint_from_results(results: list[str]) -> str | None:
    """62-char fingerprint from 10 raw probe results. None when all refused."""
    if not results or all(r == REFUSAL for r in results):
        return None
    stream_cv = "".join(
        (r.split("|")[0] + r.split("|")[1]) if r != REFUSAL else "0000" for r in results
    )
    stream_ext = "".join("" if r == REFUSAL else r.split("|", 2)[2] for r in results)
    part_a = hashlib.sha256(stream_cv.encode()).hexdigest()[:30]
    part_b = hashlib.sha256(stream_ext.encode()).hexdigest()[:32]
    return part_a + part_b


def fingerprint(
    hostname: str,
    port: int,
    *,
    timeout: float = 5.0,
    connect_host: str | None = None,
) -> str | None:
    """Full probe pass: 10 ClientHellos -> 62-char fingerprint (or None)."""
    return fingerprint_from_results(
        send_probes(hostname, port, timeout=timeout, connect_host=connect_host)
    )
