"""Raw-socket HTTP helpers for checks that must control exact wire bytes.

Some vulnerability classes (request smuggling, race conditions) are invisible
to any HTTP library — they live in framing differences and timing. These
helpers open policy-gated raw sockets (hostname resolved through the caller's
checked resolver, socket connected to the bare IP, TLS with real hostname
verification + SNI) and send caller-crafted bytes verbatim.

Transport hygiene: no getaddrinfo/create_connection here — the caller supplies
the pinned IP from the policy-checked resolver (same pattern as the TLS probe
and WebSocket check).
"""

from __future__ import annotations

from dataclasses import dataclass
import socket
import ssl
import time


@dataclass
class RawResponse:
    status_code: int | None
    head: bytes
    body: bytes
    elapsed_seconds: float
    timed_out: bool = False
    error: str | None = None


def open_raw_socket(
    *,
    host: str,
    ip: str,
    port: int,
    use_tls: bool,
    timeout: float,
    ssl_context: ssl.SSLContext | None = None,
) -> socket.socket:
    """Connect a raw TCP socket to a pinned IP; wrap in TLS when requested.

    SNI and certificate verification use the real hostname even though the
    connection targets the bare IP.
    """
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    raw.connect((ip, port))
    if not use_tls:
        return raw
    context = ssl_context or ssl.create_default_context()
    return context.wrap_socket(raw, server_hostname=host)


def build_http_request(
    method: str,
    path: str,
    host: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
) -> bytes:
    """Assemble a verbatim HTTP/1.1 request. Headers are emitted exactly as
    given (framing experiments depend on byte-level control)."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    for name, value in headers or []:
        lines.append(f"{name}: {value}")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return head.encode("iso-8859-1") + body


def _read_until_idle_with_status(
    sock: socket.socket,
    *,
    idle_timeout: float = 2.0,
    max_bytes: int = 65536,
) -> tuple[bytes, bool]:
    """Read until the peer goes quiet, closes, or the cap is hit.

    Returns ``(data, timed_out_empty)`` where ``timed_out_empty`` is True
    only when ``socket.timeout`` / ``TimeoutError`` occurred before any bytes
    were received.
    """
    sock.settimeout(idle_timeout)
    chunks: list[bytes] = []
    total = 0
    timed_out_empty = False
    while total < max_bytes:
        try:
            data = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            if total == 0:
                timed_out_empty = True
            break
        except (ConnectionError, OSError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks), timed_out_empty


def read_until_idle(sock: socket.socket, *, idle_timeout: float = 2.0,
                    max_bytes: int = 65536) -> bytes:
    """Read until the peer goes quiet, closes, or the cap is hit."""
    data, _ = _read_until_idle_with_status(
        sock, idle_timeout=idle_timeout, max_bytes=max_bytes
    )
    return data


def roundtrip(
    sock: socket.socket,
    request: bytes,
    *,
    idle_timeout: float = 2.0,
) -> RawResponse:
    """Send a full request and read whatever comes back, with elapsed time."""
    started = time.monotonic()
    timed_out = False
    try:
        sock.sendall(request)
        raw, read_timed_out = _read_until_idle_with_status(sock, idle_timeout=idle_timeout)
        if read_timed_out and not raw:
            timed_out = True
    except (socket.timeout, TimeoutError):
        timed_out = True
        raw = b""
    except (ConnectionError, OSError) as exc:
        return RawResponse(
            status_code=None, head=b"", body=b"",
            elapsed_seconds=time.monotonic() - started, error=str(exc),
        )
    elapsed = time.monotonic() - started
    head, _, body = raw.partition(b"\r\n\r\n")
    status = None
    first_line = head.split(b"\r\n", 1)[0]
    parts = first_line.split(b" ")
    if len(parts) >= 2 and parts[1].isdigit():
        status = int(parts[1])
    return RawResponse(
        status_code=status, head=head, body=body,
        elapsed_seconds=elapsed, timed_out=timed_out,
    )
