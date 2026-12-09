from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal
import re
import socket
import ssl
import time
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from challenger.audit import AuditEvent, AuditLog
from challenger.config import AppConfig
from challenger.net.policy import PolicyError, check_target, select_pinned_ip
from challenger.net.ratelimit import TokenBucketRateLimiter
from challenger.net.resolver import Resolver


@dataclass(frozen=True)
class Target:
    scheme: Literal["http", "https"]
    hostname: str
    port: int
    path: str = "/"
    query: str = ""

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.hostname}:{self.port}"


@dataclass(frozen=True)
class NetworkResponse:
    status_code: int
    headers: list[tuple[str, str]]  # preserves repeated headers (Set-Cookie)
    body: bytes
    final_url: str
    body_truncated: bool = False
    hop_chain: list[tuple[int, str]] = field(default_factory=list)
    # Wall-clock time of the single request (connect + TLS + send + full body
    # read) in milliseconds. None when the response was not produced by
    # PinnedTransport._single_request (e.g. test-constructed responses).
    elapsed_ms: float | None = None

    def get_all(self, name: str) -> list[str]:
        """Case-insensitive lookup returning all matching header values in order."""
        name_lower = name.lower()
        return [val for k, val in self.headers if k.lower() == name_lower]


@dataclass(frozen=True)
class TLSInspection:
    hostname: str
    port: int
    chain_trusted: bool | None
    hostname_matches: bool | None
    not_before: str | None
    not_after: str | None
    certificate_fingerprint: str | None
    verification_error_code: int | None
    verification_error: str | None
    cause: str  # ok, unknown_issuer, self_signed, hostname_mismatch, expired, not_yet_valid, untrusted_chain_cause_unknown, inspection_failed
    trust_source: str
    protocol_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    legacy_protocols_supported: tuple[str, ...] = ()


def _classify_tls_verification_error(exc: Exception) -> str:
    """Map SSL verification errors to standardized cause strings."""
    code = getattr(exc, "verify_code", None)
    msg = (getattr(exc, "verify_message", "") or str(exc)).lower()

    if code == 10 or "has expired" in msg or "certificate has expired" in msg:
        return "expired"
    if code == 9 or "not yet valid" in msg:
        return "not_yet_valid"
    if code == 62 or ("hostname" in msg and any(w in msg for w in ("doesn't match", "does not match", "mismatch"))):
        return "hostname_mismatch"
    if code in (18, 19) or "self-signed" in msg or "self signed" in msg:
        return "self_signed"
    if code in (2, 20) or "unable to get local issuer" in msg or "unable to get issuer" in msg:
        return "unknown_issuer"
    return "untrusted_chain_cause_unknown"


class PinnedTransport:
    """Production pinned HTTPS transport enforcing DNS-pinning, scope, and rate limits."""

    def __init__(
        self,
        config: AppConfig,
        *,
        resolver: Resolver,
        socket_factory: Callable[[], socket.socket] | None = None,
        ssl_context_factory: Callable[[], ssl.SSLContext] | None = None,
        connect_observer: Callable[[str, int], None] | None = None,
        rate_limiter: TokenBucketRateLimiter | None = None,
        audit_log: AuditLog | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        self.resolver = resolver
        self.socket_factory = socket_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        self.ssl_context_factory = ssl_context_factory
        self.connect_observer = connect_observer
        self.clock = clock or time.monotonic
        if rate_limiter is not None:
            self.rate_limiter = rate_limiter
        else:
            global_rps = getattr(config.limits, "global_requests_per_second", None)
            storage_db = str(getattr(getattr(config, "storage", None), "database", "./data/scans.sqlite3") or "./data/scans.sqlite3")
            # INTENTIONAL: the cross-process ceiling is disabled in lab mode when
            # the default ./data/scans.sqlite3 path is in use. Lab targets are
            # localhost/internal fixtures where concurrent real-world pressure on
            # an external host cannot occur, and the ceiling would only slow
            # benchmark/test runs. Lab mode with a CUSTOM storage path keeps the
            # ceiling (such runs may share a data dir with real scans). The
            # reason is recorded on the limiter so reports can state it.
            # NOTE: compare as Path, not str — str(Path("./data/scans.sqlite3"))
            # normalizes to "data\scans.sqlite3" (win) / "data/scans.sqlite3"
            # (posix), so a literal string comparison against "./data/..." never
            # matches and would silently never disable the ceiling in lab mode.
            lab_disables_shared = (
                getattr(config.lab, "enabled", False)
                and Path(storage_db) == Path("./data/scans.sqlite3")
            )
            use_shared = global_rps is not None and not lab_disables_shared
            shared_db = Path(storage_db).parent / "rate_limits.sqlite3" if use_shared else None
            shared_burst = max(1, min(config.limits.burst, max(1, int(round(global_rps))))) if global_rps else None
            self.rate_limiter = TokenBucketRateLimiter(
                requests_per_second=config.limits.requests_per_second,
                burst=config.limits.burst,
                clock=self.clock,
                shared_db_path=shared_db,
                shared_rate=global_rps if use_shared else None,
                shared_burst=shared_burst,
            )
            if lab_disables_shared and global_rps is not None:
                self.rate_limiter.shared_disabled_reason = "lab_mode_default_storage"
        self.audit_log = audit_log or AuditLog()

    def resolve_pinned_ip(self, target: Target) -> str:
        """Resolve and validate the target destination according to policy without connecting."""
        answers = self.resolver.resolve(target.hostname, target.port)
        return select_pinned_ip(target.hostname, answers, lab=self.config.lab)

    def _single_request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> NetworkResponse:
        """Execute a single pinned HTTPS request without following redirects."""
        if target.scheme != "https":
            raise PolicyError(f"Scheme '{target.scheme}' rejected: PinnedTransport is HTTPS only", reason="https_required")

        # 1. Target check
        check_target(target, self.config)

        # 2. DNS resolution (exactly ONCE)
        answers = self.resolver.resolve(target.hostname, target.port)

        # 3. Select pinned IP (validate every answer)
        pinned_ip = select_pinned_ip(target.hostname, answers, lab=self.config.lab)

        # 4. Consume rate limit token
        rate_key = (target.scheme, target.hostname, target.port)
        self.rate_limiter.acquire(rate_key, timeout=self.config.limits.timeout_seconds)

        # 5. Socket creation and pinned connect
        connect_timeout = getattr(self.config.limits, "connect_timeout_seconds", 5.0)
        sock = self.socket_factory()
        sock.settimeout(connect_timeout)
        if self.connect_observer:
            self.connect_observer(pinned_ip, target.port)

        start_time = self.clock()
        deadline = start_time + self.config.limits.timeout_seconds

        try:
            try:
                sock.connect((pinned_ip, target.port))

                # 6. TLS wrap with hostname verification and SNI
                if self.ssl_context_factory:
                    ctx = self.ssl_context_factory()
                else:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = True
                    ctx.verify_mode = ssl.CERT_REQUIRED

                ssock = ctx.wrap_socket(sock, server_hostname=target.hostname)
            except (socket.timeout, TimeoutError, ssl.SSLError) as exc:
                is_timeout = (
                    isinstance(exc, (socket.timeout, TimeoutError))
                    or "timed out" in str(exc).lower()
                )
                if is_timeout:
                    self.audit_log.record(
                        event_type="request_error",
                        hostname=target.hostname,
                        port=target.port,
                        pinned_ip=pinned_ip,
                        decision="error",
                        reason_code="connect_timeout",
                    )
                    raise TimeoutError("connect_timeout") from exc
                raise
        except Exception:
            sock.close()
            raise

        try:
            # 7. Send HTTP/1.1 request
            path = target.path if target.path.startswith("/") else f"/{target.path}"
            full_path = f"{path}?{target.query}" if target.query else path
            request_lines = [f"{method.upper()} {full_path} HTTP/1.1"]
            request_lines.append(f"Host: {target.hostname}")
            request_lines.append("Connection: close")

            # Check and format headers
            if headers:
                items = headers.items() if isinstance(headers, dict) else headers
                for k, v in items:
                    if any(c in k for c in "\r\n\0") or any(c in v for c in "\r\n\0"):
                        raise ValueError(f"CR/LF or NUL injection in request header: {k!r}: {v!r}")
                    if k.lower() not in ("host", "connection", "content-length"):
                        request_lines.append(f"{k}: {v}")

            body_bytes = body or b""
            if body_bytes:
                request_lines.append(f"Content-Length: {len(body_bytes)}")

            request_payload = "\r\n".join(request_lines).encode("latin-1") + b"\r\n\r\n" + body_bytes
            ssock.sendall(request_payload)

            # 8. Hand-written HTTP/1.1 response parser
            range_cap: int | None = None
            if headers:
                hdr_items = headers.items() if isinstance(headers, dict) else headers
                for hk, hv in hdr_items:
                    if str(hk).lower() == "range":
                        m = re.match(r"^\s*bytes\s*=\s*0-(\d+)\s*$", str(hv), re.IGNORECASE)
                        if m:
                            range_cap = int(m.group(1)) + 1
                        break
            response = self._parse_http_response(ssock, deadline, target, max_bytes=range_cap)
            elapsed_ms = (self.clock() - start_time) * 1000.0
            self.audit_log.record(
                event_type="request",
                hostname=target.hostname,
                port=target.port,
                pinned_ip=pinned_ip,
                decision="success",
                status_code=response.status_code,
            )
            return replace(response, elapsed_ms=elapsed_ms)
        except (socket.timeout, TimeoutError) as exc:
            sub_code = str(exc)
            if sub_code not in ("total_deadline_exceeded", "read_timeout"):
                sub_code = "total_deadline_exceeded" if self.clock() >= deadline else "read_timeout"
            self.audit_log.record(
                event_type="request_error",
                hostname=target.hostname,
                port=target.port,
                pinned_ip=pinned_ip,
                decision="error",
                reason_code=sub_code,
            )
            raise TimeoutError(sub_code) from exc
        finally:
            ssock.close()

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        """Execute a pinned HTTPS request with optional redirect following (default off)."""
        if not follow_redirects:
            return self._single_request(method, target, headers=headers, body=body)

        current_target = target
        current_headers = headers
        hop_chain: list[tuple[int, str]] = []
        max_hops = min(self.config.limits.max_redirects, 5)

        while True:
            resp = self._single_request(method, current_target, headers=current_headers, body=body)
            if 300 <= resp.status_code < 400:
                locations = resp.get_all("Location")
                if not locations or not locations[0].strip():
                    return NetworkResponse(
                        status_code=resp.status_code,
                        headers=resp.headers,
                        body=resp.body,
                        final_url=resp.final_url,
                        body_truncated=resp.body_truncated,
                        hop_chain=list(hop_chain),
                        elapsed_ms=resp.elapsed_ms,
                    )

                loc_raw = locations[0].strip()
                hop_chain.append((resp.status_code, loc_raw))

                if len(hop_chain) > max_hops:
                    self.audit_log.record(
                        event_type="policy_block",
                        hostname=current_target.hostname,
                        port=current_target.port,
                        pinned_ip="",
                        decision="blocked",
                        reason_code="redirect_loop",
                    )
                    raise PolicyError(f"Redirect limit exceeded (max {max_hops} hops)", reason="redirect_loop")

                new_url = urllib.parse.urljoin(resp.final_url, loc_raw)
                parsed = urllib.parse.urlsplit(new_url)

                # 1. Block HTTPS-to-HTTP
                if parsed.scheme.lower() != "https":
                    self.audit_log.record(
                        event_type="policy_block",
                        hostname=parsed.hostname or current_target.hostname,
                        port=parsed.port or 80,
                        pinned_ip="",
                        decision="blocked",
                        reason_code="https_required",
                    )
                    raise PolicyError(f"Scheme downgrade from https to {parsed.scheme} blocked", reason="https_required")

                # 2. Block cross-port
                new_port = parsed.port or 443
                if new_port != target.port:
                    self.audit_log.record(
                        event_type="policy_block",
                        hostname=parsed.hostname or current_target.hostname,
                        port=new_port,
                        pinned_ip="",
                        decision="blocked",
                        reason_code="cross_port_redirect_blocked",
                    )
                    raise PolicyError(
                        f"Cross-port redirect from {target.port} to {new_port} blocked",
                        reason="cross_port_redirect_blocked",
                    )

                new_target = Target(
                    scheme="https",
                    hostname=parsed.hostname or current_target.hostname,
                    port=new_port,
                    path=parsed.path or "/",
                    query=parsed.query or "",
                )

                # 3. Block out-of-scope hosts and check policy
                try:
                    check_target(new_target, self.config)
                except PolicyError as exc:
                    self.audit_log.record(
                        event_type="policy_block",
                        hostname=new_target.hostname,
                        port=new_target.port,
                        pinned_ip="",
                        decision="blocked",
                        reason_code=exc.reason,
                    )
                    raise

                # 4. No cookies/Authorization forwarded
                filtered_headers = []
                if current_headers:
                    items = (
                        current_headers.items()
                        if isinstance(current_headers, dict)
                        else current_headers
                    )
                    for k, v in items:
                        if k.lower() not in ("cookie", "authorization"):
                            filtered_headers.append((k, v))
                current_headers = filtered_headers
                current_target = new_target

            else:
                return NetworkResponse(
                    status_code=resp.status_code,
                    headers=resp.headers,
                    body=resp.body,
                    final_url=resp.final_url,
                    body_truncated=resp.body_truncated,
                    hop_chain=list(hop_chain),
                    elapsed_ms=resp.elapsed_ms,
                )

    def _recv_with_deadline(self, sock: socket.socket, n: int, deadline: float) -> bytes:
        remaining = deadline - self.clock()
        if remaining <= 0:
            raise TimeoutError("total_deadline_exceeded")
        sock.settimeout(min(self.config.limits.timeout_seconds, remaining))
        try:
            return sock.recv(n)
        except (socket.timeout, TimeoutError) as exc:
            if deadline - self.clock() <= 0:
                raise TimeoutError("total_deadline_exceeded") from exc
            raise TimeoutError("read_timeout") from exc

    def _parse_http_response(
        self,
        sock: socket.socket,
        deadline: float,
        target: Target,
        *,
        max_bytes: int | None = None,
    ) -> NetworkResponse:
        max_header_bytes = self.config.limits.max_header_bytes
        max_response_bytes = self.config.limits.max_response_bytes
        if max_bytes is not None and max_bytes > 0:
            max_response_bytes = min(max_response_bytes, max_bytes)

        buffer = bytearray()
        header_end = -1

        # Read until headers are complete (\r\n\r\n)
        while header_end == -1:
            chunk = self._recv_with_deadline(sock, 4096, deadline)
            if not chunk:
                break
            buffer.extend(chunk)
            if len(buffer) > max_header_bytes and b"\r\n\r\n" not in buffer[:max_header_bytes + 4]:
                raise ValueError(f"Response headers exceeded max_header_bytes limit of {max_header_bytes}")
            header_end = buffer.find(b"\r\n\r\n")

        if header_end == -1:
            raise ValueError("Malformed HTTP response: headers terminator not found")

        header_bytes = bytes(buffer[:header_end])
        if len(header_bytes) > max_header_bytes:
            raise ValueError(f"Response headers exceeded max_header_bytes limit of {max_header_bytes}")

        initial_body = bytes(buffer[header_end + 4:])
        lines = header_bytes.split(b"\r\n")
        if not lines or not lines[0]:
            raise ValueError("Empty HTTP response status line")

        # Status line: HTTP/1.x <status_code> <reason>
        status_line = lines[0].decode("latin-1")
        status_parts = status_line.split(None, 2)
        if len(status_parts) < 2:
            raise ValueError(f"Malformed HTTP status line: {status_line!r}")
        try:
            status_code = int(status_parts[1])
        except ValueError as exc:
            raise ValueError(f"Invalid HTTP status code: {status_parts[1]!r}") from exc

        # Parse headers
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                continue
            if b":" not in line:
                raise ValueError(f"Malformed HTTP header line: {line!r}")
            k_bytes, v_bytes = line.split(b":", 1)
            k = k_bytes.decode("latin-1").strip()
            v = v_bytes.decode("latin-1").strip()
            if any(c in k for c in "\r\n\0") or any(c in v for c in "\r\n\0"):
                raise ValueError(f"CR/LF or NUL injection detected in response header: {k!r}: {v!r}")
            headers.append((k, v))

        # Determine body framing
        transfer_encodings = [v.lower() for k, v in headers if k.lower() == "transfer-encoding"]
        content_lengths = [v for k, v in headers if k.lower() == "content-length"]

        body_truncated = False
        body_chunks = [initial_body]
        total_body_len = len(initial_body)

        if transfer_encodings and "chunked" in transfer_encodings[-1]:
            # Chunked transfer decoding
            body_chunks = []
            chunk_stream = bytearray(initial_body)
            while True:
                crlf_pos = chunk_stream.find(b"\r\n")
                while crlf_pos == -1:
                    chunk = self._recv_with_deadline(sock, 4096, deadline)
                    if not chunk:
                        break
                    chunk_stream.extend(chunk)
                    crlf_pos = chunk_stream.find(b"\r\n")

                if crlf_pos == -1:
                    break

                size_hex = bytes(chunk_stream[:crlf_pos]).split(b";")[0].strip()
                try:
                    chunk_size = int(size_hex, 16)
                except ValueError as exc:
                    raise ValueError(f"Invalid chunk size hex: {size_hex!r}") from exc

                chunk_stream = chunk_stream[crlf_pos + 2:]
                if chunk_size == 0:
                    break

                while len(chunk_stream) < chunk_size + 2:
                    chunk = self._recv_with_deadline(sock, 4096, deadline)
                    if not chunk:
                        break
                    chunk_stream.extend(chunk)

                chunk_data = bytes(chunk_stream[:chunk_size])
                chunk_stream = chunk_stream[chunk_size:]
                if chunk_stream.startswith(b"\r\n"):
                    chunk_stream = chunk_stream[2:]

                current_total = sum(len(c) for c in body_chunks)
                if current_total + len(chunk_data) > max_response_bytes:
                    allowed = max(0, max_response_bytes - current_total)
                    body_chunks.append(chunk_data[:allowed])
                    body_truncated = True
                    break
                else:
                    body_chunks.append(chunk_data)

            body = b"".join(body_chunks)

        elif content_lengths:
            cl = int(content_lengths[-1])
            target_len = min(cl, max_response_bytes)
            if cl > max_response_bytes:
                body_truncated = True

            while total_body_len < target_len:
                needed = target_len - total_body_len
                chunk = self._recv_with_deadline(sock, min(needed, 8192), deadline)
                if not chunk:
                    break
                body_chunks.append(chunk)
                total_body_len += len(chunk)

            body = b"".join(body_chunks)[:target_len]

        else:
            # Read until EOF
            while True:
                chunk = self._recv_with_deadline(sock, 8192, deadline)
                if not chunk:
                    break
                body_chunks.append(chunk)
                total_body_len += len(chunk)
                if total_body_len > max_response_bytes:
                    body_truncated = True
                    break
            body = b"".join(body_chunks)[:max_response_bytes]

        path = target.path if target.path.startswith("/") else f"/{target.path}"
        full_path = f"{path}?{target.query}" if target.query else path
        port_suffix = f":{target.port}" if target.port != 443 else ""
        final_url = f"https://{target.hostname}{port_suffix}{full_path}"

        return NetworkResponse(
            status_code=status_code,
            headers=headers,
            body=body,
            final_url=final_url,
            body_truncated=body_truncated,
        )

    def inspect_tls(self, target: Target) -> TLSInspection:
        """Inspect TLS certificates and verification state.

        Stage 1: Normal verifying handshake using pinned path.
        Stage 2 (only if Stage 1 failed on verification): Handshake-only unverified
                 connection to retrieve leaf certificate metadata.
        """
        check_target(target, self.config)
        answers = self.resolver.resolve(target.hostname, target.port)
        pinned_ip = select_pinned_ip(target.hostname, answers, lab=self.config.lab)

        rate_key = (target.scheme, target.hostname, target.port)
        self.rate_limiter.acquire(rate_key, timeout=self.config.limits.timeout_seconds)

        sock = self.socket_factory()
        sock.settimeout(self.config.limits.timeout_seconds)
        if self.connect_observer:
            self.connect_observer(pinned_ip, target.port)

        trust_source = "custom" if self.ssl_context_factory is not None else "system"

        try:
            sock.connect((pinned_ip, target.port))
            if self.ssl_context_factory:
                ctx = self.ssl_context_factory()
            else:
                ctx = ssl.create_default_context()
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED

            ssock = ctx.wrap_socket(sock, server_hostname=target.hostname)
            try:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    raise RuntimeError("No peer certificate returned from verified handshake")
                cert = x509.load_der_x509_certificate(der)
                not_before = cert.not_valid_before_utc.isoformat()
                not_after = cert.not_valid_after_utc.isoformat()
                fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                protocol_version = ssock.version()
                cipher_info = ssock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) >= 3 else None

                self.audit_log.record(
                    event_type="tls_inspection_stage1",
                    hostname=target.hostname,
                    port=target.port,
                    pinned_ip=pinned_ip,
                    decision="success",
                    reason_code="ok",
                )

                return TLSInspection(
                    hostname=target.hostname,
                    port=target.port,
                    chain_trusted=True,
                    hostname_matches=True,
                    not_before=not_before,
                    not_after=not_after,
                    certificate_fingerprint=fingerprint,
                    verification_error_code=None,
                    verification_error=None,
                    cause="ok",
                    trust_source=trust_source,
                    protocol_version=protocol_version,
                    cipher_name=cipher_name,
                    cipher_bits=cipher_bits,
                )
            finally:
                try:
                    ssock.unwrap()
                except Exception:
                    pass
                ssock.close()

        except (ssl.SSLCertVerificationError, ssl.SSLError) as exc:
            sock.close()
            # Stage 1 verification failed
            verif_code = getattr(exc, "verify_code", None)
            verif_msg = getattr(exc, "verify_message", str(exc))
            cause = _classify_tls_verification_error(exc)

            hostname_matches = False if cause == "hostname_mismatch" else None
            chain_trusted = True if cause == "hostname_mismatch" else False

            self.audit_log.record(
                event_type="tls_inspection_stage1",
                hostname=target.hostname,
                port=target.port,
                pinned_ip=pinned_ip,
                decision="error",
                reason_code=cause,
            )

            # Stage 2: Handshake-only connection to retrieve leaf certificate metadata
            not_before, not_after, fingerprint, protocol_version, cipher_name, cipher_bits = (
                self._unverified_tls_handshake_inspection(target, pinned_ip)
            )

            self.audit_log.record(
                event_type="tls_inspection_stage2",
                hostname=target.hostname,
                port=target.port,
                pinned_ip=pinned_ip,
                decision="success",
                reason_code="handshake_only",
            )

            return TLSInspection(
                hostname=target.hostname,
                port=target.port,
                chain_trusted=chain_trusted,
                hostname_matches=hostname_matches,
                not_before=not_before,
                not_after=not_after,
                certificate_fingerprint=fingerprint,
                verification_error_code=verif_code,
                verification_error=verif_msg,
                cause=cause,
                trust_source=trust_source,
                protocol_version=protocol_version,
                cipher_name=cipher_name,
                cipher_bits=cipher_bits,
            )

    def _unverified_tls_handshake_inspection(
        self, target: Target, pinned_ip: str
    ) -> tuple[str, str, str, str | None, str | None, int | None]:
        """STAGE 2 ONLY: Unverified TLS handshake to extract leaf certificate metadata.

        CRITICAL SECURITY INVARIANT:
        Verification is disabled ONLY in this isolated function for inspecting certificate
        properties (not_before, not_after, fingerprint) when Stage 1 verification failed.
        This function NEVER sends or receives application data.
        It is NEVER used by request().
        """
        # Consume second token for Stage 2 connection
        rate_key = (target.scheme, target.hostname, target.port)
        self.rate_limiter.acquire(rate_key, timeout=self.config.limits.timeout_seconds)

        sock = self.socket_factory()
        sock.settimeout(self.config.limits.timeout_seconds)
        if self.connect_observer:
            self.connect_observer(pinned_ip, target.port)

        try:
            sock.connect((pinned_ip, target.port))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            ssock = ctx.wrap_socket(sock, server_hostname=target.hostname)
            try:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    raise RuntimeError("No peer certificate returned from unverified handshake")
                cert = x509.load_der_x509_certificate(der)
                not_before = cert.not_valid_before_utc.isoformat()
                not_after = cert.not_valid_after_utc.isoformat()
                fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                protocol_version = ssock.version()
                cipher_info = ssock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) >= 3 else None
                return not_before, not_after, fingerprint, protocol_version, cipher_name, cipher_bits
            finally:
                try:
                    ssock.unwrap()
                except Exception:
                    pass
                ssock.close()
        except Exception:
            sock.close()
            raise
