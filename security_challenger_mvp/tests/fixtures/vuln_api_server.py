"""Reusable local TLS JSON/form/XML/auth API test fixture for Phases 2a-2d.

Serves HTTP/1.1 over TLS (using PKIFixture valid certs) via stdlib ThreadingHTTPServer
so every Content-Length request body is read verbatim in raw wire bytes and recorded in
`captured_requests` for exact payload/header/isolation assertions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import threading
from typing import Any, Callable
import urllib.parse


@dataclass
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    raw_body: bytes


RouteHandler = Callable[[RecordedRequest], tuple[int, list[tuple[str, str]], bytes] | None]


class VulnAPIFixtureServer:
    """Thread-safe local TLS HTTP server with raw request capture."""

    __test__ = False

    def __init__(
        self,
        cert_file: Path,
        key_file: Path,
        router: RouteHandler | None = None,
    ) -> None:
        self.router = router
        self.captured_requests: list[RecordedRequest] = []
        self._lock = threading.Lock()

        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle_any(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw_body = self.rfile.read(length) if length > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                rec = RecordedRequest(
                    method=self.command.upper(),
                    path=self.path,
                    headers=hdrs,
                    raw_body=raw_body,
                )
                with parent._lock:
                    parent.captured_requests.append(rec)

                status = 200
                resp_headers: list[tuple[str, str]] = [("Content-Type", "application/json")]
                resp_body = b'{"ok":true}'
                if parent.router is not None:
                    routed = parent.router(rec)
                    if routed is not None:
                        status, resp_headers, resp_body = routed

                self.send_response(status)
                has_cl = False
                for k, v in resp_headers:
                    if k.lower() == "content-length":
                        has_cl = True
                    self.send_header(k, v)
                if not has_cl:
                    self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command.upper() != "HEAD":
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._handle_any()

            def do_POST(self) -> None:
                self._handle_any()

            def do_PUT(self) -> None:
                self._handle_any()

            def do_PATCH(self) -> None:
                self._handle_any()

            def do_DELETE(self) -> None:
                self._handle_any()

            def do_HEAD(self) -> None:
                self._handle_any()

            def do_OPTIONS(self) -> None:
                self._handle_any()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port: int = self._httpd.server_address[1]
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        self._httpd.socket = ssl_ctx.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def default_vuln_api_router(req: RecordedRequest) -> tuple[int, list[tuple[str, str]], bytes]:
    """Reusable vulnerable + safe JSON/form API endpoints for testing."""
    parsed = urllib.parse.urlsplit(req.path)
    clean_path = parsed.path

    if clean_path == "/":
        return (
            200,
            [("Content-Type", "text/html")],
            (
                "<html><head><title>Fixture API</title></head><body>"
                '<form action="/api/contact" method="POST">'
                '<input name="name" value="alice" /><input name="message" value="hi" />'
                "</form>"
                '<a href="/api/search?q=widget">Search</a>'
                "</body></html>"
            ).encode("utf-8"),
        )

    if clean_path == "/api/auth/check" and req.method == "POST":
        try:
            data = json.loads(req.raw_body.decode("utf-8"))
        except Exception:
            return 400, [("Content-Type", "application/json")], b'{"error":"invalid json"}'
        if isinstance(data.get("email"), dict) and "$ne" in data["email"]:
            return 200, [("Content-Type", "application/json")], b'{"authenticated":true,"user":"admin"}'
        return 401, [("Content-Type", "application/json")], b'{"error":"invalid credentials"}'

    if clean_path == "/api/feedback" and req.method == "POST":
        try:
            data = json.loads(req.raw_body.decode("utf-8"))
        except Exception:
            return 400, [("Content-Type", "application/json")], b'{"error":"bad json"}'
        comment = str(data.get("comment") or "")
        if "'" in comment:
            return (
                500,
                [("Content-Type", "application/json")],
                b'{"error":"sqlite3.OperationalError: near \\"\'\\": syntax error"}',
            )
        return 200, [("Content-Type", "application/json")], b'{"saved":true}'

    if clean_path == "/api/safe/feedback" and req.method == "POST":
        return 200, [("Content-Type", "application/json")], b'{"saved":true}'

    if clean_path == "/api/search" and req.method == "GET":
        qs = urllib.parse.parse_qs(parsed.query)
        q = (qs.get("q") or [""])[0]
        if "'" in q:
            return (
                500,
                [("Content-Type", "text/plain")],
                b"sqlite3.OperationalError: unrecognized token",
            )
        return 200, [("Content-Type", "application/json")], json.dumps({"results": [q]}).encode("utf-8")

    return 404, [("Content-Type", "application/json")], b'{"error":"not found"}'
