"""Shared local mock server/transport fixtures (A3) for credibility sprint tests.

Provides deterministic, offline TransportProtocol fixtures covering four
adversarial web shapes that historically caused false-positive confirmations:
  1. CatchAllSPATransport: returns 200 OK HTML index shell for every path.
  2. JsonEchoTransport: echoes request JSON/query payloads back in JSON responses.
  3. AuthRequiredTransport: denies anonymous requests (401/403) and serves
     private data only with valid credentials.
  4. PublicResourceTransport: serves unauthenticated public catalog items across
     numeric IDs (/items/1, /items/2, ?id=1, ?id=2) with no auth boundary.
"""

from __future__ import annotations

import json
from typing import Any
import urllib.parse

from challenger.config import (
    AppConfig,
    AuthorizationConfig,
    LabConfig,
    ScopeConfig,
)
from challenger.net.resolver import FakeResolver
from challenger.net.soft404 import is_soft404_probe_path
from challenger.net.transport import NetworkResponse, Target, TLSInspection


def build_lab_config(
    *,
    host: str = "localhost",
    port: int = 443,
    target_url: str | None = None,
) -> AppConfig:
    """Return an authorized lab AppConfig targeting a local fixture."""
    url = target_url or f"https://{host}:{port}/"
    return AppConfig(
        authorization=AuthorizationConfig(acknowledged=True),
        scope=ScopeConfig(
            allowed_hosts=[host],
            allowed_schemes=["https"],
            allowed_ports_by_scheme={"https": [port]},
        ),
        lab=LabConfig(
            enabled=True,
            allow_loopback=True,
            allowed_hosts=[host],
            allowed_ports_by_scheme={"https": [port]},
        ),
        targets=[url],
    )


def _norm_headers(headers: list[tuple[str, str]] | dict[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    if isinstance(headers, dict):
        return {str(k).lower(): str(v) for k, v in headers.items()}
    return {str(k).lower(): str(v) for k, v in headers}


def _url_of(target: Target) -> str:
    netloc = target.hostname if target.port in (80, 443) else f"{target.hostname}:{target.port}"
    return urllib.parse.urlunsplit((target.scheme, netloc, target.path or "/", target.query or "", ""))


class _BaseMockTransport:
    def __init__(self, *, hostname: str = "localhost") -> None:
        self.resolver = FakeResolver({hostname: ["127.0.0.1"]})
        self.requests: list[tuple[str, str, dict[str, str], bytes | None]] = []
        self.soft404_probe_count: int = 0

    def _record(
        self,
        method: str,
        target: Target,
        headers: list[tuple[str, str]] | dict[str, str] | None,
        body: bytes | None,
    ) -> tuple[str, dict[str, str]]:
        url = _url_of(target)
        hdrs = _norm_headers(headers)
        self.requests.append((method.upper(), url, hdrs, body))
        if is_soft404_probe_path(target.path or "/"):
            self.soft404_probe_count += 1
        return url, hdrs

    def inspect_tls(self, target: Target) -> TLSInspection:
        return TLSInspection(
            hostname=target.hostname,
            port=target.port,
            chain_trusted=True,
            hostname_matches=True,
            not_before="2025-01-01T00:00:00Z",
            not_after="2030-01-01T00:00:00Z",
            certificate_fingerprint="00" * 32,
        )


class CatchAllSPATransport(_BaseMockTransport):
    """Returns identical 200 OK SPA HTML shell for every path including random probes."""

    DEFAULT_HTML = (
        b"<!doctype html><html><head><title>App</title></head>"
        b'<body><div id="root">Loading App...</div><script src="/app.js"></script></body></html>'
    )

    def __init__(
        self,
        *,
        html_body: bytes | None = None,
        extra_headers: list[tuple[str, str]] | None = None,
        hostname: str = "localhost",
    ) -> None:
        super().__init__(hostname=hostname)
        self.html_body = html_body if html_body is not None else self.DEFAULT_HTML
        self.extra_headers = list(extra_headers or [])

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        url, _ = self._record(method, target, headers, body)
        resp_headers = [("Content-Type", "text/html; charset=utf-8")] + list(self.extra_headers)
        return NetworkResponse(
            status_code=200,
            headers=resp_headers,
            body=self.html_body,
            final_url=url,
            elapsed_ms=5.0,
        )


class JsonEchoTransport(_BaseMockTransport):
    """Echoes request method, path, query, and JSON/raw body back as JSON."""

    def __init__(self, *, hostname: str = "localhost", chat_paths: set[str] | None = None) -> None:
        super().__init__(hostname=hostname)
        self.chat_paths = chat_paths

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        url, _ = self._record(method, target, headers, body)
        if is_soft404_probe_path(target.path or "/"):
            return NetworkResponse(
                status_code=404,
                headers=[("Content-Type", "application/json")],
                body=b'{"error":"not found"}',
                final_url=url,
                elapsed_ms=4.0,
            )
        if self.chat_paths is not None and (target.path or "/") not in self.chat_paths:
            return NetworkResponse(
                status_code=404,
                headers=[("Content-Type", "application/json")],
                body=b'{"error":"not found"}',
                final_url=url,
                elapsed_ms=4.0,
            )
        parsed_body: Any = None
        if body:
            raw_text = body.decode("utf-8", errors="replace")
            try:
                parsed_body = json.loads(raw_text)
            except Exception:
                parsed_body = raw_text
        payload = json.dumps(
            {
                "echo": True,
                "method": method.upper(),
                "path": target.path or "/",
                "query": target.query or "",
                "received": parsed_body,
            }
        ).encode("utf-8")
        return NetworkResponse(
            status_code=200,
            headers=[("Content-Type", "application/json; charset=utf-8")],
            body=payload,
            final_url=url,
            elapsed_ms=5.0,
        )


class AuthRequiredTransport(_BaseMockTransport):
    """Enforces authentication; anonymous/missing credentials receive 401."""

    VALID_TOKENS = {
        "bearer valid-user-a-token": {"user": "alice", "email": "alice@example.com", "account_id": 1},
        "bearer valid-user-b-token": {"user": "bob", "email": "bob@example.com", "account_id": 2},
    }

    def __init__(
        self,
        *,
        protected_paths: set[str] | None = None,
        unauth_status: int = 401,
        accept_alg_none: bool = False,
        hostname: str = "localhost",
    ) -> None:
        super().__init__(hostname=hostname)
        self.protected_paths = protected_paths or {"/api/profile", "/account", "/api/user/1", "/api/user/2"}
        self.unauth_status = unauth_status
        self.accept_alg_none = accept_alg_none

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        url, hdrs = self._record(method, target, headers, body)
        path = target.path or "/"
        if is_soft404_probe_path(path):
            return NetworkResponse(
                status_code=404,
                headers=[("Content-Type", "application/json")],
                body=b'{"error":"not found"}',
                final_url=url,
                elapsed_ms=4.0,
            )
        if path == "/":
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "text/html")],
                body=b"<html><body>Welcome. Please <a href='/login'>login</a>.</body></html>",
                final_url=url,
                elapsed_ms=4.0,
            )
        if path not in self.protected_paths:
            return NetworkResponse(
                status_code=404,
                headers=[("Content-Type", "application/json")],
                body=b'{"error":"not found"}',
                final_url=url,
                elapsed_ms=4.0,
            )
        auth_val = hdrs.get("authorization", "")
        cookie_val = hdrs.get("cookie", "")
        key = auth_val.lower()
        if key in self.VALID_TOKENS:
            data = dict(self.VALID_TOKENS[key], path=path)
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/json"), ("Cache-Control", "private, no-store")],
                body=json.dumps(data).encode("utf-8"),
                final_url=url,
                elapsed_ms=5.0,
            )
        if self.accept_alg_none and auth_val.lower().startswith("bearer "):
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/json")],
                body=json.dumps({"user": "forged", "path": path}).encode("utf-8"),
                final_url=url,
                elapsed_ms=5.0,
            )
        if "session=valid" in cookie_val:
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/json"), ("Cache-Control", "private, no-store")],
                body=json.dumps({"user": "cookie-user", "path": path}).encode("utf-8"),
                final_url=url,
                elapsed_ms=5.0,
            )
        return NetworkResponse(
            status_code=self.unauth_status,
            headers=[("Content-Type", "application/json")],
            body=b'{"error":"authentication required"}',
            final_url=url,
            elapsed_ms=4.0,
        )


class PublicResourceTransport(_BaseMockTransport):
    """Serves unauthenticated public catalog items across numeric IDs (/items/<n> or ?id=<n>)."""

    CATALOG: dict[str, dict[str, Any]] = {
        "1": {"id": 1, "name": "Widget Alpha", "category": "tools", "price": 9.99},
        "2": {"id": 2, "name": "Widget Beta", "category": "tools", "price": 14.50},
        "3": {"id": 3, "name": "Widget Gamma", "category": "parts", "price": 4.25},
        "0": {"id": 0, "name": "Sample Catalog Intro", "category": "info", "price": 0.0},
    }

    def request(
        self,
        method: str,
        target: Target,
        *,
        headers: list[tuple[str, str]] | dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
    ) -> NetworkResponse:
        url, _ = self._record(method, target, headers, body)
        path = target.path or "/"
        if is_soft404_probe_path(path):
            return NetworkResponse(
                status_code=404,
                headers=[("Content-Type", "application/json")],
                body=b'{"error":"not found"}',
                final_url=url,
                elapsed_ms=4.0,
            )
        item_id: str | None = None
        if target.query:
            params = urllib.parse.parse_qs(target.query, keep_blank_values=True)
            for key in ("id", "user", "account", "order", "item"):
                if key in params and params[key]:
                    item_id = params[key][0]
                    break
        if item_id is None and path.startswith("/items/"):
            item_id = path.split("/items/", 1)[1].strip("/")

        if item_id in self.CATALOG:
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/json"), ("Cache-Control", "public, max-age=60")],
                body=json.dumps({"catalog_item": self.CATALOG[item_id]}).encode("utf-8"),
                final_url=url,
                elapsed_ms=4.0,
            )
        if path in ("/", "/items", "/items/"):
            return NetworkResponse(
                status_code=200,
                headers=[("Content-Type", "application/json"), ("Cache-Control", "public, max-age=60")],
                body=json.dumps({"items": list(self.CATALOG.values())}).encode("utf-8"),
                final_url=url,
                elapsed_ms=4.0,
            )
        return NetworkResponse(
            status_code=404,
            headers=[("Content-Type", "application/json")],
            body=b'{"error":"not found"}',
            final_url=url,
            elapsed_ms=4.0,
        )
