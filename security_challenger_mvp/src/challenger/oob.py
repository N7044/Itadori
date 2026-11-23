"""Out-of-band (OOB) callback infrastructure for blind-vulnerability proof.

Some weaknesses produce no visible response difference — the only honest
proof is that the TARGET reached out to a listener WE control. This module
provides that listener: a threaded HTTP server bound strictly to loopback
(plus per-probe token minting and hit correlation).

Discipline:
- Loopback-only binding. A remote production server cannot reach 127.0.0.1,
  so OOB confirmation is inherently a lab/local capability today; running the
  listener on a public interface is a deployment decision for the operator,
  not something the scanner does silently.
- Hits are recorded, never executed: the listener answers 200 OK with a
  static body and stores request metadata (token, method, source, path).
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Any, Callable
import urllib.parse
import uuid


@dataclass
class CallbackHit:
    timestamp: str
    client_ip: str
    path: str
    method: str
    probe_id: str | None = None
    param: str | None = None


class CallbackRequestHandler(BaseHTTPRequestHandler):
    """Minimal HTTP handler that records incoming callback hits without executing any payload."""

    server: Any

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self._record_hit()

    def do_POST(self) -> None:
        self._record_hit()

    def do_HEAD(self) -> None:
        self._record_hit()

    def _record_hit(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query)

        # Hit-query API: lets a remote scanner poll this listener for hits.
        # Gated by X-OOB-Key when the server was started with an API key.
        if parsed.path.rstrip("/") == "/_oob/hits":
            self._serve_hits(q)
            return

        probe_id = q.get("probe", [None])[0]
        # Path-token form (/<token>/...) used by the generic OOB session.
        if probe_id is None:
            segment = parsed.path.lstrip("/").split("/", 1)[0]
            if segment and all(c in "0123456789abcdef" for c in segment) and len(segment) >= 12:
                probe_id = segment
        param = q.get("param", [None])[0]

        hit = CallbackHit(
            timestamp=datetime.now(timezone.utc).isoformat(),
            client_ip=self.client_address[0],
            path=self.path,
            method=self.command,
            probe_id=probe_id,
            param=param,
        )
        self.server.record_hit(hit)

        resp_body = b"OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(resp_body)

    def _serve_hits(self, query: dict[str, list[str]]) -> None:
        api_key = getattr(self.server, "api_key", None)
        if api_key:
            presented = self.headers.get("X-OOB-Key", "")
            if presented != api_key:
                body = b'{"error": "forbidden"}\n'
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        token = query.get("token", [None])[0]
        hits = self.server.get_all_hits()
        if token is not None:
            hits = [h for h in hits if h.probe_id == token]
        payload = {
            "hits": [
                {
                    "timestamp": h.timestamp,
                    "client_ip": h.client_ip,
                    "path": h.path,
                    "method": h.method,
                    "probe_id": h.probe_id,
                    "param": h.param,
                }
                for h in hits
            ]
        }
        body = (json.dumps(payload) + "\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class CallbackListener:
    """Threaded local-only HTTP listener binding strictly to 127.0.0.1 on an ephemeral port."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(
                f"OOB callback listener must strictly bind to loopback (127.0.0.1), refused host: {host!r}"
            )

        self.host = "127.0.0.1"
        self.server = ThreadingHTTPServer((self.host, port), CallbackRequestHandler)
        self.server.record_hit = self._record_hit
        self.server.get_all_hits = self._get_all_hits
        self.server.api_key = None
        self.port = self.server.server_address[1]
        self.hits: list[CallbackHit] = []
        self._hit_event = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def _record_hit(self, hit: CallbackHit) -> None:
        with self._lock:
            self.hits.append(hit)
            self._hit_event.set()

    def _get_all_hits(self) -> list["CallbackHit"]:
        with self._lock:
            return list(self.hits)

    def get_hits_for_probe(self, probe_id: str) -> list[CallbackHit]:
        with self._lock:
            return [h for h in self.hits if h.probe_id == probe_id]

    def wait_for_hit(self, probe_id: str, timeout: float = 2.0) -> CallbackHit | None:
        deadline = datetime.now(timezone.utc).timestamp() + timeout
        while True:
            hits = self.get_hits_for_probe(probe_id)
            if hits:
                return hits[0]
            remaining = deadline - datetime.now(timezone.utc).timestamp()
            if remaining <= 0:
                break
            self._hit_event.wait(min(remaining, 0.05))
            self._hit_event.clear()
        return None

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass

    def __enter__(self) -> "CallbackListener":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class OOBSession:
    """Per-scan OOB channel: mints unique callback URLs and correlates hits.

    Each payload that needs blind proof gets its own token; the token is
    embedded in the callback URL path so one listener serves every probe of
    the run.
    """

    def __init__(self, listener: CallbackListener) -> None:
        self._listener = listener

    def new_token(self) -> str:
        return uuid.uuid4().hex[:16]

    def callback_url(self, token: str) -> str:
        return f"http://127.0.0.1:{self._listener.port}/{token}"

    def wait_hit(self, token: str, timeout: float) -> CallbackHit | None:
        return self._listener.wait_for_hit(token, timeout)

    def hit_count(self, token: str) -> int:
        return len(self._listener.get_hits_for_probe(token))


class PublicCallbackListener(CallbackListener):
    """Internet-facing callback listener for remote-target (OAST) proof.

    DEPLOYMENT DECISION: unlike CallbackListener this binds to a
    non-loopback interface ON PURPOSE, so remote targets can reach it. Run
    it on infrastructure you control (e.g. a VPS) and always set --api-key:
    the hit-query API discloses scan metadata to anyone who can reach it.
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 0,
                 api_key: str | None = None) -> None:
        # Bypass the loopback-only guard of the parent __init__.
        self.host = host
        self.server = ThreadingHTTPServer((self.host, port), CallbackRequestHandler)
        self.server.record_hit = self._record_hit
        self.server.get_all_hits = self._get_all_hits
        self.server.api_key = api_key
        self.port = self.server.server_address[1]
        self.hits: list[CallbackHit] = []
        self._hit_event = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()


FetchFn = Callable[[str, dict[str, str]], Any]


def _default_fetch(url: str, headers: dict[str, str]) -> Any:
    """Live HTTP GET -> parsed JSON. Isolated so tests inject a fake."""
    import httpx

    resp = httpx.get(url, headers=headers, timeout=10.0, follow_redirects=True)
    resp.raise_for_status()
    return resp.json()


class RemoteCallbackChannel:
    """Client side of a publicly hosted callback listener (OAST).

    The scanner mints tokens, embeds {base_url}/{token} callback URLs in
    payloads, then polls the listener's /_oob/hits API to correlate hits.
    Works against PublicCallbackListener or any compatible endpoint.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        fetch: FetchFn | None = None,
        sleep: Callable[[float], None] = time.sleep,
        poll_interval: float = 0.25,
    ) -> None:
        base = (base_url or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError(
                f"OOB public base URL must be http(s)://, got: {base_url!r}"
            )
        self.base_url = base
        self.api_key = api_key
        self._fetch = fetch or _default_fetch
        self._sleep = sleep
        self._poll_interval = poll_interval

    def new_token(self) -> str:
        return uuid.uuid4().hex[:16]

    def callback_url(self, token: str) -> str:
        return f"{self.base_url}/{token}"

    def _hits(self, token: str) -> list[CallbackHit]:
        url = f"{self.base_url}/_oob/hits?token={token}"
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-OOB-Key"] = self.api_key
        try:
            data = self._fetch(url, headers)
        except Exception:
            return []
        out: list[CallbackHit] = []
        for row in (data or {}).get("hits", []):
            if not isinstance(row, dict):
                continue
            out.append(
                CallbackHit(
                    timestamp=str(row.get("timestamp", "")),
                    client_ip=str(row.get("client_ip", "")),
                    path=str(row.get("path", "")),
                    method=str(row.get("method", "")),
                    probe_id=row.get("probe_id"),
                    param=row.get("param"),
                )
            )
        return out

    def wait_hit(self, token: str, timeout: float) -> CallbackHit | None:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            hits = self._hits(token)
            if hits:
                return hits[0]
            if time.monotonic() >= deadline:
                return None
            self._sleep(min(self._poll_interval, max(0.0, deadline - time.monotonic())))

    def hit_count(self, token: str) -> int:
        return len(self._hits(token))


def main(argv: list[str] | None = None) -> int:
    """Run a standalone public callback listener: `python -m challenger.oob`."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="challenger.oob",
        description="Public out-of-band callback listener (OAST). "
        "Deploy on infrastructure you control; remote targets phone home here.",
    )
    parser.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="bind port (default 8080)")
    parser.add_argument("--api-key", default=None,
                        help="shared secret required on the /_oob/hits query API")
    args = parser.parse_args(argv)

    listener = PublicCallbackListener(host=args.host, port=args.port, api_key=args.api_key)
    print(f"OOB listener on http://{args.host}:{listener.port} "
          f"(api key {'set' if args.api_key else 'NOT SET — hits API is open!'})")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
