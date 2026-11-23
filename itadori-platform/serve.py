"""ITADORI platform dev server.

Serves the static frontend AND proxies /api/* to the challenger dashboard
(default http://127.0.0.1:8000) so the browser never hits CORS walls.
Stdlib only — no dependencies.

Usage:
    python serve.py [--port 5173] [--backend http://127.0.0.1:8000]

Then open http://127.0.0.1:5173/        (landing)
         http://127.0.0.1:5173/app.html (dashboard)
"""

from __future__ import annotations

import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent


class Handler(BaseHTTPRequestHandler):
    backend = "http://127.0.0.1:8000"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _proxy(self):
        target = urlsplit(self.backend)
        conn = http.client.HTTPConnection(target.hostname, target.port or 8000, timeout=15)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "content-length", "connection")}
        conn.request(self.command, self.path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() in ("content-type", "cache-control"):
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
        conn.close()

    def do_GET(self):
        if self.path.startswith("/api/"):
            return self._proxy()
        self._static()

    def do_POST(self):
        if self.path.startswith("/api/"):
            return self._proxy()
        self.send_error(404)

    def do_PUT(self):
        if self.path.startswith("/api/"):
            return self._proxy()
        self.send_error(404)

    def _static(self):
        path = urlsplit(self.path).path
        if path in ("", "/"):
            path = "/index.html"
        target = (ROOT / path.lstrip("/")).resolve()
        if ROOT not in target.parents and target != ROOT:
            return self.send_error(403)
        if not target.is_file():
            return self.send_error(404)
        ctype = {".html": "text/html; charset=utf-8", ".css": "text/css",
                 ".js": "text/javascript", ".json": "application/json",
                 ".svg": "image/svg+xml", ".png": "image/png",
                 ".md": "text/markdown; charset=utf-8"}.get(target.suffix, "application/octet-stream")
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5173)
    ap.add_argument("--backend", default="http://127.0.0.1:8000")
    args = ap.parse_args()
    Handler.backend = args.backend
    print(f"ITADORI platform → http://127.0.0.1:{args.port}  (backend proxy → {args.backend})")
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
