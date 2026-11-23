"""IAST (interactive/gray-box) agent: a stdlib-only WSGI middleware that
watches whether the scanner's canary values reach dangerous code sinks.

Deployment: wrap the target app's WSGI callable::

    app = ChallengerIASTMiddleware(app, api_key="...")

During any request carrying a ``challenger-iast-<token>`` canary (in the
query string or request body), the middleware installs a per-thread
``sys.setprofile`` hook (the profile hook, unlike settrace, also receives
``c_call`` events for builtins like eval and os.system). When a watched sink (eval/exec, os.system,
subprocess.*, sqlite3 execute, ...) is called with the canary visible in
the calling frame's locals, the hit is recorded with file + line. The
scanner then queries the agent endpoint (``/.challenger-iast``) with the
shared API key to retrieve hits — code-level proof of tainted data flow.

Safety: the middleware never blocks or mutates requests; it only observes.
Recorded data is bounded (per-token hit caps, oldest-token eviction).

Limitations: per-thread tracing covers synchronous WSGI workers; async
frameworks or greenlet-based servers need framework-specific agents (not
implemented here). This is an opt-in lab/staging agent, never for
production traffic volume.
"""

from __future__ import annotations

import json
import re
import sys
import threading
from typing import Any, Callable, Iterable

CANARY_RE = re.compile(r"challenger-iast-[a-z0-9]{6,32}")

# (module, function-name) pairs treated as dangerous sinks. Pure-python
# wrappers are matched on "call" events, C/builtins on "c_call" events.
DEFAULT_SINKS: frozenset[tuple[str, str]] = frozenset({
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("os", "system"),
    ("os", "popen"),
    ("subprocess", "run"),
    ("subprocess", "call"),
    ("subprocess", "check_output"),
    ("subprocess", "Popen"),
    ("sqlite3", "execute"),
    ("sqlite3", "executemany"),
})

AGENT_VERSION = 1
MAX_HITS_PER_TOKEN = 64


class ChallengerIASTMiddleware:
    """WSGI middleware: canary-to-sink tracer + key-gated query endpoint."""

    def __init__(
        self,
        app: Callable,
        api_key: str,
        agent_path: str = "/.challenger-iast",
        sinks: Iterable[tuple[str, str]] | None = None,
        max_tokens: int = 256,
    ) -> None:
        if not api_key:
            raise ValueError("IAST middleware requires a non-empty api_key")
        self.app = app
        self.api_key = api_key
        self.agent_path = agent_path
        self.sinks = frozenset(sinks) if sinks is not None else DEFAULT_SINKS
        self.max_tokens = max_tokens
        self._hits: dict[str, list[dict[str, Any]]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # WSGI entry point
    # ------------------------------------------------------------------

    def __call__(self, environ: dict, start_response: Callable):
        if environ.get("PATH_INFO", "") == self.agent_path:
            return self._handle_agent(environ, start_response)

        tokens = self._extract_canaries(environ)
        if not tokens:
            return self.app(environ, start_response)

        with self._lock:
            for token in tokens:
                self._hits.setdefault(token, [])
            self._evict_if_needed()

        tracer = self._make_tracer(tokens)
        # sys.setprofile (not settrace): only the profile hook receives
        # "c_call" events for builtins/C functions like eval and os.system.
        sys.setprofile(tracer)
        try:
            return self.app(environ, start_response)
        finally:
            sys.setprofile(None)

    # ------------------------------------------------------------------
    # Canary extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_canaries(environ: dict) -> set[str]:
        found: set[str] = set()
        for match in CANARY_RE.finditer(environ.get("QUERY_STRING", "") or ""):
            found.add(match.group(0))
        # Best-effort body scan (bounded read; body is replaced for the app)
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        if 0 < length <= 1_000_000:
            body_stream = environ.get("wsgi.input")
            if body_stream is not None:
                body = body_stream.read(length)
                import io

                environ["wsgi.input"] = io.BytesIO(body)  # restore for app
                for match in CANARY_RE.finditer(body.decode("latin-1", errors="replace")):
                    found.add(match.group(0))
        return found

    # ------------------------------------------------------------------
    # Tracing
    # ------------------------------------------------------------------

    def _make_tracer(self, tokens: set[str]) -> Callable:
        sinks = self.sinks
        record = self._record

        def _tokens_in_scope(frame) -> list[str]:
            hits = []
            for value in frame.f_locals.values():
                if isinstance(value, str):
                    hits.extend(t for t in tokens if t in value)
                elif isinstance(value, bytes):
                    hits.extend(t for t in tokens if t.encode() in value)
            return hits

        def tracer(frame, event, arg):
            if event == "call":
                module = frame.f_globals.get("__name__", "")
                name = frame.f_code.co_name
                if (module, name) in sinks:
                    for token in _tokens_in_scope(frame):
                        record(token, f"{module}.{name}",
                               frame.f_code.co_filename, frame.f_lineno)
            elif event == "c_call":
                module = getattr(arg, "__module__", None) or ""
                if not module:
                    owner = getattr(arg, "__self__", None)
                    if owner is not None:
                        module = type(owner).__module__ or ""
                name = getattr(arg, "__name__", "") or type(arg).__name__
                if (module, name) in sinks:
                    for token in _tokens_in_scope(frame):
                        record(token, f"{module}.{name}",
                               frame.f_code.co_filename, frame.f_lineno)

        return tracer

    def _record(self, token: str, sink: str, filename: str, lineno: int) -> None:
        with self._lock:
            hits = self._hits.get(token)
            if hits is None:
                return
            if len(hits) >= MAX_HITS_PER_TOKEN:
                return
            entry = {"sink": sink, "file": filename, "line": lineno}
            if entry not in hits:
                hits.append(entry)

    def _evict_if_needed(self) -> None:
        while len(self._hits) > self.max_tokens:
            self._hits.pop(next(iter(self._hits)))

    # ------------------------------------------------------------------
    # Agent query endpoint
    # ------------------------------------------------------------------

    def _handle_agent(self, environ: dict, start_response: Callable):
        from urllib.parse import parse_qs

        params = parse_qs(environ.get("QUERY_STRING", "") or "")
        key = (params.get("key") or [""])[0]
        if key != self.api_key:
            start_response("403 Forbidden", [("Content-Type", "application/json")])
            return [json.dumps({"error": "invalid api key"}).encode("utf-8")]

        token = (params.get("token") or [""])[0]
        with self._lock:
            if token:
                payload = {
                    "agent": "challenger-iast",
                    "version": AGENT_VERSION,
                    "token": token,
                    "token_seen": token in self._hits,
                    "hits": list(self._hits.get(token, [])),
                }
            else:
                payload = {
                    "agent": "challenger-iast",
                    "version": AGENT_VERSION,
                    "tokens_tracked": len(self._hits),
                }
        start_response("200 OK", [("Content-Type", "application/json")])
        return [json.dumps(payload).encode("utf-8")]
