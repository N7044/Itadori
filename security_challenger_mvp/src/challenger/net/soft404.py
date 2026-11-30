"""Shared origin-level soft-404 / catch-all baseline detection.

Issues at most one random-path GET request per origin (scheme, host, port)
and caches the signature so checks can reject catch-all / SPA 200 fallbacks
without repeating baseline probes across rules or endpoints.
"""

from dataclasses import dataclass, field
import hashlib
import re
import threading
import uuid
from typing import Any

from challenger.discovery.simhash import hamming_distance, simhash64
from challenger.net.transport import NetworkResponse, Target

SOFT404_PATH_PREFIX = "/__challenger_soft404_"
_TOKEN_RE = re.compile(r"\w+")
_WHITESPACE_RE = re.compile(r"\s+")


def is_soft404_probe_path(path: str) -> bool:
    """Return True if path is a shared soft-404 baseline probe path."""
    return (path or "").startswith(SOFT404_PATH_PREFIX)


def _normalize_body(body_text: str, probed_path: str) -> str:
    text = body_text or ""
    if probed_path:
        text = text.replace(probed_path, "__PATH__")
        stripped = probed_path.lstrip("/")
        if stripped:
            text = text.replace(stripped, "__PATH__")
    return _WHITESPACE_RE.sub(" ", text).strip()


def _header_value(headers: Any, name: str) -> str:
    lower_name = name.lower()
    for k, v in (headers or ()):
        if str(k).lower() == lower_name:
            return str(v)
    return ""


@dataclass(frozen=True)
class Soft404Baseline:
    """Cached baseline signature for a non-existent path on a single origin."""

    origin: str
    path: str
    available: bool
    status_code: int = 0
    content_type: str = ""
    norm_body: str = ""
    body_hash: str = ""
    simhash: int = 0
    token_count: int = 0
    response: NetworkResponse | None = None

    @classmethod
    def unavailable(cls, origin: str, path: str) -> "Soft404Baseline":
        return cls(origin=origin, path=path, available=False)

    @classmethod
    def from_response(cls, origin: str, path: str, response: NetworkResponse) -> "Soft404Baseline":
        raw_bytes = response.body or b""
        body_text = raw_bytes.decode("utf-8", errors="replace")
        norm = _normalize_body(body_text, path)
        ct = _header_value(response.headers, "content-type").lower()
        return cls(
            origin=origin,
            path=path,
            available=True,
            status_code=int(response.status_code),
            content_type=ct,
            norm_body=norm,
            body_hash=hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest(),
            simhash=simhash64(norm),
            token_count=len(_TOKEN_RE.findall(norm)),
            response=response,
        )

    def matches_response(
        self,
        status_code: int,
        body: bytes,
        *,
        probed_path: str = "",
        max_hamming_distance: int = 3,
    ) -> bool:
        """Return True when candidate response is indistinguishable from this baseline."""
        if not self.available:
            return False
        if int(status_code) != self.status_code:
            return False

        cand_text = (body or b"").decode("utf-8", errors="replace")
        norm_cand = _normalize_body(cand_text, probed_path)
        if norm_cand == self.norm_body:
            return True

        cand_tokens = len(_TOKEN_RE.findall(norm_cand))
        if self.token_count >= 20 and cand_tokens >= 20:
            base_len = max(1, len(self.norm_body))
            cand_len = len(norm_cand)
            ratio = cand_len / base_len
            if 0.80 <= ratio <= 1.25:
                cand_sim = simhash64(norm_cand)
                if hamming_distance(self.simhash, cand_sim) <= max_hamming_distance:
                    return True
        return False


@dataclass
class Soft404Cache:
    """Thread-safe per-origin cache of Soft404Baseline probes."""

    _lock: threading.Lock = field(default_factory=threading.Lock)
    _baselines: dict[tuple[str, str, int], Soft404Baseline] = field(default_factory=dict)

    def get(self, target: Target) -> Soft404Baseline | None:
        key = (target.scheme, target.hostname, target.port)
        with self._lock:
            return self._baselines.get(key)

    def get_or_fetch(self, target: Target, transport: Any) -> Soft404Baseline:
        """Return cached origin baseline or issue a single random-path GET request."""
        key = (target.scheme, target.hostname, target.port)
        with self._lock:
            existing = self._baselines.get(key)
            if existing is not None:
                return existing

        probe_path = f"{SOFT404_PATH_PREFIX}{uuid.uuid4().hex[:12]}"
        probe_target = Target(
            scheme=target.scheme,
            hostname=target.hostname,
            port=target.port,
            path=probe_path,
            query="",
        )
        try:
            resp = transport.request("GET", probe_target, follow_redirects=False)
            baseline = Soft404Baseline.from_response(target.origin, probe_path, resp)
        except Exception:
            baseline = Soft404Baseline.unavailable(target.origin, probe_path)

        with self._lock:
            # Preserve first stored baseline if another thread populated concurrently.
            stored = self._baselines.setdefault(key, baseline)
        return stored
