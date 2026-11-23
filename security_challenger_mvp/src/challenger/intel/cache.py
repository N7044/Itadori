"""TTL disk cache for threat-intel API responses.

Each cache entry is one JSON file: {"fetched_at": epoch, "payload": ...}.
Filenames are sha256 of the cache key so any URL/params are safe on disk.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any


class IntelCache:
    def __init__(self, cache_dir: Path, ttl_hours: float = 24.0) -> None:
        self.dir = Path(cache_dir)
        self.ttl_seconds = ttl_hours * 3600.0

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.dir / f"{digest}.json"

    def get(self, key: str, *, allow_stale: bool = False) -> Any | None:
        """Return cached payload, or None. allow_stale returns expired entries
        (used by offline mode where stale data beats no data)."""
        path = self._path(key)
        if not path.exists():
            return None
        try:
            blob = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        age = time.time() - float(blob.get("fetched_at", 0))
        if age > self.ttl_seconds and not allow_stale:
            return None
        return blob.get("payload")

    def put(self, key: str, payload: Any) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        blob = {"fetched_at": time.time(), "payload": payload}
        self._path(key).write_text(
            json.dumps(blob, separators=(",", ":")), encoding="utf-8"
        )
