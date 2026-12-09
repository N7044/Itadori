from collections.abc import Callable
from pathlib import Path
import logging
import sqlite3
import threading
import time

logger = logging.getLogger("challenger.net.ratelimit")

# After a shared-ceiling failure, skip retrying the SQLite path for this long
# so a broken database cannot add a connect attempt to every request.
_SHARED_RETRY_BACKOFF_SECONDS = 5.0


class RateLimitExceeded(Exception):
    """Raised when request frequency exceeds configured rate limits."""

    def __init__(self, message: str = "Rate limit exceeded", reason: str = "rate_limit_exceeded") -> None:
        super().__init__(message)
        self.reason = reason


class Bucket:
    """Single token bucket tracking available tokens and refill timestamps."""

    def __init__(self, capacity: float, rate: float, initial_time: float) -> None:
        self.capacity = float(capacity)
        self.rate = float(rate)
        self.tokens = float(capacity)
        self.last_update = float(initial_time)

    def refill(self, now: float) -> None:
        if now > self.last_update:
            elapsed = now - self.last_update
            self.tokens = min(self.capacity, self.tokens + (elapsed * self.rate))
            self.last_update = now


def _default_shared_bucket_key(key: tuple[str, str, int]) -> str:
    """Group related subdomains onto their registrable domain for global rate caps."""
    scheme, host, port = key
    try:
        from challenger.discovery.subenum import registrable_domain
        base_host = registrable_domain(host) or host
    except Exception:
        base_host = host
    return f"{scheme.lower()}:{base_host.lower()}:{int(port)}"


class TokenBucketRateLimiter:
    """Per-endpoint token bucket rate limiter with optional cross-process SQLite ceiling.

    Thread-safe: per-process bucket state is guarded by one lock. acquire() uses
    reservation accounting — the token is consumed under the lock (possibly
    driving the bucket negative, queueing behind earlier acquirers) and the
    caller then sleeps OUTSIDE the lock for exactly its reserved wait.

    When ``shared_db_path`` and ``shared_rate`` are configured, a second shared
    token bucket inside SQLite (``BEGIN IMMEDIATE``) coordinates across all
    concurrent Itadori processes sharing that directory so combined traffic to
    a target or its related subdomains cannot exceed ``shared_rate`` req/s.

    The shared ceiling is BEST-EFFORT coordination: if the SQLite database is
    locked past its busy timeout, full, corrupted, read-only or otherwise
    unusable, acquisition FAILS OPEN (the per-process bucket above remains the
    hard governor) — but never silently: every failure increments
    ``shared_failure_count``, sets ``shared_degraded``/``shared_last_error``,
    and logs a WARNING (rate-limited). Runners surface ``shared_health()`` in
    the report's ``config_summary`` the same way ``crawler_warning`` and
    ``check_coverage`` make partial coverage visible.
    """

    def __init__(
        self,
        requests_per_second: float = 2.0,
        burst: int = 3,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
        shared_db_path: Path | str | None = None,
        shared_rate: float | None = None,
        shared_burst: int | None = None,
        wall_clock: Callable[[], float] | None = None,
        shared_key_fn: Callable[[tuple[str, str, int]], str] | None = None,
    ) -> None:
        self.rate = float(requests_per_second)
        self.capacity = float(burst)
        self.clock = clock or time.monotonic
        self.sleeper = sleeper or time.sleep
        self.buckets: dict[tuple[str, str, int], Bucket] = {}
        self._lock = threading.Lock()
        self.shared_db_path: Path | None = Path(shared_db_path) if shared_db_path is not None else None
        self.shared_rate: float | None = float(shared_rate) if shared_rate is not None else None
        effective_shared = self.shared_rate if self.shared_rate is not None else self.rate
        self.shared_capacity: float = float(
            shared_burst if shared_burst is not None else max(1, min(int(burst), max(1, int(round(effective_shared)))))
        )
        self.wall_clock = wall_clock or time.time
        self.shared_key_fn = shared_key_fn or _default_shared_bucket_key
        self._shared_initialized = False
        self._shared_init_lock = threading.Lock()
        # Degradation visibility: a shared ceiling that silently stops working
        # is a security-relevant event, so failures are counted, remembered and
        # logged; runners surface shared_health() in the scan report.
        self.shared_degraded = False
        self.shared_failure_count = 0
        self.shared_last_error: str | None = None
        # Set by the transport wiring when the ceiling is intentionally off
        # (e.g. "lab_mode_default_storage") so the report can say WHY.
        self.shared_disabled_reason: str | None = None
        self._shared_retry_after = 0.0

    def _record_shared_failure(self, phase: str, exc: BaseException) -> None:
        self.shared_degraded = True
        self.shared_failure_count += 1
        self.shared_last_error = f"{type(exc).__name__} during {phase}: {exc}"
        self._shared_retry_after = float(self.wall_clock()) + _SHARED_RETRY_BACKOFF_SECONDS
        if self.shared_failure_count == 1 or self.shared_failure_count % 100 == 0:
            logger.warning(
                "Cross-process rate ceiling DEGRADED (%s failure #%d) for %s: %s. "
                "Failing open — only the per-process limit (%.3g req/s) is enforced until the "
                "shared database recovers.",
                phase,
                self.shared_failure_count,
                self.shared_db_path,
                exc,
                self.rate,
            )

    def shared_health(self) -> dict:
        """Structured snapshot of the cross-process ceiling for report surfacing."""
        return {
            "enabled": self.shared_db_path is not None and self.shared_rate is not None,
            "db_path": str(self.shared_db_path) if self.shared_db_path is not None else None,
            "shared_requests_per_second": self.shared_rate,
            "degraded": self.shared_degraded,
            "failure_count": self.shared_failure_count,
            "last_error": self.shared_last_error,
            "disabled_reason": self.shared_disabled_reason,
        }

    def _ensure_shared_schema(self) -> None:
        if self.shared_db_path is None:
            return
        with self._shared_init_lock:
            if self._shared_initialized:
                return
            self.shared_db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.shared_db_path), timeout=10.0, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=5000")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rate_buckets (
                        bucket_key TEXT PRIMARY KEY,
                        tokens REAL NOT NULL,
                        last_update REAL NOT NULL
                    )
                    """
                )
            finally:
                conn.close()
            self._shared_initialized = True

    def _reserve_shared(self, key: tuple[str, str, int], timeout: float | None) -> float:
        if self.shared_db_path is None or self.shared_rate is None or self.shared_rate <= 0:
            return 0.0
        if float(self.wall_clock()) < self._shared_retry_after:
            # Recently failed: stay failed-open without hammering a broken DB.
            return 0.0
        bucket_key = self.shared_key_fn(key)
        try:
            self._ensure_shared_schema()
            conn = sqlite3.connect(str(self.shared_db_path), timeout=10.0, isolation_level=None)
        except Exception as exc:
            # Schema/connect failures (missing dir, permissions, not-a-database,
            # CANTOPEN) degrade exactly like mid-transaction failures below.
            self._record_shared_failure("init", exc)
            return 0.0
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("BEGIN IMMEDIATE")
            now = float(self.wall_clock())
            row = conn.execute(
                "SELECT tokens, last_update FROM rate_buckets WHERE bucket_key = ?",
                (bucket_key,),
            ).fetchone()
            if row is None:
                tokens = self.shared_capacity
                last_update = now
            else:
                tokens = float(row[0])
                last_update = float(row[1])
            if now > last_update:
                tokens = min(self.shared_capacity, tokens + (now - last_update) * self.shared_rate)
            else:
                now = last_update
            tokens -= 1.0
            wait_seconds = (-tokens / self.shared_rate) if tokens < 0.0 else 0.0
            if timeout is not None and wait_seconds > timeout:
                conn.execute("ROLLBACK")
                raise RateLimitExceeded(
                    f"Global cross-process rate ceiling exceeded for '{bucket_key}'; "
                    f"wait time {wait_seconds:.2f}s > timeout {timeout:.2f}s",
                    reason="global_rate_limit_exceeded",
                )
            conn.execute(
                """
                INSERT INTO rate_buckets (bucket_key, tokens, last_update)
                VALUES (?, ?, ?)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    tokens = excluded.tokens,
                    last_update = excluded.last_update
                """,
                (bucket_key, tokens, now),
            )
            conn.execute("COMMIT")
            return wait_seconds
        except RateLimitExceeded:
            raise
        except Exception as exc:
            # database is locked (busy timeout), disk full, disk I/O error,
            # malformed/not-a-database, readonly, WAL checkpoint BUSY, corrupt
            # row data — fail open, but visibly (log + degraded state).
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            self._record_shared_failure("reserve", exc)
            return 0.0
        finally:
            conn.close()

    def _get_bucket(self, key: tuple[str, str, int]) -> Bucket:
        # Caller must hold self._lock.
        if key not in self.buckets:
            self.buckets[key] = Bucket(self.capacity, self.rate, self.clock())
        return self.buckets[key]

    def try_acquire(self, key: tuple[str, str, int]) -> bool:
        """Attempt to acquire a single token immediately without waiting."""
        with self._lock:
            now = self.clock()
            bucket = self._get_bucket(key)
            bucket.refill(now)
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True
            return False

    def acquire(self, key: tuple[str, str, int], timeout: float | None = None) -> None:
        """Acquire a token, waiting if necessary up to timeout."""
        mem_wait = 0.0
        with self._lock:
            now = self.clock()
            bucket = self._get_bucket(key)
            bucket.refill(now)
            bucket.tokens -= 1.0  # reserve; may go negative behind other acquirers
            if bucket.tokens < 0.0:
                mem_wait = (-bucket.tokens / self.rate) if self.rate > 0 else 0.0
                if timeout is not None and mem_wait > timeout:
                    bucket.tokens += 1.0  # hand the reservation back
                    raise RateLimitExceeded(
                        f"Rate limit exceeded for endpoint {key}; wait time {mem_wait:.2f}s > timeout {timeout:.2f}s",
                        reason="rate_limit_exceeded",
                    )

        shared_wait = 0.0
        if self.shared_db_path is not None and self.shared_rate is not None:
            shared_wait = self._reserve_shared(key, timeout)

        wait_seconds = max(mem_wait, shared_wait)
        if wait_seconds > 0.0:
            # Sleep outside the lock; the reservation already serialized us.
            self.sleeper(wait_seconds)

    def tokens_available(self, key: tuple[str, str, int]) -> float:
        """Return the current number of available tokens for an endpoint.

        May be negative when threads have reserved tokens ahead of the refill
        schedule — the magnitude is the queued demand."""
        with self._lock:
            now = self.clock()
            bucket = self._get_bucket(key)
            bucket.refill(now)
            return bucket.tokens
