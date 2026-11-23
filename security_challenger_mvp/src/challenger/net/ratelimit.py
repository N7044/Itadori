from collections.abc import Callable
import threading
import time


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

class TokenBucketRateLimiter:
    """Per-endpoint token bucket rate limiter keyed by (scheme, hostname, port).

    Thread-safe: all bucket state is guarded by one lock. acquire() uses
    reservation accounting — the token is consumed under the lock (possibly
    driving the bucket negative, queueing behind earlier acquirers) and the
    caller then sleeps OUTSIDE the lock for exactly its reserved wait.
    Concurrent acquirers are therefore spaced 1/rate apart per endpoint and
    can never exceed the configured rate, regardless of thread count.
    """

    def __init__(
        self,
        requests_per_second: float = 2.0,
        burst: int = 3,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.rate = float(requests_per_second)
        self.capacity = float(burst)
        self.clock = clock or time.monotonic
        self.sleeper = sleeper or time.sleep
        self.buckets: dict[tuple[str, str, int], Bucket] = {}
        self._lock = threading.Lock()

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
        with self._lock:
            now = self.clock()
            bucket = self._get_bucket(key)
            bucket.refill(now)
            bucket.tokens -= 1.0  # reserve; may go negative behind other acquirers
            if bucket.tokens >= 0.0:
                return
            wait_seconds = (-bucket.tokens / self.rate) if self.rate > 0 else 0.0
            if timeout is not None and wait_seconds > timeout:
                bucket.tokens += 1.0  # hand the reservation back
                raise RateLimitExceeded(
                    f"Rate limit exceeded for endpoint {key}; wait time {wait_seconds:.2f}s > timeout {timeout:.2f}s",
                    reason="rate_limit_exceeded",
                )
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
