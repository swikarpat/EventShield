from __future__ import annotations

import logging
import time
from collections import OrderedDict
from typing import Protocol

logger = logging.getLogger(__name__)


class IdempotencyStore(Protocol):
    def seen_or_mark(self, event_id: str) -> bool: ...


class IdempotencyCache:
    """Bounded in-memory TTL cache dropping duplicate retries by `event_id`."""

    def __init__(self, ttl_seconds: int = 300, max_entries: int = 50000) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._entries: OrderedDict[str, float] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        while self._entries:
            oldest_key, expires_at = next(iter(self._entries.items()))
            if expires_at <= now:
                self._entries.popitem(last=False)
            else:
                break

    def seen_or_mark(self, event_id: str, now: float | None = None) -> bool:
        """Returns True if `event_id` was already seen within TTL; otherwise marks and returns False."""
        ts = time.monotonic() if now is None else now
        self._evict_expired(ts)

        expires_at = self._entries.get(event_id)
        if expires_at is not None and expires_at > ts:
            return True

        while len(self._entries) >= self._max_entries:
            self._entries.popitem(last=False)

        self._entries[event_id] = ts + self._ttl_seconds
        self._entries.move_to_end(event_id)
        return False

    def __len__(self) -> int:
        return len(self._entries)


class RedisIdempotencyCache:
    """Team A-private Redis TTL idempotency store (`SET key 1 NX EX ttl`).

    Falls back to the bundled in-memory TTL cache if Redis is unreachable so
    local runs remain resilient without dropping ingress.
    """

    def __init__(
        self,
        redis_url: str,
        ttl_seconds: int = 300,
        max_entries: int = 50000,
        key_prefix: str = "eventshield:dedup:",
        client=None,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._key_prefix = key_prefix
        self._fallback = IdempotencyCache(ttl_seconds=ttl_seconds, max_entries=max_entries)
        if client is not None:
            self._client = client
        else:
            import redis

            self._client = redis.Redis.from_url(
                redis_url,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
                decode_responses=True,
            )

    def seen_or_mark(self, event_id: str) -> bool:
        key = f"{self._key_prefix}{event_id}"
        try:
            # SET NX returns True if newly inserted (not duplicate), None/False if already exists
            created = self._client.set(key, "1", nx=True, ex=self._ttl_seconds)
            return not bool(created)
        except Exception as exc:
            logger.warning("Redis dedup unavailable (%s); falling back to in-memory TTL cache.", exc)
            return self._fallback.seen_or_mark(event_id)


def build_dedup_store(
    backend: str,
    redis_url: str,
    ttl_seconds: int,
    max_entries: int,
) -> IdempotencyStore:
    if backend == "redis":
        try:
            return RedisIdempotencyCache(
                redis_url=redis_url,
                ttl_seconds=ttl_seconds,
                max_entries=max_entries,
            )
        except Exception as exc:
            logger.warning("Failed to initialize Redis dedup (%s); using in-memory TTL cache.", exc)
    return IdempotencyCache(ttl_seconds=ttl_seconds, max_entries=max_entries)
