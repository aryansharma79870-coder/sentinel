"""Best-effort Redis helpers.

Redis is optional infrastructure in Sentinel: it holds a short-lived incident
list cache and fans live alerts out to other worker processes. A Redis outage
must degrade the application to "slower, and clients fall back to polling",
never to "broken". Every helper therefore swallows connection errors and logs
the first failure per process as a single warning instead of a full traceback
on every request (which previously flooded the server log during local demos
with only PostgreSQL running).
"""

import logging
import time

from app.core.db import redis_client

logger = logging.getLogger(__name__)

_warned = False

# Circuit breaker: after a failure, skip Redis entirely for a short while so a
# dead Redis costs one quick failure per window instead of one per call.
_RETRY_AFTER_SECONDS = 15.0
_down_until = 0.0


def _redis_down() -> bool:
    return time.monotonic() < _down_until


def _warn_once(action: str, exc: Exception) -> None:
    global _warned, _down_until
    _down_until = time.monotonic() + _RETRY_AFTER_SECONDS
    if _warned:
        return
    _warned = True
    logger.warning(
        "Redis is unavailable during %s (%s). Sentinel keeps working without "
        "the incident cache and cross-process live alerts; further Redis "
        "errors are suppressed. Start Redis to restore both.",
        action,
        exc,
    )


def cache_get(key: str) -> str | None:
    """Read a cached value, or return ``None`` when Redis is unavailable."""
    if _redis_down():
        return None
    try:
        return redis_client.get(key)
    except Exception as exc:
        _warn_once("cache read", exc)
        return None


def cache_set(key: str, ttl_seconds: int, value: str) -> None:
    """Store a cached value for ``ttl_seconds``; a no-op without Redis."""
    if _redis_down():
        return
    try:
        redis_client.setex(key, ttl_seconds, value)
    except Exception as exc:
        _warn_once("cache write", exc)


def cache_clear(prefix: str) -> None:
    """Delete every key beginning with ``prefix``; a no-op without Redis."""
    if _redis_down():
        return
    try:
        for key in redis_client.scan_iter(match=f"{prefix}*"):
            redis_client.delete(key)
    except Exception as exc:
        _warn_once("cache invalidation", exc)


def publish(channel: str, message: str) -> bool:
    """Publish a live event. Returns False when Redis is unavailable."""
    if _redis_down():
        return False
    try:
        redis_client.publish(channel, message)
        return True
    except Exception as exc:
        _warn_once("pub/sub publish", exc)
        return False
