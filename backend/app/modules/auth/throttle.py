"""Per-address failed sign-in limiting backed by Redis."""

from __future__ import annotations

from dataclasses import dataclass

from redis.asyncio import Redis


ATTEMPT_KEY_PREFIX = "tw:login:attempts:"


def _attempt_key(identifier: str) -> str:
    return f"{ATTEMPT_KEY_PREFIX}{identifier}"


@dataclass(frozen=True)
class ThrottleState:
    """Current attempt state for one source address."""

    attempts: int
    retry_after: int

    @property
    def blocked(self) -> bool:
        return self.retry_after > 0


class LoginThrottle:
    """Fixed-window counter that never locks an account."""

    def __init__(
        self,
        redis: Redis,
        *,
        max_attempts: int = 10,
        window_seconds: int = 60,
    ) -> None:
        self._redis = redis
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds

    async def state(self, identifier: str) -> ThrottleState:
        """Return the current attempt count and remaining block time."""

        key = _attempt_key(identifier)
        raw_count = await self._redis.get(key)
        if raw_count is None:
            return ThrottleState(attempts=0, retry_after=0)
        count = int(raw_count)
        if count < self._max_attempts:
            return ThrottleState(attempts=count, retry_after=0)
        ttl = int(await self._redis.ttl(key))
        return ThrottleState(attempts=count, retry_after=max(ttl, 1))

    async def record_failure(self, identifier: str) -> ThrottleState:
        """Count one failed attempt and return the resulting state."""

        key = _attempt_key(identifier)
        count = int(await self._redis.incr(key))
        if count == 1:
            await self._redis.expire(key, self._window_seconds)
        if count <= self._max_attempts:
            return ThrottleState(attempts=count, retry_after=0)
        ttl = int(await self._redis.ttl(key))
        return ThrottleState(attempts=count, retry_after=max(ttl, 1))

    async def reset(self, identifier: str) -> None:
        """Clear the counter after a successful sign-in."""

        await self._redis.delete(_attempt_key(identifier))
