"""Async Redis client and ARQ pool lifecycle helpers."""

from __future__ import annotations

from arq.connections import ArqRedis, RedisSettings, create_pool
from redis.asyncio import Redis

from app.core.config import get_settings


ACTIVE_WORKERS_KEY = "tw:active_workers"
ARQ_QUEUE_KEY = "arq:queue"

_redis_client: Redis | None = None
_arq_pool: ArqRedis | None = None


async def init_redis(redis_url: str | None = None) -> tuple[Redis, ArqRedis]:
    """Initialize shared async Redis client and ARQ connection pool."""

    global _redis_client, _arq_pool

    url = redis_url or get_settings().redis_url
    if _redis_client is None:
        _redis_client = Redis.from_url(url, decode_responses=True)
    if _arq_pool is None:
        _arq_pool = await create_pool(RedisSettings.from_dsn(url))
    return _redis_client, _arq_pool


async def close_redis() -> None:
    """Close shared ARQ pool and async Redis client."""

    global _redis_client, _arq_pool

    if _arq_pool is not None:
        await _arq_pool.aclose()
        _arq_pool = None
    if _redis_client is not None:
        await _redis_client.aclose()
        _redis_client = None


async def get_redis() -> Redis:
    """Return the shared async Redis client (initializing if needed)."""

    if _redis_client is None:
        await init_redis()
    assert _redis_client is not None
    return _redis_client


async def get_arq_pool() -> ArqRedis:
    """Return the shared ARQ pool (initializing if needed)."""

    if _arq_pool is None:
        await init_redis()
    assert _arq_pool is not None
    return _arq_pool


async def get_active_workers(
    redis: Redis | None = None,
) -> tuple[list[str], int]:
    """Read active worker IDs and count from ``tw:active_workers``."""

    client = redis or await get_redis()
    members = await client.smembers(ACTIVE_WORKERS_KEY)
    count = await client.scard(ACTIVE_WORKERS_KEY)
    worker_ids = sorted(
        m.decode("utf-8") if isinstance(m, bytes) else str(m)
        for m in members
    )
    return worker_ids, int(count)


async def get_queued_jobs_count(redis: Redis | None = None) -> int:
    """Return the number of queued jobs in ARQ's default sorted set."""

    client = redis or await get_redis()
    return int(await client.zcard(ARQ_QUEUE_KEY))
