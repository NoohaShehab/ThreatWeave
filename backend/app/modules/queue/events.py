"""Redis Pub/Sub event bus and SSE streaming utilities."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from redis.asyncio import Redis

from app.core.config import get_settings


DEFAULT_KEEPALIVE_SECONDS = 15.0


def format_sse_event(event_type: str, data: dict[str, Any] | str) -> str:
    """Format a payload as a Server-Sent Events frame."""

    serialized = data if isinstance(data, str) else json.dumps(data)
    return f"event: {event_type}\ndata: {serialized}\n\n"


async def publish_event(
    redis: Redis,
    event_type: str,
    payload: dict[str, Any],
    *,
    channel: str | None = None,
) -> int:
    """Publish a JSON event envelope to the configured SSE Redis channel."""

    target_channel = channel or get_settings().sse_events_channel
    envelope = {
        **payload,
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    return int(await redis.publish(target_channel, json.dumps(envelope)))


def _decode_pubsub_message(raw_data: Any) -> tuple[str, str]:
    """Extract SSE event name and JSON string from a Pub/Sub message."""

    if isinstance(raw_data, bytes):
        raw_text = raw_data.decode("utf-8")
    elif isinstance(raw_data, str):
        raw_text = raw_data
    else:
        raw_text = json.dumps(raw_data)

    try:
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            event_name = str(parsed.get("event") or "message")
            return event_name, json.dumps(parsed)
    except (ValueError, TypeError):
        pass

    return "message", json.dumps({"data": raw_text})


async def iter_sse_events(
    redis: Redis,
    *,
    channel: str | None = None,
    keepalive_seconds: float = DEFAULT_KEEPALIVE_SECONDS,
    poll_timeout_seconds: float = 1.0,
    request: Request | None = None,
) -> AsyncIterator[str]:
    """Subscribe to Redis Pub/Sub and yield formatted SSE frames and pings."""

    target_channel = channel or get_settings().sse_events_channel
    pubsub = redis.pubsub()
    await pubsub.subscribe(target_channel)

    try:
        yield format_sse_event(
            "connected",
            {
                "event": "connected",
                "channel": target_channel,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

        last_activity = time.monotonic()
        wait_step = min(poll_timeout_seconds, max(keepalive_seconds, 0.05))

        while True:
            if request is not None and await request.is_disconnected():
                break

            message = await pubsub.get_message(
                ignore_subscribe_messages=False,
                timeout=wait_step,
            )

            if message is not None:
                if message.get("type") != "message":
                    continue
                event_name, json_data = _decode_pubsub_message(
                    message.get("data")
                )
                yield format_sse_event(event_name, json_data)
                last_activity = time.monotonic()
                continue

            now = time.monotonic()
            if now - last_activity >= keepalive_seconds:
                yield ": ping\n\n"
                last_activity = now
    except asyncio.CancelledError:
        raise
    finally:
        try:
            await pubsub.unsubscribe(target_channel)
        finally:
            await pubsub.aclose()
