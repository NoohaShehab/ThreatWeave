"""Live Server-Sent Events (SSE) streaming endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from redis.asyncio import Redis

from app.core.redis import get_redis
from app.modules.auth.dependencies import get_current_user
from app.modules.queue.events import iter_sse_events
from app.schemas.auth import UserView


router = APIRouter(prefix="/events", tags=["events"])


@router.get("/stream")
async def stream_events(
    request: Request,
    redis: Redis = Depends(get_redis),
    _user: UserView = Depends(get_current_user),
) -> StreamingResponse:
    """Stream live ingestion, worker, and investigation events over SSE."""

    return StreamingResponse(
        iter_sse_events(redis, request=request),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
