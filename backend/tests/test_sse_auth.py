"""Session gating tests for the SSE stream endpoint."""

from __future__ import annotations

import asyncio
from typing import Any

import fakeredis
import fakeredis.aioredis as fakeredis_async
import httpx
import pytest

from app.core.config import get_settings
from app.core.redis import get_redis
from app.main import app
from app.modules.auth.dependencies import get_current_user
from app.modules.auth.security import create_access_token
from app.modules.users.repository import get_user_repository
from tests.fakes import FakeUserRepository, make_user_view


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


@pytest.fixture
def repo() -> FakeUserRepository:
    return FakeUserRepository()


@pytest.fixture
def redis():
    return fakeredis_async.FakeRedis(decode_responses=True)


@pytest.mark.anyio
async def test_stream_without_token_is_401(repo, redis) -> None:
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with _client() as client:
            response = await client.get("/api/v1/events/stream")
        assert response.status_code == 401
        assert response.json()["detail"] == "Not authenticated"
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_stream_with_invalid_token_is_401(repo, redis) -> None:
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with _client() as client:
            response = await client.get(
                "/api/v1/events/stream",
                headers={"Authorization": "Bearer not-a-real-token"},
            )
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_stream_for_suspended_account_is_403(repo, redis) -> None:
    row = repo.add_user("suspended1", status="suspended")
    settings = get_settings()
    token, _ = create_access_token(
        subject=row.id,
        role=row.role,
        secret=settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with _client() as client:
            response = await client.get(
                "/api/v1/events/stream",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert response.status_code == 403
        assert response.json()["detail"] == "Account is suspended"
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


def test_stream_with_valid_token_opens_event_stream() -> None:
    """A signed-in analyst receives 200 plus the immediate connected frame."""

    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        app.dependency_overrides[get_redis] = lambda: redis
        app.dependency_overrides[get_current_user] = lambda: make_user_view(
            "analyst1", role="soc_analyst"
        )

        disconnected = asyncio.Event()
        sent_messages: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            await disconnected.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent_messages.append(message)
            if message["type"] == "http.response.body":
                disconnected.set()

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/v1/events/stream",
            "raw_path": b"/api/v1/events/stream",
            "query_string": b"",
            "headers": [(b"authorization", b"Bearer test-token")],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }

        try:
            await asyncio.wait_for(app(scope, receive, send), timeout=5.0)
            start = next(
                m for m in sent_messages if m["type"] == "http.response.start"
            )
            assert start["status"] == 200
            headers = {
                k.decode("latin1").lower(): v.decode("latin1")
                for k, v in start["headers"]
            }
            assert headers["content-type"].startswith("text/event-stream")
            body = b"".join(
                m.get("body", b"")
                for m in sent_messages
                if m["type"] == "http.response.body"
            ).decode("utf-8")
            assert "event: connected\n" in body
        finally:
            app.dependency_overrides.clear()
            await redis.aclose()

    asyncio.run(_run())
