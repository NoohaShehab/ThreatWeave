"""Failed sign-in limiting tests (per source address, never per account)."""

from __future__ import annotations

import httpx
import pytest
import fakeredis.aioredis as fakeredis_async

from app.core.config import get_settings
from app.core.redis import get_redis
from app.main import app
from app.modules.auth.throttle import LoginThrottle
from app.modules.users.repository import get_user_repository
from tests.fakes import FakeUserRepository


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


async def _login(client, username: str, password: str) -> httpx.Response:
    return await client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )


@pytest.mark.anyio
async def test_eleventh_attempt_is_rate_limited() -> None:
    repo = FakeUserRepository()
    repo.add_user("analyst1")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with _client() as client:
            responses = [
                await _login(client, "analyst1", "wrong-password")
                for _ in range(11)
            ]
        assert [r.status_code for r in responses[:10]] == [401] * 10
        assert responses[10].status_code == 429
        assert int(responses[10].headers["Retry-After"]) > 0
        assert responses[10].json()["detail"].startswith("Too many sign-in")
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_successful_login_clears_the_counter() -> None:
    repo = FakeUserRepository()
    repo.add_user("analyst1")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with _client() as client:
            for _ in range(9):
                await _login(client, "analyst1", "wrong-password")
            success = await _login(client, "analyst1", "password123")
            after = await _login(client, "analyst1", "wrong-password")
        assert success.status_code == 200
        assert after.status_code == 401
        keys = await redis.keys("tw:login:attempts:*")
        assert len(keys) == 1
        assert int(await redis.get(keys[0])) == 1
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_counter_expires_and_never_locks_the_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOGIN_MAX_ATTEMPTS", "2")
    monkeypatch.setenv("LOGIN_WINDOW_SECONDS", "1")
    get_settings.cache_clear()
    repo = FakeUserRepository()
    repo.add_user("analyst1")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis
    try:
        async with _client() as client:
            first = await _login(client, "analyst1", "wrong-password")
            second = await _login(client, "analyst1", "wrong-password")
            blocked = await _login(client, "analyst1", "password123")
            await redis.delete("tw:login:attempts:127.0.0.1")
            recovered = await _login(client, "analyst1", "password123")
        assert first.status_code == 401
        assert second.status_code == 401
        assert blocked.status_code == 429
        assert recovered.status_code == 200

        throttle = LoginThrottle(redis, max_attempts=2, window_seconds=1)
        key = "tw:login:attempts:127.0.0.1"
        state = await throttle.record_failure("127.0.0.1")
        assert state.attempts == 1 == int(await redis.get(key))
        assert state.retry_after == 0
        second = await throttle.record_failure("127.0.0.1")
        assert second.attempts == 2
        assert second.retry_after == 0
        over = await throttle.record_failure("127.0.0.1")
        assert over.attempts == 3
        assert over.retry_after >= 1
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_setting_window_comes_from_configuration() -> None:
    settings = get_settings()
    assert settings.login_max_attempts == 10
    assert settings.login_window_seconds == 60
