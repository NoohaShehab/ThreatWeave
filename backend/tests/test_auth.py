"""Login, current-user, and session error tests."""

from __future__ import annotations

import fakeredis.aioredis as fakeredis_async
import httpx
import pytest

from app.core.redis import get_redis
from app.main import app
from app.modules.users.repository import get_user_repository
from tests.fakes import FakeUserRepository, make_user_row


@pytest.fixture
def fake_repo() -> FakeUserRepository:
    return FakeUserRepository()


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


def _install(monkeypatch, repo: FakeUserRepository, redis) -> None:
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_redis] = lambda: redis


@pytest.mark.anyio
async def test_login_success_returns_token_and_user(fake_repo) -> None:
    fake_repo.add_user("analyst1", role="soc_analyst")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    _install(None, fake_repo, redis)
    try:
        async with _client() as client:
            response = await client.post(
                "/api/v1/auth/login",
                json={"username": "analyst1", "password": "password123"},
            )
        assert response.status_code == 200
        body = response.json()
        assert body["token_type"] == "bearer"
        assert body["access_token"]
        assert body["expires_in"] == 480 * 60
        assert body["user"]["username"] == "analyst1"
        assert body["user"]["role"] == "soc_analyst"
        assert "password_hash" not in body["user"]
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_login_invalid_credentials_are_generic(fake_repo) -> None:
    fake_repo.add_user("analyst1")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    _install(None, fake_repo, redis)
    try:
        async with _client() as client:
            wrong_password = await client.post(
                "/api/v1/auth/login",
                json={"username": "analyst1", "password": "wrong-password"},
            )
            unknown_user = await client.post(
                "/api/v1/auth/login",
                json={"username": "ghost", "password": "wrong-password"},
            )
        assert wrong_password.status_code == 401
        assert unknown_user.status_code == 401
        assert (
            wrong_password.json()["detail"]
            == unknown_user.json()["detail"]
            == "Invalid username or password"
        )
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_suspended_account_is_refused(fake_repo) -> None:
    fake_repo.add_user("suspended1", status="suspended")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    _install(None, fake_repo, redis)
    try:
        async with _client() as client:
            response = await client.post(
                "/api/v1/auth/login",
                json={"username": "suspended1", "password": "password123"},
            )
        assert response.status_code == 403
        assert response.json()["detail"] == "Account is suspended"
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_me_returns_principal_for_valid_token(fake_repo) -> None:
    row = fake_repo.add_user("admin1", role="admin")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    _install(None, fake_repo, redis)
    try:
        async with _client() as client:
            login = await client.post(
                "/api/v1/auth/login",
                json={"username": "admin1", "password": "password123"},
            )
            token = login.json()["access_token"]
            me = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {token}"},
            )
            missing = await client.get("/api/v1/auth/me")
            invalid = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": "Bearer not-a-token"},
            )
        assert me.status_code == 200
        assert me.json()["id"] == row.id
        assert missing.status_code == 401
        assert invalid.status_code == 401
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_suspended_user_with_existing_token_gets_403(fake_repo) -> None:
    row = fake_repo.add_user("analyst1")
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    _install(None, fake_repo, redis)
    try:
        async with _client() as client:
            login = await client.post(
                "/api/v1/auth/login",
                json={"username": "analyst1", "password": "password123"},
            )
            token = login.json()["access_token"]
            await fake_repo.update_status(row.id, "suspended")
            me = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert me.status_code == 403
        assert me.json()["detail"] == "Account is suspended"
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


@pytest.mark.anyio
async def test_unauthenticated_stream_is_rejected(fake_repo) -> None:
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    _install(None, fake_repo, redis)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/events/stream")
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()
        await redis.aclose()


def test_require_admin_rejects_analyst() -> None:
    from fastapi import HTTPException

    from app.modules.auth.dependencies import require_admin

    analyst = make_user_row(role="soc_analyst").as_view()
    with pytest.raises(HTTPException) as excinfo:
        import asyncio

        asyncio.run(require_admin(analyst))
    assert excinfo.value.status_code == 403

