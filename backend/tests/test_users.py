"""Admin account management tests."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.core.redis import get_redis
from app.main import app
from app.modules.auth.dependencies import get_current_user
from app.modules.users.repository import get_user_repository
from tests.fakes import FakeUserRepository, make_user_view


@pytest.fixture
def repo() -> FakeUserRepository:
    return FakeUserRepository()


def _install(
    repo: FakeUserRepository,
    caller: str = "admin",
) -> None:
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_current_user] = lambda: make_user_view(
        caller, role="admin" if caller == "admin" else "soc_analyst"
    )


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


@pytest.mark.anyio
async def test_admin_lists_accounts(repo) -> None:
    repo.add_user("analyst1")
    repo.add_user("admin1", role="admin")
    _install(repo)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/users")
        assert response.status_code == 200
        users = response.json()["users"]
        assert {user["username"] for user in users} == {"analyst1", "admin1"}
        assert all("password_hash" not in user for user in users)
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_create_analyst_returns_201(repo) -> None:
    _install(repo)
    try:
        async with _client() as client:
            response = await client.post(
                "/api/v1/users",
                json={
                    "full_name": "Ana Lyst",
                    "username": "  analyst9  ",
                    "password": "password123",
                    "role": "soc_analyst",
                },
            )
        assert response.status_code == 201
        body = response.json()
        assert body["username"] == "analyst9"
        assert body["role"] == "soc_analyst"
        assert body["status"] == "active"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_duplicate_username_is_409(repo) -> None:
    repo.add_user("analyst1")
    _install(repo)
    try:
        async with _client() as client:
            response = await client.post(
                "/api/v1/users",
                json={
                    "full_name": "Ana Lyst",
                    "username": "analyst1",
                    "password": "password123",
                    "role": "soc_analyst",
                },
            )
        assert response.status_code == 409
        assert "already in use" in response.json()["detail"]
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_short_password_is_422(repo) -> None:
    _install(repo)
    try:
        async with _client() as client:
            response = await client.post(
                "/api/v1/users",
                json={
                    "full_name": "Ana Lyst",
                    "username": "analyst2",
                    "password": "short",
                    "role": "soc_analyst",
                },
            )
        assert response.status_code == 422
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_toggle_status(repo) -> None:
    row = repo.add_user("analyst1")
    _install(repo)
    try:
        async with _client() as client:
            response = await client.patch(
                f"/api/v1/users/{row.id}/status",
                json={"status": "suspended"},
            )
        assert response.status_code == 200
        assert response.json()["status"] == "suspended"
        assert repo.users[row.id].status == "suspended"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_cannot_suspend_or_delete_self(repo) -> None:
    self_row = repo.add_user("admin-self", role="admin")
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_current_user] = lambda: make_user_view(
        "admin-self", role="admin"
    )
    app.dependency_overrides[get_current_user] = lambda: self_row.as_view()
    try:
        async with _client() as client:
            suspend = await client.patch(
                f"/api/v1/users/{self_row.id}/status",
                json={"status": "suspended"},
            )
            delete = await client.delete(f"/api/v1/users/{self_row.id}")
        assert suspend.status_code == 409
        assert delete.status_code == 409
        assert repo.users[self_row.id].status == "active"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_last_active_admin_is_protected(repo) -> None:
    admin = repo.add_user("only-admin", role="admin")
    actor = make_user_view("other-admin", role="admin")
    app.dependency_overrides[get_user_repository] = lambda: repo
    app.dependency_overrides[get_current_user] = lambda: actor
    try:
        async with _client() as client:
            suspend = await client.patch(
                f"/api/v1/users/{admin.id}/status",
                json={"status": "suspended"},
            )
            delete = await client.delete(f"/api/v1/users/{admin.id}")
        assert suspend.status_code == 409
        assert delete.status_code == 409
        assert "active administrator" in suspend.json()["detail"]
        assert admin.id in repo.users
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_delete_account_returns_204(repo) -> None:
    row = repo.add_user("analyst1")
    _install(repo)
    try:
        async with _client() as client:
            response = await client.delete(f"/api/v1/users/{row.id}")
        assert response.status_code == 204
        assert row.id not in repo.users
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_unknown_account_is_404(repo) -> None:
    _install(repo)
    try:
        async with _client() as client:
            response = await client.patch(
                "/api/v1/users/00000000-0000-0000-0000-0000000000ff/status",
                json={"status": "suspended"},
            )
        assert response.status_code == 404
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_analyst_gets_403_on_user_routes(repo) -> None:
    repo.add_user("analyst1")
    _install(repo, caller="analyst1")
    try:
        async with _client() as client:
            listing = await client.get("/api/v1/users")
            creation = await client.post(
                "/api/v1/users",
                json={
                    "full_name": "New Person",
                    "username": "new1",
                    "password": "password123",
                    "role": "soc_analyst",
                },
            )
        assert listing.status_code == 403
        assert creation.status_code == 403
        assert listing.json()["detail"] == "Administrator access required"
    finally:
        app.dependency_overrides.clear()


def test_no_role_update_route_exists() -> None:
    paths = {
        path: set(item.keys())
        for path, item in app.openapi()["paths"].items()
        if path.startswith("/api/v1/users")
    }

    assert "/api/v1/users/{user_id}/role" not in paths
    assert paths["/api/v1/users/{user_id}/status"] == {"patch"}
    assert paths["/api/v1/users"] == {"get", "post"}
    assert paths["/api/v1/users/{user_id}"] == {"delete"}


_ = (get_redis, Any)
