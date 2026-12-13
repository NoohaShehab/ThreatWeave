"""Raw-SQL user repository (no ORM)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

import asyncpg
from fastapi import HTTPException, status

from app.core.db import get_pool
from app.schemas.auth import UserView


USER_COLUMNS = "id, username, password_hash, full_name, role, status, created_at"


@dataclass(frozen=True)
class UserRow:
    """Internal account row including the password hash."""

    id: str
    username: str
    password_hash: str
    full_name: str
    role: str
    status: str
    created_at: datetime

    def as_view(self) -> UserView:
        return UserView(
            id=self.id,
            username=self.username,
            full_name=self.full_name,
            role=self.role,
            status=self.status,
            created_at=self.created_at,
        )


def _row_to_user(row: Any) -> UserRow | None:
    if row is None:
        return None
    return UserRow(
        id=str(row["id"]),
        username=row["username"],
        password_hash=row["password_hash"],
        full_name=row["full_name"],
        role=row["role"],
        status=row["status"],
        created_at=row["created_at"],
    )


class UserRepository:
    """Parameterised account queries against PostgreSQL."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def get_by_username(self, username: str) -> UserRow | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                f"SELECT {USER_COLUMNS} FROM users WHERE username = $1",
                username,
            )
        return _row_to_user(row)

    async def get_by_id(self, user_id: str) -> UserRow | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                f"SELECT {USER_COLUMNS} FROM users WHERE id = $1::uuid",
                user_id,
            )
        return _row_to_user(row)

    async def create(
        self,
        *,
        full_name: str,
        username: str,
        password_hash: str,
        role: str,
    ) -> UserRow:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                "INSERT INTO users (full_name, username, password_hash, role) "
                "VALUES ($1, $2, $3, $4) "
                f"RETURNING {USER_COLUMNS}",
                full_name,
                username,
                password_hash,
                role,
            )
        created = _row_to_user(row)
        assert created is not None
        return created

    async def create_if_absent(
        self,
        *,
        full_name: str,
        username: str,
        password_hash: str,
        role: str = "admin",
    ) -> bool:
        """Seed an account without ever overwriting an existing one."""

        async with self._pool.acquire() as connection:
            result = await connection.execute(
                "INSERT INTO users (full_name, username, password_hash, role) "
                "VALUES ($1, $2, $3, $4) "
                "ON CONFLICT (username) DO NOTHING",
                full_name,
                username,
                password_hash,
                role,
            )
        return str(result).endswith("1")

    async def list_all(self) -> list[UserRow]:
        async with self._pool.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {USER_COLUMNS} FROM users ORDER BY created_at DESC, id"
            )
        return [user for row in rows if (user := _row_to_user(row)) is not None]

    async def update_status(
        self,
        user_id: str,
        new_status: str,
    ) -> UserRow | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                "UPDATE users SET status = $2, updated_at = now() "
                "WHERE id = $1::uuid "
                f"RETURNING {USER_COLUMNS}",
                user_id,
                new_status,
            )
        return _row_to_user(row)

    async def delete(self, user_id: str) -> bool:
        async with self._pool.acquire() as connection:
            result = await connection.execute(
                "DELETE FROM users WHERE id = $1::uuid",
                user_id,
            )
        return str(result).endswith("1")

    async def count_active_admins(self, excluding_id: str | None = None) -> int:
        async with self._pool.acquire() as connection:
            if excluding_id is None:
                count = await connection.fetchval(
                    "SELECT count(*) FROM users "
                    "WHERE role = 'admin' AND status = 'active'"
                )
            else:
                count = await connection.fetchval(
                    "SELECT count(*) FROM users "
                    "WHERE role = 'admin' AND status = 'active' "
                    "AND id <> $1::uuid",
                    excluding_id,
                )
        return int(count or 0)


async def get_user_repository() -> UserRepository:
    """FastAPI dependency providing a repository bound to the shared pool."""

    pool = get_pool()
    if pool is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured",
        )
    return UserRepository(pool)
