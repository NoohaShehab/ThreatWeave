"""Account lifecycle service with role and self-action guard rails."""

from __future__ import annotations

import logging

from fastapi import HTTPException, status

from app.core.config import Settings
from app.modules.auth.security import hash_password, verify_password
from app.modules.users.repository import UserRepository, UserRow
from app.schemas.auth import UserView
from app.schemas.users import UserCreate


logger = logging.getLogger(__name__)

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_BYTES = 72


def _clean_username(username: str) -> str:
    cleaned = username.strip()
    if not cleaned or len(cleaned) > 64:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Username must be between 1 and 64 characters",
        )
    return cleaned


def _clean_full_name(full_name: str) -> str:
    cleaned = full_name.strip()
    if not cleaned or len(cleaned) > 120:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Full name must be between 1 and 120 characters",
        )
    return cleaned


def _validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must be at least 8 characters",
        )
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must be at most 72 bytes",
        )


async def seed_initial_admin(
    repository: UserRepository,
    settings: Settings,
) -> bool:
    """Idempotently ensure the configured administrator exists."""

    missing = [
        name
        for name, value in (
            ("ADMIN_USERNAME", settings.admin_username),
            ("ADMIN_PASSWORD", settings.admin_password),
            ("ADMIN_FULL_NAME", settings.admin_full_name),
        )
        if not value.strip()
    ]
    if missing:
        raise RuntimeError(
            "Durable mode requires administrator seed settings: "
            + ", ".join(missing)
        )
    if len(settings.admin_password) < MIN_PASSWORD_LENGTH:
        raise RuntimeError(
            "ADMIN_PASSWORD must be at least 8 characters to seed the administrator"
        )

    password_hash = hash_password(settings.admin_password)
    created = await repository.create_if_absent(
        full_name=settings.admin_full_name.strip(),
        username=settings.admin_username.strip(),
        password_hash=password_hash,
        role="admin",
    )
    if created:
        logger.info(
            "Seeded initial administrator account %r", settings.admin_username
        )
    return created


async def list_users(repository: UserRepository) -> list[UserView]:
    rows = await repository.list_all()
    return [row.as_view() for row in rows]


async def create_user(
    repository: UserRepository,
    payload: UserCreate,
    *,
    actor: UserView | None = None,
) -> UserView:
    username = _clean_username(payload.username)
    full_name = _clean_full_name(payload.full_name)
    _validate_password(payload.password)

    existing = await repository.get_by_username(username)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username {username!r} is already in use",
        )

    row = await repository.create(
        full_name=full_name,
        username=username,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    logger.info(
        "Account created | actor=%s target=%s role=%s",
        actor.username if actor else "system",
        row.username,
        row.role,
    )
    return row.as_view()


async def set_status(
    repository: UserRepository,
    user_id: str,
    new_status: str,
    *,
    actor: UserView,
) -> UserView:
    target = await repository.get_by_id(user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found",
        )
    if target.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You cannot suspend or reactivate your own account",
        )
    if (
        target.role == "admin"
        and target.status == "active"
        and new_status == "suspended"
    ):
        remaining = await repository.count_active_admins(
            excluding_id=target.id
        )
        if remaining == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="At least one active administrator must remain",
            )

    updated = await repository.update_status(target.id, new_status)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found",
        )
    logger.info(
        "Account status changed | actor=%s target=%s status=%s",
        actor.username,
        updated.username,
        new_status,
    )
    return updated.as_view()


async def delete_user(
    repository: UserRepository,
    user_id: str,
    *,
    actor: UserView,
) -> None:
    target = await repository.get_by_id(user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found",
        )
    if target.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You cannot delete your own account",
        )
    if target.role == "admin" and target.status == "active":
        remaining = await repository.count_active_admins(
            excluding_id=target.id
        )
        if remaining == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="At least one active administrator must remain",
            )

    deleted = await repository.delete(target.id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Account not found",
        )
    logger.info(
        "Account deleted | actor=%s target=%s",
        actor.username,
        target.username,
    )


__all__ = [
    "create_user",
    "delete_user",
    "list_users",
    "seed_initial_admin",
    "set_status",
]
_ = (verify_password, UserRow)
