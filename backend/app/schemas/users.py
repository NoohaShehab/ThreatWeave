"""Account creation and status update schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.auth import AccountStatus, Role, UserView


class UserCreate(BaseModel):
    """Admin-only account creation payload."""

    full_name: str = Field(min_length=1, max_length=120)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, max_length=72)
    role: Role


class UserStatusUpdate(BaseModel):
    """Admin-only status toggle payload. Roles are immutable."""

    status: AccountStatus


class UserListResponse(BaseModel):
    """Account listing payload."""

    users: list[UserView] = Field(default_factory=list)
