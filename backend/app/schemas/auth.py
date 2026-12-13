"""Authentication request and response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


Role = Literal["admin", "soc_analyst"]
AccountStatus = Literal["active", "suspended"]


class LoginRequest(BaseModel):
    """Username and password sign-in payload."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, max_length=72)


class UserView(BaseModel):
    """Public account representation (never includes the password hash)."""

    id: str
    username: str
    full_name: str
    role: Role
    status: AccountStatus
    created_at: datetime


class LoginResponse(BaseModel):
    """Successful sign-in payload."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserView
