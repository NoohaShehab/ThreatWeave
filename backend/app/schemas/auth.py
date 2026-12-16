"""Authentication request and response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator


Role = Literal["admin", "soc_analyst"]
AccountStatus = Literal["active", "suspended"]

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "admin": [
        "alerts:read",
        "investigations:read",
        "incidents:read",
        "incidents:update",
        "users:manage",
    ],
    "soc_analyst": [
        "alerts:read",
        "investigations:read",
        "incidents:read",
        "incidents:update",
    ],
}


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
    permissions: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _populate_default_permissions(self) -> "UserView":
        if "permissions" not in self.model_fields_set:
            self.permissions = list(ROLE_PERMISSIONS.get(self.role, []))
        return self


class LoginResponse(BaseModel):
    """Successful sign-in payload."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserView
