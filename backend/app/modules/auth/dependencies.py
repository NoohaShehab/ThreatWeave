"""Authentication dependencies for FastAPI routes."""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import get_settings
from app.modules.auth.security import TokenError, decode_token
from app.modules.users.repository import UserRepository, get_user_repository
from app.schemas.auth import UserView


bearer_scheme = HTTPBearer(auto_error=False)


async def require_credentials(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> HTTPAuthorizationCredentials:
    """Reject the request before any storage lookup when no token is present."""

    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(require_credentials),
    repository: UserRepository = Depends(get_user_repository),
) -> UserView:
    """Resolve the signed-in account or raise 401/403."""

    settings = get_settings()
    try:
        payload = decode_token(
            credentials.credentials,
            secret=settings.jwt_secret,
            algorithm=settings.jwt_algorithm,
        )
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    row = await repository.get_by_id(str(payload["sub"]))
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if row.status == "suspended":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended",
        )
    return row.as_view()


async def require_admin(
    user: UserView = Depends(get_current_user),
) -> UserView:
    """Require an administrator principal."""

    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required",
        )
    return user


INCIDENT_STATUS_UPDATE_ROLES = frozenset({"admin", "soc_analyst"})
INCIDENT_STATUS_UPDATE_PERMISSION = "incidents:update"


async def require_incident_status_updater(
    user: UserView = Depends(get_current_user),
) -> UserView:
    """Require an active user authorized to update incident status."""

    if (
        user.role not in INCIDENT_STATUS_UPDATE_ROLES
        or INCIDENT_STATUS_UPDATE_PERMISSION not in user.permissions
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission required to update incident status",
        )
    return user
