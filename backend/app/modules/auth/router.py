"""Authentication routes: login and current-account lookup."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import get_redis
from app.modules.auth.dependencies import get_current_user
from app.modules.auth.security import create_access_token, verify_password
from app.modules.auth.throttle import LoginThrottle
from app.modules.users.repository import UserRepository, get_user_repository
from app.schemas.auth import LoginRequest, LoginResponse, Role, UserView


router = APIRouter(prefix="/auth", tags=["auth"])


def get_login_throttle(redis: Redis = Depends(get_redis)) -> LoginThrottle:
    settings = get_settings()
    return LoginThrottle(
        redis,
        max_attempts=settings.login_max_attempts,
        window_seconds=settings.login_window_seconds,
    )


def _client_identifier(request: Request) -> str:
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    repository: UserRepository = Depends(get_user_repository),
    throttle: LoginThrottle = Depends(get_login_throttle),
) -> LoginResponse:
    """Authenticate a username and password, returning a bearer token."""

    identifier = _client_identifier(request)
    state = await throttle.state(identifier)
    if state.blocked:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many sign-in attempts. Try again shortly.",
            headers={"Retry-After": str(state.retry_after)},
        )

    row = await repository.get_by_username(payload.username.strip())
    if row is None or not verify_password(payload.password, row.password_hash):
        failure = await throttle.record_failure(identifier)
        if failure.blocked:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many sign-in attempts. Try again shortly.",
                headers={"Retry-After": str(failure.retry_after)},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if row.status == "suspended":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended",
        )

    await throttle.reset(identifier)
    settings = get_settings()
    token, expires_in = create_access_token(
        subject=row.id,
        role=row.role,
        secret=settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
        expires_minutes=settings.jwt_expire_minutes,
    )
    return LoginResponse(
        access_token=token,
        expires_in=expires_in,
        user=row.as_view(),
    )


@router.get("/me", response_model=UserView)
async def me(user: UserView = Depends(get_current_user)) -> UserView:
    """Return the signed-in account."""

    return user


__all__ = ["get_login_throttle", "login", "me", "router"]
_ = Role
