"""Admin-only account management routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status

from app.modules.auth.dependencies import require_admin
from app.modules.users.repository import UserRepository, get_user_repository
from app.modules.users.service import (
    create_user,
    delete_user,
    list_users,
    set_status,
)
from app.schemas.auth import UserView
from app.schemas.users import UserCreate, UserListResponse, UserStatusUpdate


router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=UserListResponse)
async def list_accounts(
    _admin: UserView = Depends(require_admin),
    repository: UserRepository = Depends(get_user_repository),
) -> UserListResponse:
    return UserListResponse(users=await list_users(repository))


@router.post("", response_model=UserView, status_code=status.HTTP_201_CREATED)
async def create_account(
    payload: UserCreate,
    admin: UserView = Depends(require_admin),
    repository: UserRepository = Depends(get_user_repository),
) -> UserView:
    return await create_user(repository, payload, actor=admin)


@router.patch("/{user_id}/status", response_model=UserView)
async def update_account_status(
    user_id: str,
    payload: UserStatusUpdate,
    admin: UserView = Depends(require_admin),
    repository: UserRepository = Depends(get_user_repository),
) -> UserView:
    return await set_status(
        repository,
        user_id,
        payload.status,
        actor=admin,
    )


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_account(
    user_id: str,
    admin: UserView = Depends(require_admin),
    repository: UserRepository = Depends(get_user_repository),
) -> Response:
    await delete_user(repository, user_id, actor=admin)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
