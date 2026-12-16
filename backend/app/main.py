"""FastAPI application entrypoint for ThreatWeave."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.alerts import router as alerts_router
from app.api.v1.approvals import router as approvals_router
from app.api.v1.events import router as events_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.investigations import router as investigations_router
from app.core.config import get_settings
from app.core.db import (
    apply_schema,
    close_db_pool,
    init_db_pool,
    verify_schema,
)
from app.core.redis import close_redis, init_redis
from app.modules.agents.response import ResponseAgent
from app.modules.approvals.service import set_response_agent_runner
from app.modules.auth.router import router as auth_router
from app.modules.users.repository import UserRepository
from app.modules.users.router import router as users_router
from app.modules.users.service import seed_initial_admin


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialise PostgreSQL (when configured), Redis, and correlation storage."""

    settings = get_settings()
    from app.core.config import validate_production_settings

    validate_production_settings(settings)
    if settings.durable_enabled:
        pool = await init_db_pool(settings.database_url)
        await apply_schema(pool)
        await verify_schema(pool)
        await seed_initial_admin(UserRepository(pool), settings)
        from app.modules.correlation.repositories.factory import (
            create_findings_repository,
        )

        # Single shared repository instance (shared pool) for all
        # correlation API endpoints in this process.
        app.state.correlation_repository = create_findings_repository(
            storage_backend="postgres", postgres_pool=pool
        )
    else:
        from app.modules.correlation.repositories.factory import (
            create_findings_repository,
        )

        app.state.correlation_repository = create_findings_repository()

    await init_redis()
    set_response_agent_runner(ResponseAgent())
    try:
        yield
    finally:
        await close_redis()
        await close_db_pool()


from app.modules.correlation.router import router as correlation_router

app = FastAPI(
    title="ThreatWeave API",
    version="0.1.0",
    lifespan=lifespan,
)
app.include_router(correlation_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(alerts_router)
api_v1_router.include_router(investigations_router)
api_v1_router.include_router(incidents_router)
api_v1_router.include_router(approvals_router)
api_v1_router.include_router(events_router)
app.include_router(api_v1_router)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "ThreatWeave Backend",
    }
