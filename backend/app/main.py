"""FastAPI application entrypoint for ThreatWeave."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.alerts import router as alerts_router
from app.api.v1.events import router as events_router
from app.core.redis import close_redis, init_redis


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize and cleanly tear down Redis and ARQ connection pools."""

    await init_redis()
    try:
        yield
    finally:
        await close_redis()


app = FastAPI(
    title="ThreatWeave API",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(alerts_router)
api_v1_router.include_router(events_router)
app.include_router(api_v1_router)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "ThreatWeave Backend",
    }
