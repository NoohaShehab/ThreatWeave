"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field


PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = Path(__file__).resolve().parents[2]

load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(BACKEND_ROOT / ".env")


class Settings(BaseModel):
    """Runtime settings for Redis, ARQ worker pool, and SSE streaming."""

    redis_url: str = "redis://localhost:6379/0"
    alert_dedup_ttl_seconds: int = Field(default=300, ge=1)
    arq_max_jobs: int = Field(default=2, ge=1)
    arq_job_timeout_seconds: int = Field(default=120, ge=1)
    sse_events_channel: str = "tw:events:stream"


def load_settings() -> Settings:
    """Build a Settings instance from the current environment."""

    return Settings(
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0").strip()
        or "redis://localhost:6379/0",
        alert_dedup_ttl_seconds=int(
            os.getenv("ALERT_DEDUP_TTL_SECONDS", "300")
        ),
        arq_max_jobs=int(os.getenv("ARQ_MAX_JOBS", "2")),
        arq_job_timeout_seconds=int(
            os.getenv("ARQ_JOB_TIMEOUT_SECONDS", "120")
        ),
        sse_events_channel=(
            os.getenv("SSE_EVENTS_CHANNEL", "tw:events:stream").strip()
            or "tw:events:stream"
        ),
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""

    return load_settings()
