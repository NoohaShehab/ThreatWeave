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
    """Runtime settings for Redis, ARQ, PostgreSQL, and authentication."""

    redis_url: str = "redis://localhost:6379/0"
    alert_dedup_ttl_seconds: int = Field(default=300, ge=1)
    arq_max_jobs: int = Field(default=2, ge=1)
    arq_job_timeout_seconds: int = Field(default=120, ge=1)
    sse_events_channel: str = "tw:events:stream"

    database_url: str = ""
    admin_username: str = ""
    admin_password: str = ""
    admin_full_name: str = ""
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=480, ge=1)
    login_max_attempts: int = Field(default=10, ge=1)
    login_window_seconds: int = Field(default=60, ge=1)
    alerts_page_size: int = Field(default=50, ge=1, le=100)
    alerts_backend: str = "postgres"
    es_alerts_indices: str = ".alerts-security.alerts-default"
    app_env: str = "development"

    @property
    def durable_enabled(self) -> bool:
        """Return True when a PostgreSQL connection string is configured."""

        return bool(self.database_url.strip())

    @property
    def is_production(self) -> bool:
        """Return True only for an explicit production environment."""

        return self.app_env.strip().lower() in ("prod", "production")


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def load_settings() -> Settings:
    """Build a Settings instance from the current environment."""

    return Settings(
        redis_url=_env("REDIS_URL", "redis://localhost:6379/0")
        or "redis://localhost:6379/0",
        alert_dedup_ttl_seconds=int(
            os.getenv("ALERT_DEDUP_TTL_SECONDS", "300")
        ),
        arq_max_jobs=int(os.getenv("ARQ_MAX_JOBS", "2")),
        arq_job_timeout_seconds=int(
            os.getenv("ARQ_JOB_TIMEOUT_SECONDS", "120")
        ),
        sse_events_channel=_env("SSE_EVENTS_CHANNEL", "tw:events:stream")
        or "tw:events:stream",
        database_url=_env("DATABASE_URL"),
        admin_username=_env("ADMIN_USERNAME"),
        admin_password=os.getenv("ADMIN_PASSWORD", ""),
        admin_full_name=_env("ADMIN_FULL_NAME"),
        jwt_secret=os.getenv("JWT_SECRET", ""),
        jwt_algorithm=_env("JWT_ALGORITHM", "HS256") or "HS256",
        jwt_expire_minutes=int(os.getenv("JWT_EXPIRE_MINUTES", "480")),
        login_max_attempts=int(os.getenv("LOGIN_MAX_ATTEMPTS", "10")),
        login_window_seconds=int(os.getenv("LOGIN_WINDOW_SECONDS", "60")),
        alerts_page_size=int(os.getenv("ALERTS_PAGE_SIZE", "50")),
        alerts_backend=_env("ALERTS_BACKEND", "postgres").lower() or "postgres",
        es_alerts_indices=(
            _env("ES_ALERTS_INDICES", ".alerts-security.alerts-default")
            or ".alerts-security.alerts-default"
        ),
        app_env=(
            _env("APP_ENV") or _env("ENVIRONMENT") or _env("THREATWEAVE_ENV") or "development"
        ),
    )


def validate_production_settings(settings: Settings | None = None) -> None:
    """Fail closed when production-required configuration is missing/invalid.

    No-ops outside production. Error messages name variables only; they
    never include credential values. Elasticsearch configuration is also
    validated by constructing the shared client (config/TLS only, no
    connection is opened) and closing it.
    """
    resolved = settings or get_settings()
    if not resolved.is_production:
        return

    problems: list[str] = []
    if not resolved.database_url.strip():
        problems.append("DATABASE_URL is required in production")
    if _env("CORRELATION_STORAGE") != "postgres":
        problems.append(
            "CORRELATION_STORAGE=postgres is required in production "
            "(mock correlation storage is development/test only)"
        )
    es_url = _env("ES_URL")
    if not es_url.startswith("https://"):
        problems.append("ES_URL must be configured with https:// in production")
    if not _env("ES_READONLY_API_KEY"):
        problems.append("ES_READONLY_API_KEY is required in production")
    if problems:
        raise RuntimeError(
            "Production configuration invalid: " + "; ".join(problems)
        )

    try:
        from app.infrastructure.elasticsearch.client import ElasticsearchClient

        client = ElasticsearchClient()
        try:
            client.close()
        except Exception:  # noqa: BLE001 - construction already validated
            pass
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"Elasticsearch configuration invalid in production: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""

    return load_settings()
