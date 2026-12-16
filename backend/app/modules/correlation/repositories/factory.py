"""Single dependency-injection factory for Correlator storage backends.

Production policy (fail-closed, never silently falls back to mock):
- Explicit production (``APP_ENV=production``) requires ``DATABASE_URL``
  and ``CORRELATION_STORAGE=postgres``.
- Durable mode (``DATABASE_URL`` configured) requires PostgreSQL; an
  explicit ``mock`` selection is rejected, and an unset selection resolves
  unambiguously to ``postgres``.
- Mock storage is available only in non-durable development/test mode
  (explicit ``CORRELATION_STORAGE=mock`` or the documented local-dev
  default when no ``DATABASE_URL`` is configured), always logged.
- ``postgres`` always reuses the shared ``app.core.db`` pool; a missing
  pool is a hard error, never a mock fallback or a second pool.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.modules.correlation.repositories.base import (
    CorrelationRepositoryError,
    FindingsRepository,
)
from app.modules.correlation.repositories.mock_repository import (
    MockFindingsRepository,
)
from app.modules.correlation.repositories.postgres_repository import (
    PostgresFindingsRepository,
)

logger = logging.getLogger(__name__)


def resolve_correlation_backend(
    storage_backend: str | None = None,
) -> str:
    """Resolve ``mock``/``postgres`` enforcing the production policy above."""
    explicit = (
        storage_backend
        if storage_backend is not None
        else os.getenv("CORRELATION_STORAGE") or None
    )
    explicit = explicit.strip().lower() if explicit else None
    if explicit is not None and explicit not in ("mock", "postgres"):
        raise CorrelationRepositoryError(
            f"Unsupported CORRELATION_STORAGE backend: {explicit!r}. "
            "Expected 'mock' or 'postgres'."
        )

    settings = get_settings()
    if settings.is_production:
        if not settings.durable_enabled:
            raise CorrelationRepositoryError(
                "Production correlation storage requires DATABASE_URL; "
                "refusing mock storage fallback."
            )
        if explicit != "postgres":
            raise CorrelationRepositoryError(
                "Production requires CORRELATION_STORAGE=postgres; "
                "mock correlation storage is development/test only."
            )
        return "postgres"

    if settings.durable_enabled:
        if explicit == "mock":
            raise CorrelationRepositoryError(
                "CORRELATION_STORAGE=mock is not allowed when DATABASE_URL "
                "is configured (durable mode requires postgres; unset "
                "DATABASE_URL for local mock development)."
            )
        return "postgres"

    return explicit or "mock"


def create_findings_repository(
    *,
    storage_backend: str | None = None,
    mock_file_path: str | Path | None = None,
    postgres_pool: Any | None = None,
    postgres_dsn: str | None = None,
) -> FindingsRepository:
    """Resolve the active FindingsRepository per the policy above.

    ``postgres`` always reuses the shared ``app.core.db`` pool (an explicit
    ``postgres_pool`` wins; otherwise the initialised shared pool is used).
    A DSN is accepted for backward-compatible call sites but never used to
    create a second pool.
    """
    backend = resolve_correlation_backend(storage_backend)

    if backend == "mock":
        logger.info("Correlation storage backend: mock")
        return MockFindingsRepository(file_path=mock_file_path)

    pool = postgres_pool
    if pool is None:
        from app.core.db import get_pool

        pool = get_pool()
    if pool is None:
        raise CorrelationRepositoryError(
            "CORRELATION_STORAGE=postgres requires the shared PostgreSQL "
            "pool from app.core.db, which is not initialised. Refusing "
            "to fall back to mock storage or create a separate pool."
        )
    logger.info("Correlation storage backend: postgres (shared pool)")
    return PostgresFindingsRepository(pool=pool)
