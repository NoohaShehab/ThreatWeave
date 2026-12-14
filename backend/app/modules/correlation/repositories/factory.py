"""Single dependency-injection factory for Correlator storage backends."""
from __future__ import annotations

import os
from pathlib import Path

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


def create_findings_repository(
    *,
    storage_backend: str | None = None,
    mock_file_path: str | Path | None = None,
    postgres_dsn: str | None = None,
) -> FindingsRepository:
    """Resolve the active FindingsRepository from CORRELATION_STORAGE configuration."""
    backend = (
        storage_backend
        if storage_backend is not None
        else os.getenv("CORRELATION_STORAGE", "mock")
    ).strip().lower()

    if backend == "mock":
        return MockFindingsRepository(file_path=mock_file_path)
    if backend == "postgres":
        return PostgresFindingsRepository(
            dsn=postgres_dsn or os.getenv("CORRELATION_POSTGRES_DSN")
        )
    raise CorrelationRepositoryError(
        f"Unsupported CORRELATION_STORAGE backend: {backend!r}. Expected 'mock' or 'postgres'."
    )
