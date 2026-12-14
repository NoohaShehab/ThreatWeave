"""Repository abstractions and implementations for the Correlator."""

from app.modules.correlation.repositories.base import (
    CorrelationRepositoryError,
    FindingsRepository,
)
from app.modules.correlation.repositories.factory import create_findings_repository
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.repositories.postgres_repository import (
    PostgresFindingsRepository,
)

__all__ = [
    "CorrelationRepositoryError",
    "FindingsRepository",
    "MockFindingsRepository",
    "PostgresFindingsRepository",
    "create_findings_repository",
]
