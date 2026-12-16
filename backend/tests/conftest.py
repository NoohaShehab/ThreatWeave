"""Shared pytest fixtures: hermetic settings and auth helpers."""

from __future__ import annotations

import pytest

from app.core.config import get_settings


@pytest.fixture(autouse=True)
def auth_settings(monkeypatch):
    """Force deterministic auth settings and disable durable mode by default."""

    monkeypatch.setenv(
        "JWT_SECRET", "test-secret-key-with-at-least-32-characters"
    )
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("JWT_EXPIRE_MINUTES", "480")
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin-password")
    monkeypatch.setenv("ADMIN_FULL_NAME", "SOC Administrator")
    monkeypatch.setenv("LOGIN_MAX_ATTEMPTS", "10")
    monkeypatch.setenv("LOGIN_WINDOW_SECONDS", "60")
    # Keep tests hermetic: never let the default repository builder reach a
    # live Elasticsearch cluster because the developer's .env is configured.
    monkeypatch.setenv("OS_LOG_BACKEND", "mock")
    monkeypatch.setenv("ALERTS_BACKEND", "postgres")
    # Packet.ai settings in the developer's .env must not leak into tests.
    monkeypatch.delenv("PACKET_API_BASE", raising=False)
    monkeypatch.delenv("OS_API_KEY", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def anyio_backend() -> str:
    """Run async tests on asyncio only (trio is not a project dependency)."""

    return "asyncio"
