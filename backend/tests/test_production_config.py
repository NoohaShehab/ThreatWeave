"""Production fail-closed configuration validation (no live services required)."""

from __future__ import annotations

import pytest

from app.core.config import Settings, validate_production_settings


def test_production_requires_database_url(monkeypatch) -> None:
    monkeypatch.setenv("CORRELATION_STORAGE", "postgres")
    monkeypatch.setenv("ES_URL", "https://example.invalid:9200")
    monkeypatch.setenv("ES_READONLY_API_KEY", "test-key")
    settings = Settings(app_env="production", database_url="")
    with pytest.raises(RuntimeError, match="DATABASE_URL is required"):
        validate_production_settings(settings)


def test_production_requires_postgres_correlation_storage(monkeypatch) -> None:
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    monkeypatch.setenv("ES_URL", "https://example.invalid:9200")
    monkeypatch.setenv("ES_READONLY_API_KEY", "test-key")
    settings = Settings(
        app_env="production", database_url="postgresql://localhost:5432/db"
    )
    with pytest.raises(RuntimeError, match="CORRELATION_STORAGE=postgres"):
        validate_production_settings(settings)


def test_production_requires_elasticsearch_configuration(monkeypatch) -> None:
    monkeypatch.setenv("CORRELATION_STORAGE", "postgres")
    monkeypatch.setenv("ES_URL", "")
    monkeypatch.setenv("ES_READONLY_API_KEY", "")
    settings = Settings(
        app_env="production", database_url="postgresql://localhost:5432/db"
    )
    with pytest.raises(RuntimeError, match="ES_URL must be configured"):
        validate_production_settings(settings)


def test_production_complete_configuration_passes(monkeypatch) -> None:
    monkeypatch.setenv("CORRELATION_STORAGE", "postgres")
    monkeypatch.setenv("ES_URL", "https://example.invalid:9200")
    monkeypatch.setenv("ES_READONLY_API_KEY", "test-key")
    settings = Settings(
        app_env="production", database_url="postgresql://localhost:5432/db"
    )
    validate_production_settings(settings)  # must not raise


def test_non_production_validation_is_noop(monkeypatch) -> None:
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    monkeypatch.setenv("ES_URL", "")
    monkeypatch.setenv("ES_READONLY_API_KEY", "")
    validate_production_settings(Settings(app_env="development", database_url=""))
