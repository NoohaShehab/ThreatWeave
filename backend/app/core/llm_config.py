"""Strict per-agent LLM configuration loader (no shared/global keys)."""

from __future__ import annotations

import os
from typing import Iterable

from pydantic import BaseModel, Field


def _clean_env(name: str) -> str | None:
    raw = os.getenv(name)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped if stripped else None


def _read_float(name: str, default: float) -> float:
    raw = _clean_env(name)
    if raw is None:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    return val if val >= 0 else default


def _read_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = _clean_env(name)
    if raw is None:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(minimum, val)


def _normalize_provider(provider: str) -> str:
    lowered = provider.strip().lower()
    if lowered in ("openai_compatible", "openai-compatible", "packet", "packetai"):
        return "openai"
    return lowered


class AgentLLMEndpoint(BaseModel):
    """Single provider/model/key/base_url endpoint for one agent."""

    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    api_key: str = Field(min_length=1)
    api_base: str | None = None

    def normalized_provider(self) -> str:
        return _normalize_provider(self.provider)

    def litellm_model(self) -> str:
        """Return a LiteLLM model string using this endpoint's provider."""

        prov = self.normalized_provider()
        model_name = self.model.strip()
        prefix = f"{prov}/"
        if model_name.lower().startswith(prefix):
            return model_name
        return f"{prov}/{model_name}"


class AgentLLMConfig(BaseModel):
    """Isolated primary + fallback LLM configuration for a single agent."""

    agent_name: str
    primary: AgentLLMEndpoint | None = None
    fallback: AgentLLMEndpoint | None = None
    temperature: float = Field(default=0.0, ge=0.0)
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    max_retries: int = Field(default=1, ge=0)

    def endpoints(self) -> list[AgentLLMEndpoint]:
        """Return configured endpoints in priority order (primary, then fallback)."""

        items: list[AgentLLMEndpoint] = []
        if self.primary is not None:
            items.append(self.primary)
        if self.fallback is not None:
            items.append(self.fallback)
        return items

    @classmethod
    def _load_endpoint(
        cls,
        prefix: str,
        *,
        required: bool,
    ) -> AgentLLMEndpoint | None:
        provider = _clean_env(f"{prefix}_PROVIDER")
        model = _clean_env(f"{prefix}_MODEL")
        api_key = _clean_env(f"{prefix}_API_KEY")
        raw_base = _clean_env(f"{prefix}_API_BASE")
        api_base = raw_base.rstrip("/") if raw_base else None

        any_set = any(v is not None for v in (provider, model, api_key, api_base))
        if not any_set and not required:
            return None

        missing: list[str] = []
        if not provider:
            missing.append(f"{prefix}_PROVIDER")
        if not model:
            missing.append(f"{prefix}_MODEL")
        if not api_key:
            missing.append(f"{prefix}_API_KEY")
        if missing:
            raise ValueError(
                f"Incomplete LLM configuration; missing: {', '.join(missing)}"
            )

        assert provider is not None and model is not None and api_key is not None
        return AgentLLMEndpoint(
            provider=provider,
            model=model,
            api_key=api_key,
            api_base=api_base,
        )

    @classmethod
    def from_env(
        cls,
        agent_prefix: str,
        *,
        default_temperature: float = 0.0,
        default_timeout: float = 30.0,
        default_max_retries: int = 1,
        require_primary: bool = False,
    ) -> "AgentLLMConfig":
        """Load strictly from ``<AGENT_PREFIX>_LLM_*`` and ``<AGENT_PREFIX>_FALLBACK_LLM_*``."""

        clean_prefix = agent_prefix.strip().upper()
        primary = cls._load_endpoint(
            f"{clean_prefix}_LLM",
            required=require_primary,
        )
        fallback = cls._load_endpoint(
            f"{clean_prefix}_FALLBACK_LLM",
            required=False,
        )
        timeout = _read_float(f"{clean_prefix}_LLM_TIMEOUT", default_timeout)
        if timeout <= 0:
            timeout = default_timeout
        return cls(
            agent_name=clean_prefix,
            primary=primary,
            fallback=fallback,
            temperature=_read_float(
                f"{clean_prefix}_LLM_TEMPERATURE", default_temperature
            ),
            timeout_seconds=timeout,
            max_retries=_read_int(
                f"{clean_prefix}_LLM_MAX_RETRIES", default_max_retries, minimum=0
            ),
        )


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Mask any configured API keys before logging or surfacing errors."""

    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


__all__ = [
    "AgentLLMConfig",
    "AgentLLMEndpoint",
    "redact_secrets",
]
