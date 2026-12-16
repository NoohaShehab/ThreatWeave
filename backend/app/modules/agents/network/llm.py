"""Strict per-agent LLM builder for the Network Agent."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from langchain.chat_models import init_chat_model

from app.core.llm_config import AgentLLMConfig, AgentLLMEndpoint

PROJECT_ROOT = Path(__file__).resolve().parents[5]
load_dotenv(PROJECT_ROOT / ".env")


def _build_network_endpoint(
    endpoint: AgentLLMEndpoint,
    *,
    temperature: float,
    timeout: float,
    max_retries: int,
):
    provider = endpoint.normalized_provider()
    model_name = endpoint.model.strip()

    kwargs: dict[str, Any] = {
        "temperature": temperature,
        "timeout": timeout,
        "max_retries": max_retries,
        "api_key": endpoint.api_key,
    }
    if endpoint.api_base:
        kwargs["base_url"] = endpoint.api_base

    try:
        return init_chat_model(
            model=model_name,
            model_provider=provider,
            **kwargs,
        )
    except ImportError:
        import litellm
        from langchain_litellm import ChatLiteLLM

        litellm.drop_params = True
        resolved_ep = endpoint.model_copy(update={"model": model_name})
        litellm_kwargs: dict[str, Any] = {
            "model": resolved_ep.litellm_model(),
            "api_key": resolved_ep.api_key,
            "temperature": temperature,
            "request_timeout": timeout,
            "max_retries": max_retries,
        }
        if resolved_ep.api_base:
            litellm_kwargs["api_base"] = resolved_ep.api_base
        return ChatLiteLLM(**litellm_kwargs)


def build_network_llm():
    """Create the configured Network Agent LLM with optional per-agent fallback."""

    cfg = AgentLLMConfig.from_env(
        "NETWORK",
        default_temperature=0.0,
        default_timeout=30.0,
        default_max_retries=1,
        require_primary=True,
    )
    assert cfg.primary is not None

    primary = _build_network_endpoint(
        cfg.primary,
        temperature=cfg.temperature,
        timeout=cfg.timeout_seconds,
        max_retries=cfg.max_retries,
    )

    if cfg.fallback is not None:
        fallback = _build_network_endpoint(
            cfg.fallback,
            temperature=cfg.temperature,
            timeout=cfg.timeout_seconds,
            max_retries=cfg.max_retries,
        )
        return primary.with_fallbacks([fallback])

    return primary
