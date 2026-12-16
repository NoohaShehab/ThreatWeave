"""Strict per-agent LLM builder for the Web Agent."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from langchain_core.language_models import BaseChatModel
from langchain_litellm import ChatLiteLLMRouter
import litellm
from litellm import Router

from app.core.llm_config import AgentLLMConfig, AgentLLMEndpoint

PROJECT_ROOT = Path(__file__).resolve().parents[5]
load_dotenv(PROJECT_ROOT / ".env")

router = None


def _router_entry(
    deployment_name: str,
    endpoint: AgentLLMEndpoint,
    *,
    timeout: float,
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "model": endpoint.litellm_model(),
        "api_key": endpoint.api_key,
        "timeout": timeout,
    }
    if endpoint.api_base:
        params["api_base"] = endpoint.api_base
    return {
        "model_name": deployment_name,
        "litellm_params": params,
    }


def build_web_llm() -> BaseChatModel:
    """Create Web Agent LLM strictly from WEB_LLM_* and WEB_FALLBACK_LLM_* env vars."""
    global router

    cfg = AgentLLMConfig.from_env(
        "WEB",
        default_temperature=0.0,
        default_timeout=30.0,
        default_max_retries=1,
        require_primary=True,
    )
    assert cfg.primary is not None

    model_list = [
        _router_entry(
            "web-primary",
            cfg.primary,
            timeout=cfg.timeout_seconds,
        )
    ]
    fallbacks: list[dict[str, list[str]]] = []

    if cfg.fallback is not None:
        model_list.append(
            _router_entry(
                "web-fallback",
                cfg.fallback,
                timeout=cfg.timeout_seconds,
            )
        )
        fallbacks = [{"web-primary": ["web-fallback"]}]

    litellm.drop_params = True
    router = Router(
        model_list=model_list,
        fallbacks=fallbacks,
        num_retries=cfg.max_retries,
    )

    return ChatLiteLLMRouter(
        router=router,
        kwargs={
            "model": "web-primary",
            "temperature": cfg.temperature,
        },
    )
