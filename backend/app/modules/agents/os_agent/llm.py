"""LiteLLM chat-model factory for the Linux OS Agent."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from dotenv import load_dotenv
from langchain_litellm import ChatLiteLLM
from litellm.exceptions import RateLimitError

from app.core.llm_config import AgentLLMConfig, AgentLLMEndpoint


# ThreatWeave/
PROJECT_ROOT = Path(__file__).resolve().parents[5]
BACKEND_ROOT = Path(__file__).resolve().parents[4]

load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(BACKEND_ROOT / ".env")


GROQ_FALLBACK_MODELS = (
    "groq/openai/gpt-oss-safeguard-20b",
    "groq/openai/gpt-oss-120b",
)

DEFAULT_RATE_LIMIT_COOLDOWN_SECONDS = 12.0
DEFAULT_RATE_LIMIT_MAX_ATTEMPTS = 3


def _reasoning_effort(model_name: str) -> str | None:
    """Resolve the reasoning budget for the configured model.

    An explicit ``OS_LLM_REASONING_EFFORT`` always wins. GPT-OSS models
    default to ``low`` so reasoning tokens do not consume the per-minute
    token budget on Groq's free tier.
    """

    configured = os.getenv("OS_LLM_REASONING_EFFORT")

    if configured is not None:
        configured = configured.strip()

        return configured or None

    if "gpt-oss" in model_name.lower():
        return "low"

    return None


def _fallback_models(
    model_name: str,
    *,
    api_base_set: bool = False,
) -> list[str]:
    """Return the fallback model chain for the configured model.

    ``OS_LLM_FALLBACK_MODELS`` is a comma-separated list. When it is unset,
    Groq models fall back to a separate Groq model with its own TPM budget.
    Groq fallbacks are never used when a custom ``api_base`` is configured or
    when the primary model is not a Groq model.
    """

    configured = os.getenv("OS_LLM_FALLBACK_MODELS")

    if configured is not None:
        candidates = [
            candidate.strip()
            for candidate in configured.split(",")
            if candidate.strip()
        ]
    elif api_base_set or not model_name.lower().startswith("groq/"):
        candidates = []
    else:
        candidates = list(GROQ_FALLBACK_MODELS)

    return [
        candidate
        for candidate in dict.fromkeys(candidates)
        if candidate != model_name
    ]


def rate_limit_cooldown_seconds() -> float:
    return float(
        os.getenv(
            "OS_LLM_RATE_LIMIT_COOLDOWN",
            str(DEFAULT_RATE_LIMIT_COOLDOWN_SECONDS),
        )
    )


def rate_limit_max_attempts() -> int:
    return int(
        os.getenv(
            "OS_LLM_RATE_LIMIT_RETRIES",
            str(DEFAULT_RATE_LIMIT_MAX_ATTEMPTS),
        )
    )


def _prepare_cooldown(
    runnables,
) -> tuple[list, int, float]:
    if not isinstance(runnables, (list, tuple)):
        runnables = [runnables]

    if not runnables:
        raise ValueError("At least one runnable is required")

    return (
        list(runnables),
        max(1, rate_limit_max_attempts()),
        rate_limit_cooldown_seconds(),
    )


def invoke_with_rate_limit_cooldown(
    runnables,
    payload,
    *,
    fallback_exceptions: tuple[type[Exception], ...] = (),
):
    """Invoke model runnables, rotating models and pausing on a 429.

    The Groq free tier enforces a tokens-per-minute budget, so waiting a
    few seconds is not enough. Each model in the chain has its own budget:
    on ``RateLimitError`` the next model is tried immediately, and only when
    the whole chain is limited does the agent pause for a full cooldown
    window (12 seconds by default) before trying the chain again.
    """

    chain, max_attempts, cooldown = _prepare_cooldown(runnables)
    last_rate_limit: RateLimitError | None = None
    last_fallback_error: Exception | None = None

    for attempt in range(max_attempts):
        saw_rate_limit = False

        for runnable in chain:
            try:
                return runnable.invoke(payload)
            except RateLimitError as exc:
                last_rate_limit = exc
                saw_rate_limit = True
            except fallback_exceptions as exc:
                last_fallback_error = exc

        if not saw_rate_limit and last_fallback_error is not None:
            raise last_fallback_error

        if attempt + 1 < max_attempts:
            time.sleep(cooldown)

    if last_rate_limit is not None:
        raise last_rate_limit

    if last_fallback_error is not None:
        raise last_fallback_error

    raise RuntimeError("No runnable was invoked")


async def ainvoke_with_rate_limit_cooldown(
    runnables,
    payload,
    *,
    fallback_exceptions: tuple[type[Exception], ...] = (),
):
    """Non-blocking async variant of ``invoke_with_rate_limit_cooldown``."""

    chain, max_attempts, cooldown = _prepare_cooldown(runnables)
    last_rate_limit: RateLimitError | None = None
    last_fallback_error: Exception | None = None

    for attempt in range(max_attempts):
        saw_rate_limit = False

        for runnable in chain:
            try:
                if hasattr(runnable, "ainvoke"):
                    return await runnable.ainvoke(payload)
                return await asyncio.to_thread(runnable.invoke, payload)
            except RateLimitError as exc:
                last_rate_limit = exc
                saw_rate_limit = True
            except fallback_exceptions as exc:
                last_fallback_error = exc

        if not saw_rate_limit and last_fallback_error is not None:
            raise last_fallback_error

        if attempt + 1 < max_attempts:
            await asyncio.sleep(cooldown)

    if last_rate_limit is not None:
        raise last_rate_limit

    if last_fallback_error is not None:
        raise last_fallback_error

    raise RuntimeError("No runnable was invoked")


def _build_os_endpoint(
    endpoint: AgentLLMEndpoint,
    *,
    temperature: float,
    timeout: float,
    max_retries: int,
) -> ChatLiteLLM:
    import litellm

    litellm.drop_params = True
    litellm_model = endpoint.litellm_model()
    model_kwargs: dict[str, object] = {}
    reasoning_effort = _reasoning_effort(litellm_model)
    if reasoning_effort is not None:
        model_kwargs["reasoning_effort"] = reasoning_effort

    connection_kwargs: dict[str, object] = {"api_key": endpoint.api_key}
    if endpoint.api_base:
        connection_kwargs["api_base"] = endpoint.api_base

    return ChatLiteLLM(
        model=litellm_model,
        temperature=temperature,
        request_timeout=timeout,
        max_retries=max_retries,
        **connection_kwargs,
        **({"model_kwargs": model_kwargs} if model_kwargs else {}),
    )


def build_os_llm(
    model_name: str | None = None,
    *,
    max_retries: int | None = None,
) -> ChatLiteLLM:
    """Create one LLM in the Linux OS Agent model chain strictly from OS_LLM_* env vars."""

    cfg = AgentLLMConfig.from_env(
        "OS",
        default_temperature=0.0,
        default_timeout=30.0,
        default_max_retries=3,
        require_primary=True,
    )
    assert cfg.primary is not None

    endpoint = (
        cfg.primary.model_copy(update={"model": model_name.strip()})
        if model_name is not None and model_name.strip()
        else cfg.primary
    )
    effective_retries = cfg.max_retries if max_retries is None else max_retries

    return _build_os_endpoint(
        endpoint,
        temperature=cfg.temperature,
        timeout=cfg.timeout_seconds,
        max_retries=effective_retries,
    )


def build_os_llm_chain() -> list[ChatLiteLLM]:
    """Build the primary model followed by same-provider and OS_FALLBACK_LLM_* fallbacks."""

    cfg = AgentLLMConfig.from_env(
        "OS",
        default_temperature=0.0,
        default_timeout=30.0,
        default_max_retries=3,
        require_primary=True,
    )
    assert cfg.primary is not None

    primary_litellm_model = cfg.primary.litellm_model()
    same_provider_fallbacks = _fallback_models(
        primary_litellm_model,
        api_base_set=cfg.primary.api_base is not None,
    )
    has_any_fallback = bool(same_provider_fallbacks) or cfg.fallback is not None
    chain_retries = 0 if has_any_fallback else cfg.max_retries

    chain: list[ChatLiteLLM] = [
        _build_os_endpoint(
            cfg.primary,
            temperature=cfg.temperature,
            timeout=cfg.timeout_seconds,
            max_retries=chain_retries,
        )
    ]

    for fallback_model in same_provider_fallbacks:
        chain.append(
            _build_os_endpoint(
                cfg.primary.model_copy(update={"model": fallback_model}),
                temperature=cfg.temperature,
                timeout=cfg.timeout_seconds,
                max_retries=chain_retries,
            )
        )

    if cfg.fallback is not None:
        chain.append(
            _build_os_endpoint(
                cfg.fallback,
                temperature=cfg.temperature,
                timeout=cfg.timeout_seconds,
                max_retries=chain_retries,
            )
        )

    return chain
