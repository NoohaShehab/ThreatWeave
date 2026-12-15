"""LiteLLM chat-model factory for the Linux OS Agent."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from dotenv import load_dotenv
from langchain_litellm import ChatLiteLLM
from litellm.exceptions import RateLimitError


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


def build_os_llm(
    model_name: str | None = None,
    *,
    max_retries: int | None = None,
) -> ChatLiteLLM:
    """Create one LLM in the Linux OS Agent model chain.

    Model strings use LiteLLM provider prefixes, for example
    ``groq/openai/gpt-oss-20b``. Provider credentials are resolved by
    LiteLLM from the environment; only Groq is checked eagerly so a
    misconfigured local setup fails with a clear message.
    """

    model_name = (
        model_name
        or os.getenv("OS_LLM_MODEL", "groq/openai/gpt-oss-20b")
    ).strip()

    if not model_name:
        raise ValueError("OS_LLM_MODEL cannot be empty")

    api_key = os.getenv("OS_API_KEY", "").strip() or None
    api_base = (
        os.getenv("PACKET_API_BASE", "").strip().rstrip("/") or None
    )

    if api_base is not None:
        if api_key is None:
            raise ValueError("OS_API_KEY is missing from .env")

        # Route through LiteLLM's OpenAI-compatible provider while preserving
        # the exact model casing (Packet.ai model IDs are case-sensitive).
        if not model_name.lower().startswith("openai/"):
            model_name = f"openai/{model_name}"

    if (
        model_name.lower().startswith("groq/")
        and not os.getenv("GROQ_API_KEY")
    ):
        raise ValueError("GROQ_API_KEY is missing from .env")

    model_kwargs: dict[str, object] = {}

    reasoning_effort = _reasoning_effort(model_name)

    if reasoning_effort is not None:
        model_kwargs["reasoning_effort"] = reasoning_effort

    connection_kwargs: dict[str, object] = {}

    if api_key is not None:
        connection_kwargs["api_key"] = api_key

    if api_base is not None:
        connection_kwargs["api_base"] = api_base

    effective_retries = 3 if max_retries is None else max_retries

    return ChatLiteLLM(
        model=model_name,
        temperature=float(
            os.getenv("OS_LLM_TEMPERATURE", "0")
        ),
        request_timeout=float(
            os.getenv("OS_LLM_TIMEOUT", "30")
        ),
        max_retries=effective_retries,
        **connection_kwargs,
        **(
            {"model_kwargs": model_kwargs}
            if model_kwargs
            else {}
        ),
    )


def build_os_llm_chain() -> list[ChatLiteLLM]:
    """Build the primary model followed by its rate-limit fallbacks.

    LiteLLM's per-call ``fallbacks`` option leaks ``tool_choice`` into the
    retried request on Groq (HTTP 400 ``requested_tool_choice`` is
    unsupported), so the fallback chain is driven by the agent instead.
    Each model has an independent tokens-per-minute budget.
    """

    configured_primary = os.getenv(
        "OS_LLM_MODEL",
        "groq/openai/gpt-oss-20b",
    ).strip()
    api_base = (
        os.getenv("PACKET_API_BASE", "").strip().rstrip("/") or None
    )
    fallbacks = (
        _fallback_models(
            configured_primary,
            api_base_set=api_base is not None,
        )
        if configured_primary
        else []
    )
    chain_retries = 0 if fallbacks else None

    primary = build_os_llm(max_retries=chain_retries)

    return [
        primary,
        *(
            build_os_llm(name, max_retries=chain_retries)
            for name in _fallback_models(
                primary.model,
                api_base_set=api_base is not None,
            )
        ),
    ]
